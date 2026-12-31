/* SPDX-License-Identifier: MIT */
/* Generic userspace virtual character-device proxy core (--vdev GUEST:SOCK[:TYPE]).
 * Manages AF_UNIX RPC transport, open-slot lifecycle, generic chr/TUN ioctls,
 * and dispatches specialized sub-drivers (vdev_binder.c, vdev_compat32.c). */
#include "vdev_internal.h"
#include "sigsafe_lock.h"

struct vdev_sockaddr_un {
    uint16_t sun_family;
    char sun_path[108];
};

struct vdev_iovec {
    void *iov_base;
    size_t iov_len;
};

struct vdev_msghdr {
    void *msg_name;
    uint32_t msg_namelen;
    uint32_t _pad0;
    struct vdev_iovec *msg_iov;
    size_t msg_iovlen;
    void *msg_control;
    size_t msg_controllen;
    int msg_flags;
    int _pad1;
};

struct vdev_cmsghdr {
    size_t cmsg_len;
    int cmsg_level;
    int cmsg_type;
};

#define VDEV_ALIGN8(x) (((x) + 7ul) & ~7ul)
#define VDEV_CMSG_LEN(n) (VDEV_ALIGN8(sizeof(struct vdev_cmsghdr)) + (n))
#define VDEV_CMSG_SPACE(n) (VDEV_ALIGN8(sizeof(struct vdev_cmsghdr)) + VDEV_ALIGN8(n))


static struct vdev_open_slot g_open_slots[VDEV_MAX_OPEN];
static struct svbox_sigsafe_lock g_vdev_lock;
static volatile int g_vdev_open_count = 0;


void vdev_lock(void)
{
    svbox_sigsafe_lock(&g_vdev_lock);
}

void vdev_unlock(void)
{
    svbox_sigsafe_unlock(&g_vdev_lock);
}

void vdev_core_post_fork(void)
{
    svbox_sigsafe_lock_reset(&g_vdev_lock);
}

static long connect_unix_sock(const char *path, int cloexec)
{
    long fd = raw_syscall(__NR_socket, AF_UNIX_,
                          SOCK_STREAM_ | (cloexec ? SOCK_CLOEXEC_ : 0),
                          0, 0, 0, 0);
    if (fd < 0)
        return fd;
    struct vdev_sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX_;
    size_t len = strlen(path);
    if (len >= sizeof(sa.sun_path)) {
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        return -ENAMETOOLONG;
    }
    memcpy(sa.sun_path, path, len + 1);
    long rc = raw_syscall(__NR_connect, fd, (long)&sa,
                          (long)(sizeof(sa.sun_family) + len + 1), 0, 0, 0);
    if (rc < 0) {
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        return rc;
    }
    return fd;
}

static long send_all(int fd, const void *buf, size_t len, const int *fds, uint32_t fd_count)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        struct vdev_iovec iov = { (void *)(p + sent), len - sent };
        struct vdev_msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        unsigned char cbuf[VDEV_CMSG_SPACE(sizeof(int) * VDEV_MAX_FDS)];
        if (sent == 0 && fd_count > 0) {
            if (fd_count > VDEV_MAX_FDS)
                return -EINVAL;
            memset(cbuf, 0, sizeof(cbuf));
            msg.msg_control = cbuf;
            msg.msg_controllen = VDEV_CMSG_SPACE(sizeof(int) * fd_count);
            struct vdev_cmsghdr *c = (struct vdev_cmsghdr *)cbuf;
            c->cmsg_level = SOL_SOCKET_;
            c->cmsg_type = SCM_RIGHTS_;
            c->cmsg_len = VDEV_CMSG_LEN(sizeof(int) * fd_count);
            memcpy(cbuf + VDEV_ALIGN8(sizeof(struct vdev_cmsghdr)), fds, sizeof(int) * fd_count);
        }
        long n = raw_syscall(__NR_sendmsg, fd, (long)&msg, MSG_NOSIGNAL_, 0, 0, 0);
        if (n == -EINTR)
            continue;
        if (n <= 0)
            return n < 0 ? n : -EPIPE;
        sent += (size_t)n;
    }
    return 0;
}

static long recv_all(int fd, void *buf, size_t len, int *out_fds, uint32_t max_fds, uint32_t *got_fds)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    if (got_fds)
        *got_fds = 0;
    while (got < len) {
        struct vdev_iovec iov = { p + got, len - got };
        struct vdev_msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        unsigned char cbuf[VDEV_CMSG_SPACE(sizeof(int) * VDEV_MAX_FDS)];
        if (out_fds && max_fds > 0) {
            memset(cbuf, 0, sizeof(cbuf));
            msg.msg_control = cbuf;
            msg.msg_controllen = sizeof(cbuf);
        }
        long n = raw_syscall(__NR_recvmsg, fd, (long)&msg, MSG_CMSG_CLOEXEC_, 0, 0, 0);
        if (n == -EINTR)
            continue;
        if (n <= 0)
            return n < 0 ? n : -EPIPE;
        if (out_fds && max_fds > 0 && msg.msg_controllen >= sizeof(struct vdev_cmsghdr)) {
            size_t off = 0;
            while (off + sizeof(struct vdev_cmsghdr) <= msg.msg_controllen) {
                struct vdev_cmsghdr *c = (struct vdev_cmsghdr *)(cbuf + off);
                if (c->cmsg_len < sizeof(struct vdev_cmsghdr) || off + c->cmsg_len > msg.msg_controllen)
                    break;
                if (c->cmsg_level == SOL_SOCKET_ && c->cmsg_type == SCM_RIGHTS_) {
                    size_t data_off = VDEV_ALIGN8(sizeof(struct vdev_cmsghdr));
                    size_t nf = (c->cmsg_len - data_off) / sizeof(int);
                    const int *rfds = (const int *)(cbuf + off + data_off);
                    for (size_t i = 0; i < nf; i++) {
                        if (got_fds && *got_fds < max_fds)
                            out_fds[(*got_fds)++] = rfds[i];
                        else
                            raw_syscall(__NR_close, rfds[i], 0, 0, 0, 0, 0);
                    }
                }
                off += VDEV_ALIGN8(c->cmsg_len);
            }
        }
        got += (size_t)n;
    }
    return 0;
}

long vdev_send_msg(int fd, uint32_t op, uint32_t proc_id, uint64_t arg0, uint64_t arg1,
                     const void *payload, uint32_t payload_len, const int *fds, uint32_t fd_count)
{
    struct vdev_hdr hdr;
    hdr.magic = VDEV_PROTO_MAGIC;
    hdr.op = op;
    hdr.status = 0;
    hdr.payload_len = payload_len;
    hdr.proc_id = proc_id;
    hdr.fd_count = fd_count;
    hdr.arg0 = arg0;
    hdr.arg1 = arg1;
    long rc = send_all(fd, &hdr, sizeof(hdr), fds, fd_count);
    if (rc < 0)
        return rc;
    if (payload_len > 0)
        rc = send_all(fd, payload, payload_len, NULL, 0);
    return rc;
}

long vdev_recv_msg(int fd, struct vdev_hdr *hdr, void *payload, uint32_t cap,
                     int *out_fds, uint32_t max_fds, uint32_t *got_fds)
{
    long rc = recv_all(fd, hdr, sizeof(*hdr), out_fds, max_fds, got_fds);
    if (rc < 0)
        return rc;
    if (hdr->magic != VDEV_PROTO_MAGIC || hdr->payload_len > cap)
        return -EPROTO;
    if (hdr->payload_len > 0) {
        rc = recv_all(fd, payload, hdr->payload_len, NULL, 0, NULL);
        if (rc < 0)
            return rc;
    }
    return 0;
}

static int slot_has_fd_locked(const struct vdev_open_slot *s, int fd)
{
    if (s->fd == fd)
        return 1;
    for (uint32_t j = 0; j < s->dup_count && j < VDEV_MAX_DUP_FDS; j++) {
        if (s->dup_fds[j] == fd)
            return 1;
    }
    return 0;
}

static struct vdev_open_slot *find_slot_by_fd(int fd)
{
    if (fd < 0 || __atomic_load_n(&g_vdev_open_count, __ATOMIC_RELAXED) == 0)
        return NULL;
    int32_t pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    for (int i = 0; i < VDEV_MAX_OPEN; i++) {
        if (g_open_slots[i].active && g_open_slots[i].owner_pid == pid &&
            slot_has_fd_locked(&g_open_slots[i], fd))
            return &g_open_slots[i];
    }
    return NULL;
}

static void slot_add_dup_fd(struct vdev_open_slot *slot, int newfd)
{
    if (!slot || newfd < 0)
        return;
    vdev_lock();
    if (slot->active && !slot_has_fd_locked(slot, newfd) && slot->dup_count < VDEV_MAX_DUP_FDS) {
        slot->dup_fds[slot->dup_count++] = newfd;
    }
    vdev_unlock();
}

/* Remove one guest FD from `slot`. Returns 1 if `slot` now has no remaining FDs
 * and should be torn down with close_slot(), or 0 if another alias remains open. */
static int slot_detach_fd(struct vdev_open_slot *slot, int fd)
{
    int last = 0;
    vdev_lock();
    if (!slot->active) {
        vdev_unlock();
        return 0;
    }
    if (slot->fd == fd) {
        if (slot->dup_count > 0) {
            slot->fd = slot->dup_fds[--slot->dup_count];
            slot->dup_fds[slot->dup_count] = -1;
        } else {
            last = 1;
        }
    } else {
        for (uint32_t j = 0; j < slot->dup_count && j < VDEV_MAX_DUP_FDS; j++) {
            if (slot->dup_fds[j] == fd) {
                slot->dup_fds[j] = slot->dup_fds[--slot->dup_count];
                slot->dup_fds[slot->dup_count] = -1;
                break;
            }
        }
    }
    vdev_unlock();
    return last;
}

static int slot_reclaim_dead_threads_locked(struct vdev_open_slot *slot, int32_t pid)
{
    int reclaimed = -1;
    if (!slot->threads)
        return -1;
    for (uint32_t i = 0; i < slot->threads_cap; i++) {
        if (!slot->threads[i].used) {
            if (reclaimed < 0)
                reclaimed = (int)i;
            continue;
        }
        int dead = 0;
        if (slot->threads[i].pid != pid) {
            dead = 1;
        } else {
            long rc = raw_syscall(__NR_tgkill, pid, slot->threads[i].tid, 0, 0, 0, 0);
            if (rc == -ESRCH)
                dead = 1;
        }
        if (dead) {
            if (slot->threads[i].pid == pid && slot->threads[i].rpc_fd >= 0)
                raw_syscall(__NR_close, slot->threads[i].rpc_fd, 0, 0, 0, 0, 0);
            if (slot->threads[i].bwr_scratch) {
                svbox_internal_munmap(slot->threads[i].bwr_scratch, VDEV_BWR_SCRATCH_CAP);
                slot->threads[i].bwr_scratch = NULL;
            }
            slot->threads[i].used = 0;
            slot->threads[i].rpc_fd = -1;
            slot->threads[i].tid = 0;
            slot->threads[i].pid = 0;
            if (reclaimed < 0)
                reclaimed = (int)i;
        }
    }
    return reclaimed;
}

static int slot_alloc_thread_idx_locked(struct vdev_open_slot *slot, int32_t pid)
{
    if (slot->threads) {
        for (uint32_t i = 0; i < slot->threads_cap; i++) {
            if (!slot->threads[i].used || slot->threads[i].pid != pid)
                return (int)i;
        }
        int reclaimed = slot_reclaim_dead_threads_locked(slot, pid);
        if (reclaimed >= 0)
            return reclaimed;
    }
    uint32_t old_cap = slot->threads_cap;
    if (old_cap >= VDEV_MAX_THREADS)
        return -1;
    uint32_t new_cap = old_cap ? old_cap * 2u : VDEV_INIT_THREADS;
    if (new_cap > VDEV_MAX_THREADS)
        new_cap = VDEV_MAX_THREADS;
    size_t new_bytes = (size_t)new_cap * sizeof(struct vdev_thread_chan);
    long addr = svbox_internal_mmap(new_bytes, PROT_READ_ | PROT_WRITE_,
                                    MAP_PRIVATE_ | MAP_ANONYMOUS_, -1, 0);
    if (addr < 0)
        return -1;
    struct vdev_thread_chan *ntbl = (struct vdev_thread_chan *)addr;
    if (slot->threads && old_cap > 0) {
        size_t old_bytes = (size_t)old_cap * sizeof(struct vdev_thread_chan);
        memcpy(ntbl, slot->threads, old_bytes);
        svbox_internal_munmap(slot->threads, old_bytes);
    }
    slot->threads = ntbl;
    slot->threads_cap = new_cap;
    return (int)old_cap;
}

int vdev_get_thread_rpc_fd_ex(struct vdev_open_slot *slot, int32_t *out_pid, int32_t *out_tid)
{
    int32_t pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    int32_t tid = (int32_t)raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    if (out_pid) *out_pid = pid;
    if (out_tid) *out_tid = tid;
    vdev_lock();
    if (slot->threads) {
        for (uint32_t i = 0; i < slot->threads_cap; i++) {
            if (slot->threads[i].used && slot->threads[i].tid == tid && slot->threads[i].pid == pid) {
                int rfd = slot->threads[i].rpc_fd;
                vdev_unlock();
                return rfd;
            }
        }
    }
    vdev_unlock();

    const struct vdev_entry *ve = &g_payload_config.vdevs[slot->vdev_idx];
    long rfd = connect_unix_sock(ve->sock, 1);
    if (rfd < 0)
        return (int)rfd;

    struct vdev_attach_req req;
    req.proc_id = slot->proc_id;
    req.pid = (uint32_t)pid;
    req.tid = (uint32_t)tid;
    req.reserved = 0;
    long rc = vdev_send_msg((int)rfd, VDEV_OP_ATTACH_THREAD, slot->proc_id, 0, 0,
                       &req, sizeof(req), NULL, 0);
    struct vdev_hdr rep;
    if (rc == 0)
        rc = vdev_recv_msg((int)rfd, &rep, NULL, 0, NULL, 0, NULL);
    if (rc < 0 || rep.status < 0) {
        raw_syscall(__NR_close, rfd, 0, 0, 0, 0, 0);
        return rc < 0 ? (int)rc : rep.status;
    }

    vdev_lock();
    int idx = slot_alloc_thread_idx_locked(slot, pid);
    if (idx < 0) {
        vdev_unlock();
        raw_syscall(__NR_close, rfd, 0, 0, 0, 0, 0);
        return -ENOMEM;
    }
    if (slot->threads[idx].bwr_scratch) {
        svbox_internal_munmap(slot->threads[idx].bwr_scratch, VDEV_BWR_SCRATCH_CAP);
        slot->threads[idx].bwr_scratch = NULL;
    }
    slot->threads[idx].used = 1;
    slot->threads[idx].pid = pid;
    slot->threads[idx].tid = tid;
    slot->threads[idx].rpc_fd = (int32_t)rfd;
    vdev_unlock();
    return (int)rfd;
}

int vdev_get_thread_rpc_fd(struct vdev_open_slot *slot)
{
    return vdev_get_thread_rpc_fd_ex(slot, NULL, NULL);
}

uint8_t *vdev_get_thread_bwr_scratch(struct vdev_open_slot *slot, int32_t pid, int32_t tid)
{
    vdev_lock();
    if (slot->threads) {
        for (uint32_t i = 0; i < slot->threads_cap; i++) {
            if (slot->threads[i].used && slot->threads[i].tid == tid && slot->threads[i].pid == pid) {
                uint8_t *buf = slot->threads[i].bwr_scratch;
                vdev_unlock();
                if (buf)
                    return buf;
                goto alloc_buf;
            }
        }
    }
    vdev_unlock();

alloc_buf:;
    long addr = svbox_internal_mmap(VDEV_BWR_SCRATCH_CAP,
                                    PROT_READ_ | PROT_WRITE_,
                                    MAP_PRIVATE_ | MAP_ANONYMOUS_, -1, 0);
    if (addr < 0)
        return NULL;
    uint8_t *buf = (uint8_t *)addr;
    vdev_lock();
    int cached = 0;
    if (slot->threads) {
        for (uint32_t i = 0; i < slot->threads_cap; i++) {
            if (slot->threads[i].used && slot->threads[i].tid == tid && slot->threads[i].pid == pid) {
                if (!slot->threads[i].bwr_scratch) {
                    slot->threads[i].bwr_scratch = buf;
                    cached = 1;
                } else {
                    uint8_t *existing = slot->threads[i].bwr_scratch;
                    vdev_unlock();
                    svbox_internal_munmap((void *)addr, VDEV_BWR_SCRATCH_CAP);
                    return existing;
                }
                break;
            }
        }
    }
    vdev_unlock();
    if (!cached) {
        svbox_internal_munmap((void *)addr, VDEV_BWR_SCRATCH_CAP);
        return NULL;
    }
    return buf;
}

void vdev_drop_thread_rpc_fd(struct vdev_open_slot *slot)
{
    int32_t pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    int32_t tid = (int32_t)raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    int close_fd = -1;
    uint8_t *free_buf = NULL;
    vdev_lock();
    if (slot->threads) {
        for (uint32_t i = 0; i < slot->threads_cap; i++) {
            if (slot->threads[i].used && slot->threads[i].tid == tid && slot->threads[i].pid == pid) {
                close_fd = slot->threads[i].rpc_fd;
                free_buf = slot->threads[i].bwr_scratch;
                slot->threads[i].used = 0;
                slot->threads[i].rpc_fd = -1;
                slot->threads[i].tid = 0;
                slot->threads[i].pid = 0;
                slot->threads[i].bwr_scratch = NULL;
                break;
            }
        }
    }
    vdev_unlock();
    if (close_fd >= 0)
        raw_syscall(__NR_close, close_fd, 0, 0, 0, 0, 0);
    if (free_buf)
        svbox_internal_munmap(free_buf, VDEV_BWR_SCRATCH_CAP);
}

static void close_slot(struct vdev_open_slot *slot)
{
    int32_t cur_pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    vdev_lock();
    if (!slot->active) {
        vdev_unlock();
        return;
    }
    int memfd = slot->memfd;
    int32_t owner_pid = slot->owner_pid;
    slot->memfd = -1;
    struct vdev_thread_chan *tbl = slot->threads;
    uint32_t cap = slot->threads_cap;
    slot->threads = NULL;
    slot->threads_cap = 0;
    struct vdev_fda_entry *ftbl = slot->fda_entries;
    __atomic_store_n(&slot->fda_entries, (struct vdev_fda_entry *)NULL, __ATOMIC_RELEASE);
    struct vdev_drm_gem_entry *gtbl = slot->drm_gems;
    uint32_t gcap = slot->drm_gems_cap;
    slot->drm_gems = NULL;
    slot->drm_gems_cap = 0;
    slot->drm_next_handle = 0;
    if (gtbl) {
        for (uint32_t i = 0; i < gcap; i++) {
            if (gtbl[i].handle != 0 && gtbl[i].fd >= 0) {
                raw_syscall(__NR_close, gtbl[i].fd, 0, 0, 0, 0, 0);
                gtbl[i].handle = 0;
                gtbl[i].fd = -1;
            }
        }
        svbox_internal_munmap(gtbl, (size_t)gcap * sizeof(struct vdev_drm_gem_entry));
    }
    if (tbl) {
        for (uint32_t i = 0; i < cap; i++) {
            if (tbl[i].used && tbl[i].rpc_fd >= 0) {
                raw_syscall(__NR_close, tbl[i].rpc_fd, 0, 0, 0, 0, 0);
                tbl[i].used = 0;
                tbl[i].rpc_fd = -1;
            }
            if (tbl[i].bwr_scratch) {
                svbox_internal_munmap(tbl[i].bwr_scratch, VDEV_BWR_SCRATCH_CAP);
                tbl[i].bwr_scratch = NULL;
            }
        }
        svbox_internal_munmap(tbl, (size_t)cap * sizeof(struct vdev_thread_chan));
    }
    slot->active = 0;
    slot->fd = -1;
    slot->dup_count = 0;
    __atomic_sub_fetch(&g_vdev_open_count, 1, __ATOMIC_RELEASE);
    vdev_unlock();
    if (ftbl) {
        if (owner_pid == cur_pid) {
            for (uint32_t i = 0; i < VDEV_FDA_SLOTS; i++) {
                if (ftbl[i].buf_ptr != 0) {
                    for (uint32_t j = 0; j < ftbl[i].fd_count && j < VDEV_MAX_FDS; j++) {
                        if (ftbl[i].fds[j] >= 0)
                            raw_syscall(__NR_close, ftbl[i].fds[j], 0, 0, 0, 0, 0);
                    }
                }
            }
        }
        svbox_internal_munmap(ftbl, (size_t)VDEV_FDA_SLOTS * sizeof(struct vdev_fda_entry));
    }
    if (memfd >= 0)
        raw_syscall(__NR_close, memfd, 0, 0, 0, 0, 0);
}

int vdev_match_path(const char *guest_path)
{
    if (!guest_path || g_payload_config.vdev_count <= 0)
        return -1;
    char c1 = guest_path[1];
    for (int i = 0; i < g_payload_config.vdev_count; i++) {
        const char *vg = g_payload_config.vdevs[i].guest;
        if (vg[1] == c1 && strcmp(guest_path, vg) == 0)
            return i;
    }
    return -1;
}

void vdev_fill_chr_stat(struct stat *st, uint32_t major, uint32_t minor)
{
    memset(st, 0, sizeof(*st));
    st->st_mode = 0020666; /* S_IFCHR | 0666 */
    st->st_nlink = 1;
    st->st_rdev = ((uint64_t)(minor & 0xffu)) |
                  ((uint64_t)(major & 0xfffu) << 8) |
                  ((uint64_t)(minor & ~0xffu) << 12) |
                  ((uint64_t)(major & ~0xfffu) << 32);
    st->st_blksize = 4096;
}

static void vdev_default_devnum(const struct vdev_entry *ve, int vdev_idx,
                                uint32_t *out_major, uint32_t *out_minor)
{
    if (ve->type == VDEV_TYPE_TUN) {
        *out_major = 10u;
        *out_minor = 200u;
        return;
    }
    if (ve->type == VDEV_TYPE_COMPAT32) {
        *out_major = 10u;
        *out_minor = 239u;
        return;
    }
    /* Standard Linux DRM character devices: major 226, cardN = N, renderDN = N. */
    if (strncmp(ve->guest, "/dev/dri/renderD", 16) == 0) {
        const char *p = ve->guest + 16;
        const char *end = p + strlen(p);
        uint64_t num = 128;
        if (sv_parse_dec_u64_span(&p, end, &num) && p == end && num < 256) {
            *out_major = 226u;
            *out_minor = (uint32_t)num;
            return;
        }
    } else if (strncmp(ve->guest, "/dev/dri/card", 13) == 0) {
        const char *p = ve->guest + 13;
        const char *end = p + strlen(p);
        uint64_t num = 0;
        if (sv_parse_dec_u64_span(&p, end, &num) && p == end && num < 128) {
            *out_major = 226u;
            *out_minor = (uint32_t)num;
            return;
        }
    }
    *out_major = 10u;
    *out_minor = 220u + (uint32_t)vdev_idx;
}

static void vdev_fill_chr_statx(unsigned char sx[256], uint32_t major, uint32_t minor)
{
    memset(sx, 0, 256);
    uint32_t mask = 0x7ffu, blksize = 4096u, nlink = 1u;
    uint16_t mode = 0020666; /* S_IFCHR | 0666 */
    memcpy(sx, &mask, 4);
    memcpy(sx + 4, &blksize, 4);
    memcpy(sx + 16, &nlink, 4);
    memcpy(sx + 28, &mode, 2);
    memcpy(sx + 128, &major, 4);
    memcpy(sx + 132, &minor, 4);
}

long vdev_path_call(long number, long a[6], int vdev_idx)
{
    if (vdev_idx < 0 || vdev_idx >= g_payload_config.vdev_count)
        return -ENOENT;
    const struct vdev_entry *ve = &g_payload_config.vdevs[vdev_idx];
    uint32_t major = 10u;
    uint32_t minor = 220u;
    vdev_default_devnum(ve, vdev_idx, &major, &minor);

    switch (number) {
    case __NR_openat: {
        if ((a[2] & O_CREAT) && (a[2] & O_EXCL))
            return -EEXIST;
        if (a[2] & O_DIRECTORY)
            return -ENOTDIR;
        int cloexec = (a[2] & O_CLOEXEC) ? 1 : 0;
        if (ve->type == VDEV_TYPE_COMPAT32) {
            long fd = raw_syscall(__NR_eventfd2, 0, cloexec ? 02000000 /* EFD_CLOEXEC */ : 0,
                                  0, 0, 0, 0);
            if (fd < 0)
                fd = raw_syscall(__NR_openat, AT_FDCWD, (long)"/dev/null",
                                 O_RDONLY | (cloexec ? O_CLOEXEC : 0), 0, 0, 0);
            if (fd >= 0)
                vdev_compat32_fd_set((int)fd);
            return fd;
        }
        long fd = connect_unix_sock(ve->sock, (ve->type == VDEV_TYPE_TUN) ? 1 : cloexec);
        if (fd < 0)
            return fd;

        struct vdev_open_req req;
        memset(&req, 0, sizeof(req));
        req.pid = (uint32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
        req.tid = (uint32_t)raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
        req.uid = fake_ids_effective(0);
        req.gid = fake_ids_effective(1);
        req.vdev_type = (uint32_t)ve->type;
        req.flags = (uint32_t)a[2];
        size_t glen = strlen(ve->guest);
        if (glen >= sizeof(req.guest_path))
            glen = sizeof(req.guest_path) - 1;
        memcpy(req.guest_path, ve->guest, glen);

        long rc = vdev_send_msg((int)fd, VDEV_OP_OPEN, 0, 0, 0, &req, sizeof(req), NULL, 0);
        struct vdev_hdr hdr;
        struct vdev_open_rep rep;
        memset(&rep, 0, sizeof(rep));
        int rfds[2] = { -1, -1 };
        uint32_t nfds = 0;
        if (rc == 0)
            rc = vdev_recv_msg((int)fd, &hdr, &rep, sizeof(rep), rfds, 2, &nfds);
        if (rc < 0 || hdr.status < 0) {
            for (uint32_t i = 0; i < nfds; i++)
                raw_syscall(__NR_close, rfds[i], 0, 0, 0, 0, 0);
            raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
            return rc < 0 ? rc : hdr.status;
        }

        int guest_fd = (int)fd;
        int memfd = nfds > 0 ? rfds[0] : -1;
        if (ve->type == VDEV_TYPE_TUN) {
            /* Daemon sends a kernel AF_UNIX SOCK_SEQPACKET data FD via SCM_RIGHTS
             * so packet boundaries, epoll, O_NONBLOCK, dup and SCM_RIGHTS passing
             * work natively; close the ephemeral control socket immediately. */
            raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
            if (nfds < 1 || rfds[0] < 0) {
                for (uint32_t i = 0; i < nfds; i++)
                    raw_syscall(__NR_close, rfds[i], 0, 0, 0, 0, 0);
                return -EPROTO;
            }
            guest_fd = rfds[0];
            memfd = -1;
            for (uint32_t i = 1; i < nfds; i++)
                raw_syscall(__NR_close, rfds[i], 0, 0, 0, 0, 0);
            if (!cloexec)
                raw_syscall(__NR_fcntl, guest_fd, F_SETFD, 0, 0, 0, 0);
        } else {
            for (uint32_t i = 1; i < nfds; i++)
                raw_syscall(__NR_close, rfds[i], 0, 0, 0, 0, 0);
        }

        vdev_lock();
        int idx = -1;
        int32_t cur_pid = (int32_t)req.pid;
        for (int i = 0; i < VDEV_MAX_OPEN; i++) {
            if (!g_open_slots[i].active || g_open_slots[i].owner_pid != cur_pid) {
                idx = i;
                break;
            }
        }
        if (idx < 0) {
            vdev_unlock();
            if (memfd >= 0)
                raw_syscall(__NR_close, memfd, 0, 0, 0, 0, 0);
            raw_syscall(__NR_close, guest_fd, 0, 0, 0, 0, 0);
            return -EMFILE;
        }
        struct vdev_open_slot *s = &g_open_slots[idx];
        int was_active = s->active;
        if (was_active && s->threads && s->threads_cap > 0) {
            for (uint32_t i = 0; i < s->threads_cap; i++) {
                if (s->threads[i].bwr_scratch) {
                    svbox_internal_munmap(s->threads[i].bwr_scratch, VDEV_BWR_SCRATCH_CAP);
                }
            }
            svbox_internal_munmap(s->threads, (size_t)s->threads_cap * sizeof(struct vdev_thread_chan));
        }
        if (was_active && s->fda_entries) {
            svbox_internal_munmap(s->fda_entries, (size_t)VDEV_FDA_SLOTS * sizeof(struct vdev_fda_entry));
        }
        memset(s, 0, sizeof(*s));
        s->active = 1;
        s->vdev_idx = vdev_idx;
        s->fd = (int32_t)guest_fd;
        s->memfd = memfd;
        s->proc_id = rep.proc_id;
        s->major = rep.major ? rep.major : major;
        s->minor = rep.minor ? rep.minor : minor;
        s->memfd_size = rep.memfd_size;
        s->owner_pid = cur_pid;
        if (!was_active)
            __atomic_add_fetch(&g_vdev_open_count, 1, __ATOMIC_RELEASE);
        vdev_unlock();
        if (a[2] & O_NONBLOCK) {
            long fl = raw_syscall(__NR_fcntl, guest_fd, F_GETFL, 0, 0, 0, 0);
            if (fl >= 0)
                raw_syscall(__NR_fcntl, guest_fd, F_SETFL, fl | O_NONBLOCK, 0, 0, 0);
        }
        return guest_fd;
    }
    case __NR_newfstatat: {
        struct stat st;
        vdev_fill_chr_stat(&st, major, minor);
        if (!a[2])
            return -EFAULT;
        memcpy((void *)a[2], &st, sizeof(st));
        return 0;
    }
    case __NR_statx: {
        unsigned char sx[256];
        vdev_fill_chr_statx(sx, major, minor);
        if (!a[4])
            return -EFAULT;
        memcpy((void *)a[4], sx, sizeof(sx));
        return 0;
    }
    case __NR_faccessat:
    case __NR_faccessat2:
        if (a[2] & 1 /* X_OK */)
            return -EACCES;
        return 0;
    default:
        return -EPERM;
    }
}


#define SV_FIONREAD                0x541bu
#define SV_FIONBIO                 0x5421u
#define SV_TCGETS                  0x5401u
#define SV_TCSETS                  0x5402u
#define SV_TCSETSW                 0x5403u
#define SV_TCSETSF                 0x5404u
#define SV_TIOCGWINSZ              0x5413u
#define SV_TIOCSWINSZ              0x5414u
#define SV_TIOCMGET                0x5415u
#define SV_TIOCMBIS                0x5416u
#define SV_TIOCMBIC                0x5417u
#define SV_TIOCMSET                0x5418u
#define SV_USBDEVFS_CONTROL        0xc0185500u
#define SV_USBDEVFS_BULK           0xc0185502u
#define SV_USBDEVFS_SETINTERFACE   0x80085504u
#define SV_USBDEVFS_SETCONFIG      0x80045505u
#define SV_USBDEVFS_GETDRIVER      0x41045508u
#define SV_USBDEVFS_CLAIMIFACE     0x8004550fu
#define SV_USBDEVFS_RELEASEIFACE   0x80045510u
#define SV_USBDEVFS_CONNECTINFO    0x40085511u
#define SV_USBDEVFS_CLEAR_HALT     0x80045515u

struct sv_usbdevfs_ctrl {
    uint8_t  bRequestType;
    uint8_t  bRequest;
    uint16_t wValue;
    uint16_t wIndex;
    uint16_t wLength;
    uint32_t timeout;
    uint32_t _pad;
    uint64_t data;
};

struct sv_usbdevfs_bulk {
    uint32_t ep;
    uint32_t len;
    uint32_t timeout;
    uint32_t _pad;
    uint64_t data;
};

static int generic_chr_ioctl(struct vdev_open_slot *slot, unsigned long cmd, unsigned long arg, long *out)
{
    uint32_t c32 = (uint32_t)cmd;
    if (c32 == SV_FIONBIO || c32 == SV_FIONREAD)
        return 0; /* Let kernel run FIONBIO/FIONREAD directly on the stream socket FD. */

    int rpc_fd = vdev_get_thread_rpc_fd(slot);
    if (rpc_fd < 0) {
        *out = rpc_fd;
        return 1;
    }

    /* Special-case Linux usbfs transfers carrying an embedded userspace data pointer. */
    if (c32 == SV_USBDEVFS_CONTROL || c32 == SV_USBDEVFS_BULK) {
        if (!arg) {
            *out = -EFAULT;
            return 1;
        }
        uint64_t data_ptr = 0;
        uint32_t xfer_len = 0;
        int is_in = 0;
        uint8_t xhdr[24];
        memcpy(xhdr, (const void *)arg, 24);
        if (c32 == SV_USBDEVFS_CONTROL) {
            struct sv_usbdevfs_ctrl ct;
            memcpy(&ct, xhdr, sizeof(ct));
            is_in = (ct.bRequestType & 0x80u) != 0;
            xfer_len = ct.wLength;
            data_ptr = ct.data;
        } else {
            struct sv_usbdevfs_bulk bt;
            memcpy(&bt, xhdr, sizeof(bt));
            is_in = (bt.ep & 0x80u) != 0;
            xfer_len = bt.len;
            data_ptr = bt.data;
        }
        if (xfer_len > 4096u) {
            *out = -EINVAL;
            return 1;
        }
        if (xfer_len > 0 && !data_ptr) {
            *out = -EFAULT;
            return 1;
        }
        uint8_t buf[sizeof(struct vdev_ioctl_req) + 24 + 4096];
        struct vdev_ioctl_req *req = (struct vdev_ioctl_req *)buf;
        req->cmd = c32;
        req->arg = arg;
        req->in_len = 24u + (is_in ? 0u : xfer_len);
        req->out_len = is_in ? xfer_len : 0u;
        memcpy(buf + sizeof(*req), xhdr, 24);
        if (!is_in && xfer_len > 0)
            memcpy(buf + sizeof(*req) + 24, (const void *)(uintptr_t)data_ptr, xfer_len);
        long rc = vdev_send_msg(rpc_fd, VDEV_OP_IOCTL, slot->proc_id, 0, 0,
                           buf, (uint32_t)(sizeof(*req) + req->in_len), NULL, 0);
        struct vdev_hdr rep;
        if (rc == 0)
            rc = vdev_recv_msg(rpc_fd, &rep, buf, sizeof(buf), NULL, 0, NULL);
        if (rc < 0) {
            *out = rc;
            return 1;
        }
        if (rep.status < 0) {
            *out = rep.status;
            return 1;
        }
        if (is_in && xfer_len > 0 && rep.payload_len > 0) {
            uint32_t copy_n = rep.payload_len < xfer_len ? rep.payload_len : xfer_len;
            memcpy((void *)(uintptr_t)data_ptr, buf, copy_n);
        }
        *out = rep.status;
        return 1;
    }

    /* Special-case Linux DRM_IOCTL_VERSION carrying 3 embedded userspace string pointers. */
    if (c32 == SV_DRM_IOCTL_VERSION) {
        if (!arg) {
            *out = -EFAULT;
            return 1;
        }
        struct sv_drm_version ver;
        memcpy(&ver, (const void *)arg, sizeof(ver));
        uint8_t buf[sizeof(struct vdev_ioctl_req) + 1024];
        struct vdev_ioctl_req *req = (struct vdev_ioctl_req *)buf;
        req->cmd = c32;
        req->arg = arg;
        req->in_len = (uint32_t)sizeof(ver);
        req->out_len = 1024u;
        memcpy(buf + sizeof(*req), &ver, sizeof(ver));
        long rc = vdev_send_msg(rpc_fd, VDEV_OP_IOCTL, slot->proc_id, 0, 0,
                                buf, (uint32_t)(sizeof(*req) + sizeof(ver)), NULL, 0);
        struct vdev_hdr rep;
        if (rc == 0)
            rc = vdev_recv_msg(rpc_fd, &rep, buf, sizeof(buf), NULL, 0, NULL);
        if (rc < 0) {
            *out = rc;
            return 1;
        }
        if (rep.status < 0) {
            *out = rep.status;
            return 1;
        }
        if (rep.payload_len < sizeof(struct sv_drm_version)) {
            *out = -EPROTO;
            return 1;
        }
        struct sv_drm_version rver;
        memcpy(&rver, buf, sizeof(rver));
        size_t off = sizeof(rver);
        size_t nlen = (size_t)rver.name_len;
        size_t dlen = (size_t)rver.date_len;
        size_t desclen = (size_t)rver.desc_len;
        if (off + nlen <= rep.payload_len) {
            if (ver.name && ver.name_len > 0 && nlen > 0) {
                size_t cp = ver.name_len < nlen ? (size_t)ver.name_len : nlen;
                memcpy((void *)(uintptr_t)ver.name, buf + off, cp);
                if (ver.name_len > cp)
                    ((char *)(uintptr_t)ver.name)[cp] = '\0';
            }
            off += nlen;
        }
        if (off + dlen <= rep.payload_len) {
            if (ver.date && ver.date_len > 0 && dlen > 0) {
                size_t cp = ver.date_len < dlen ? (size_t)ver.date_len : dlen;
                memcpy((void *)(uintptr_t)ver.date, buf + off, cp);
                if (ver.date_len > cp)
                    ((char *)(uintptr_t)ver.date)[cp] = '\0';
            }
            off += dlen;
        }
        if (off + desclen <= rep.payload_len) {
            if (ver.desc && ver.desc_len > 0 && desclen > 0) {
                size_t cp = ver.desc_len < desclen ? (size_t)ver.desc_len : desclen;
                memcpy((void *)(uintptr_t)ver.desc, buf + off, cp);
                if (ver.desc_len > cp)
                    ((char *)(uintptr_t)ver.desc)[cp] = '\0';
            }
        }
        ver.version_major = rver.version_major;
        ver.version_minor = rver.version_minor;
        ver.version_patchlevel = rver.version_patchlevel;
        ver.name_len = rver.name_len;
        ver.date_len = rver.date_len;
        ver.desc_len = rver.desc_len;
        memcpy((void *)arg, &ver, sizeof(ver));
        *out = rep.status;
        return 1;
    }

    /* Per-open-DRM-file GEM PRIME FD <-> handle table (local to guest process).
     * Mirrors Linux drm_prime.c so Mesa dri_gbm / Xwayland / Chromium gbm_wrapper
     * can import a DMA-BUF/SvboxBufToken FD to a GEM handle and re-export it via
     * DRM_IOCTL_PRIME_HANDLE_TO_FD with zero IPC overhead. */
    if (slot->major == 226u &&
        (c32 == SV_DRM_IOCTL_PRIME_FD_TO_HANDLE ||
         c32 == SV_DRM_IOCTL_PRIME_HANDLE_TO_FD ||
         c32 == SV_DRM_IOCTL_GEM_CLOSE)) {
        if (!arg) {
            *out = -EFAULT;
            return 1;
        }
        if (c32 == SV_DRM_IOCTL_PRIME_FD_TO_HANDLE) {
            struct { uint32_t handle; uint32_t flags; int32_t fd; } ph;
            memcpy(&ph, (const void *)arg, sizeof(ph));
            if (ph.fd < 0) {
                *out = -EBADF;
                return 1;
            }
            long dfd = raw_syscall(__NR_fcntl, ph.fd, F_DUPFD_CLOEXEC, 3, 0, 0, 0);
            if (dfd < 0) {
                *out = dfd;
                return 1;
            }
            vdev_lock();
            if (!slot->drm_gems) {
                size_t bytes = (size_t)VDEV_DRM_GEM_CAP * sizeof(struct vdev_drm_gem_entry);
                long addr = svbox_internal_mmap(bytes, PROT_READ_ | PROT_WRITE_,
                                                MAP_PRIVATE_ | MAP_ANONYMOUS_, -1, 0);
                if (addr < 0) {
                    vdev_unlock();
                    raw_syscall(__NR_close, dfd, 0, 0, 0, 0, 0);
                    *out = -ENOMEM;
                    return 1;
                }
                struct vdev_drm_gem_entry *g = (struct vdev_drm_gem_entry *)(uintptr_t)addr;
                memset(g, 0, bytes);
                for (uint32_t i = 0; i < VDEV_DRM_GEM_CAP; i++) g[i].fd = -1;
                slot->drm_gems = g;
                slot->drm_gems_cap = VDEV_DRM_GEM_CAP;
            }
            uint32_t free_idx = slot->drm_gems_cap;
            for (uint32_t i = 0; i < slot->drm_gems_cap; i++) {
                if (slot->drm_gems[i].handle == 0) {
                    free_idx = i;
                    break;
                }
            }
            if (free_idx >= slot->drm_gems_cap) {
                vdev_unlock();
                raw_syscall(__NR_close, dfd, 0, 0, 0, 0, 0);
                *out = -ENOMEM;
                return 1;
            }
            uint32_t h = ++slot->drm_next_handle;
            if (h == 0) h = ++slot->drm_next_handle;
            slot->drm_gems[free_idx].handle = h;
            slot->drm_gems[free_idx].fd = (int32_t)dfd;
            vdev_unlock();
            ph.handle = h;
            memcpy((void *)arg, &ph, sizeof(ph));
            *out = 0;
            return 1;
        }
        if (c32 == SV_DRM_IOCTL_PRIME_HANDLE_TO_FD) {
            struct { uint32_t handle; uint32_t flags; int32_t fd; } ph;
            memcpy(&ph, (const void *)arg, sizeof(ph));
            int32_t stored_fd = -1;
            vdev_lock();
            if (slot->drm_gems && ph.handle != 0) {
                for (uint32_t i = 0; i < slot->drm_gems_cap; i++) {
                    if (slot->drm_gems[i].handle == ph.handle) {
                        stored_fd = slot->drm_gems[i].fd;
                        break;
                    }
                }
            }
            vdev_unlock();
            if (stored_fd < 0) {
                *out = -ENOENT;
                return 1;
            }
            long dup_cmd = (ph.flags & O_CLOEXEC) ? F_DUPFD_CLOEXEC : F_DUPFD;
            long nfd = raw_syscall(__NR_fcntl, stored_fd, dup_cmd, 3, 0, 0, 0);
            if (nfd < 0) {
                *out = nfd;
                return 1;
            }
            ph.fd = (int32_t)nfd;
            memcpy((void *)arg, &ph, sizeof(ph));
            *out = 0;
            return 1;
        }
        /* SV_DRM_IOCTL_GEM_CLOSE */
        struct { uint32_t handle; uint32_t pad; } gc;
        memcpy(&gc, (const void *)arg, sizeof(gc));
        int32_t close_fd = -1;
        vdev_lock();
        if (slot->drm_gems && gc.handle != 0) {
            for (uint32_t i = 0; i < slot->drm_gems_cap; i++) {
                if (slot->drm_gems[i].handle == gc.handle) {
                    close_fd = slot->drm_gems[i].fd;
                    slot->drm_gems[i].handle = 0;
                    slot->drm_gems[i].fd = -1;
                    break;
                }
            }
        }
        vdev_unlock();
        if (close_fd >= 0) {
            raw_syscall(__NR_close, close_fd, 0, 0, 0, 0, 0);
        }
        *out = 0;
        return 1;
    }

    uint32_t dir = (uint32_t)((c32 >> 30) & 3u);
    uint32_t sz = (uint32_t)((c32 >> 16) & 0x3fffu);
    uint32_t in_len = (dir & 1u) ? sz : 0u;
    uint32_t out_len = (dir & 2u) ? sz : 0u;

    /* Legacy Linux tty/termios and reversed-direction usbfs ioctl sizing. */
    switch (c32) {
    case SV_TCGETS:
        in_len = 0; out_len = 36; break;
    case SV_TCSETS:
    case SV_TCSETSW:
    case SV_TCSETSF:
        in_len = 36; out_len = 0; break;
    case SV_TIOCGWINSZ:
        in_len = 0; out_len = 8; break;
    case SV_TIOCSWINSZ:
        in_len = 8; out_len = 0; break;
    case SV_TIOCMGET:
        in_len = 0; out_len = 4; break;
    case SV_TIOCMBIS:
    case SV_TIOCMBIC:
    case SV_TIOCMSET:
        in_len = 4; out_len = 0; break;
    case SV_USBDEVFS_CLAIMIFACE:
    case SV_USBDEVFS_RELEASEIFACE:
    case SV_USBDEVFS_SETCONFIG:
    case SV_USBDEVFS_CLEAR_HALT:
        in_len = 4; out_len = 0; break;
    case SV_USBDEVFS_SETINTERFACE:
        in_len = 8; out_len = 0; break;
    case SV_USBDEVFS_GETDRIVER:
        in_len = 260; out_len = 260; break;
    case SV_USBDEVFS_CONNECTINFO:
        in_len = 0; out_len = 8; break;
    default:
        break;
    }

    if (in_len > 4096u || out_len > 4096u) {
        *out = -EINVAL;
        return 1;
    }

    uint8_t buf[sizeof(struct vdev_ioctl_req) + 4096];
    struct vdev_ioctl_req *req = (struct vdev_ioctl_req *)buf;
    req->cmd = c32;
    req->arg = arg;
    req->in_len = in_len;
    req->out_len = out_len;
    if (req->in_len > 0) {
        if (!arg) {
            *out = -EFAULT;
            return 1;
        }
        memcpy(buf + sizeof(*req), (const void *)arg, req->in_len);
    }
    long rc = vdev_send_msg(rpc_fd, VDEV_OP_IOCTL, slot->proc_id, 0, 0,
                       buf, (uint32_t)(sizeof(*req) + req->in_len), NULL, 0);
    struct vdev_hdr rep;
    if (rc == 0)
        rc = vdev_recv_msg(rpc_fd, &rep, buf, sizeof(buf), NULL, 0, NULL);
    if (rc < 0) {
        *out = rc;
        return 1;
    }
    if (rep.status < 0) {
        *out = rep.status;
        return 1;
    }
    if (out_len > 0 && rep.payload_len > 0) {
        if (!arg) {
            *out = -EFAULT;
            return 1;
        }
        uint32_t copy_n = rep.payload_len < out_len ? rep.payload_len : out_len;
        memcpy((void *)arg, buf, copy_n);
    }
    *out = rep.status;
    return 1;
}

static int tun_ioctl(struct vdev_open_slot *slot, unsigned long cmd, unsigned long arg, long *out)
{
    uint32_t c32 = (uint32_t)cmd;
    uint32_t in_len = 0, out_len = 0;
    switch (c32) {
    case SV_TUNSETIFF:
        in_len = 40; /* sizeof(struct ifreq) on LP64 */
        out_len = 40;
        break;
    case SV_TUNGETIFF:
        in_len = 0;
        out_len = 40;
        break;
    case SV_TUNSETQUEUE:
        in_len = 40;
        out_len = 0;
        break;
    case SV_TUNGETFEATURES:
    case SV_TUNGETVNETHDRSZ:
        in_len = 0;
        out_len = 4;
        break;
    case SV_TUNSETVNETHDRSZ:
        in_len = 4;
        out_len = 0;
        break;
    case SV_TUNSETPERSIST:
    case SV_TUNSETOWNER:
    case SV_TUNSETGROUP:
        in_len = 0;
        out_len = 0;
        break;
    default:
        /* Let kernel ioctls like FIONBIO/FIONREAD run directly on the SOCK_SEQPACKET FD. */
        return 0;
    }

    const struct vdev_entry *ve = &g_payload_config.vdevs[slot->vdev_idx];
    long ctl = connect_unix_sock(ve->sock, 1);
    if (ctl < 0) {
        *out = ctl;
        return 1;
    }
    uint8_t buf[sizeof(struct vdev_ioctl_req) + 64];
    struct vdev_ioctl_req *req = (struct vdev_ioctl_req *)buf;
    req->cmd = c32;
    req->arg = arg;
    req->in_len = in_len;
    req->out_len = out_len;
    if (in_len > 0) {
        if (!arg) {
            raw_syscall(__NR_close, ctl, 0, 0, 0, 0, 0);
            *out = -EFAULT;
            return 1;
        }
        memcpy(buf + sizeof(*req), (const void *)arg, in_len);
    }
    long rc = vdev_send_msg((int)ctl, VDEV_OP_IOCTL, slot->proc_id, 0, 0,
                       buf, (uint32_t)(sizeof(*req) + in_len), NULL, 0);
    struct vdev_hdr rep;
    if (rc == 0)
        rc = vdev_recv_msg((int)ctl, &rep, buf, sizeof(buf), NULL, 0, NULL);
    raw_syscall(__NR_close, ctl, 0, 0, 0, 0, 0);
    if (rc < 0) {
        *out = rc;
        return 1;
    }
    if (rep.status < 0) {
        *out = rep.status;
        return 1;
    }
    if (out_len > 0 && rep.payload_len > 0) {
        if (!arg) {
            *out = -EFAULT;
            return 1;
        }
        uint32_t copy_n = rep.payload_len < out_len ? rep.payload_len : out_len;
        memcpy((void *)arg, buf, copy_n);
    }
    *out = rep.status;
    return 1;
}

const char *vdev_fd_guest_path(int fd)
{
    if (!vdev_enabled() || fd < 0)
        return NULL;
    if (vdev_compat32_fd_has(fd)) {
        for (int i = 0; i < g_payload_config.vdev_count; i++) {
            if (g_payload_config.vdevs[i].type == VDEV_TYPE_COMPAT32)
                return g_payload_config.vdevs[i].guest;
        }
    }
    if (__atomic_load_n(&g_vdev_open_count, __ATOMIC_RELAXED) == 0)
        return NULL;
    int32_t pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    for (int i = 0; i < VDEV_MAX_OPEN; i++) {
        if (g_open_slots[i].active && g_open_slots[i].owner_pid == pid &&
            (slot_has_fd_locked(&g_open_slots[i], fd) || g_open_slots[i].memfd == fd)) {
            int idx = g_open_slots[i].vdev_idx;
            if (idx >= 0 && idx < g_payload_config.vdev_count)
                return g_payload_config.vdevs[idx].guest;
        }
    }
    return NULL;
}

const char *vdev_match_memfd(const char *path, size_t len)
{
    if (!vdev_enabled() || !path || len < 13)
        return NULL;
    if (strncmp(path, "/memfd:", 7) != 0)
        return NULL;
    size_t core = len;
    if (core > 10 && strncmp(path + core - 10, " (deleted)", 10) == 0)
        core -= 10;
    const char *name = path + 7;
    size_t nlen = core - 7;
    const char *base = NULL;
    size_t blen = 0;
    if (nlen > 6 && strncmp(name, "svbox-", 6) == 0) {
        base = name + 6;
        blen = nlen - 6;
    } else if (nlen > 5 && strncmp(name, "vdev-", 5) == 0) {
        base = name + 5;
        blen = nlen - 5;
    } else {
        return NULL;
    }
    for (int i = 0; i < g_payload_config.vdev_count; i++) {
        const char *vg = g_payload_config.vdevs[i].guest;
        const char *vbase = vg;
        for (const char *q = vg; *q; q++) {
            if (*q == '/')
                vbase = q + 1;
        }
        if (strlen(vbase) == blen && strncmp(vbase, base, blen) == 0)
            return vg;
    }
    return NULL;
}

/* Adopt a VDEV_TYPE_CHR socket FD received via cross-process SCM_RIGHTS
 * (e.g. X11 DRI3 xcb_dri3_open passing /dev/dri/renderD128 from Xwayland to
 * an X11 client) by matching getpeername() against configured --vdev sockets. */
static struct vdev_open_slot *vdev_try_adopt_fd(int fd)
{
    if (fd < 0 || !vdev_enabled())
        return NULL;
    struct vdev_sockaddr_un sa;
    uint32_t salen = (uint32_t)sizeof(sa);
    memset(&sa, 0, sizeof(sa));
    if (raw_syscall(__NR_getpeername, fd, (long)&sa, (long)&salen, 0, 0, 0) < 0)
        return NULL;
    if (sa.sun_family != AF_UNIX_ || salen <= 2u || sa.sun_path[0] != '/')
        return NULL;
    size_t plen = (size_t)(salen - 2u);
    if (plen >= sizeof(sa.sun_path))
        plen = sizeof(sa.sun_path) - 1u;
    sa.sun_path[plen] = '\0';

    int matched = -1;
    for (int i = 0; i < g_payload_config.vdev_count; i++) {
        if (g_payload_config.vdevs[i].type == VDEV_TYPE_CHR &&
            strcmp(sa.sun_path, g_payload_config.vdevs[i].sock) == 0) {
            matched = i;
            break;
        }
    }
    if (matched < 0)
        return NULL;

    const struct vdev_entry *ve = &g_payload_config.vdevs[matched];
    uint32_t major = 10u;
    uint32_t minor = 220u;
    vdev_default_devnum(ve, matched, &major, &minor);
    int32_t cur_pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);

    vdev_lock();
    for (int i = 0; i < VDEV_MAX_OPEN; i++) {
        if (g_open_slots[i].active && g_open_slots[i].owner_pid == cur_pid &&
            slot_has_fd_locked(&g_open_slots[i], fd)) {
            struct vdev_open_slot *existing = &g_open_slots[i];
            vdev_unlock();
            return existing;
        }
    }
    int idx = -1;
    for (int i = 0; i < VDEV_MAX_OPEN; i++) {
        if (!g_open_slots[i].active || g_open_slots[i].owner_pid != cur_pid) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        vdev_unlock();
        return NULL;
    }
    struct vdev_open_slot *s = &g_open_slots[idx];
    int was_active = s->active;
    if (was_active && s->threads && s->threads_cap > 0) {
        for (uint32_t i = 0; i < s->threads_cap; i++) {
            if (s->threads[i].bwr_scratch)
                svbox_internal_munmap(s->threads[i].bwr_scratch, VDEV_BWR_SCRATCH_CAP);
        }
        svbox_internal_munmap(s->threads, (size_t)s->threads_cap * sizeof(struct vdev_thread_chan));
    }
    if (was_active && s->fda_entries) {
        svbox_internal_munmap(s->fda_entries, (size_t)VDEV_FDA_SLOTS * sizeof(struct vdev_fda_entry));
    }
    memset(s, 0, sizeof(*s));
    s->active = 1;
    s->vdev_idx = matched;
    s->fd = (int32_t)fd;
    s->memfd = -1;
    s->proc_id = 0;
    s->major = major;
    s->minor = minor;
    s->owner_pid = cur_pid;
    if (!was_active)
        __atomic_add_fetch(&g_vdev_open_count, 1, __ATOMIC_RELEASE);
    vdev_unlock();
    return s;
}

static struct vdev_open_slot *vdev_find_or_adopt_sock_fd(int fd)
{
    struct vdev_open_slot *slot = find_slot_by_fd(fd);
    if (slot)
        return slot;
    struct stat kst;
    if (raw_syscall(__NR_fstat, fd, (long)&kst, 0, 0, 0, 0) == 0 &&
        (kst.st_mode & 0170000u) == 0140000u /* S_IFSOCK */) {
        return vdev_try_adopt_fd(fd);
    }
    return NULL;
}

int vdev_fd_call(long number, long a[6], long *out)
{
    if (!vdev_enabled())
        return 0;

    if (vdev_compat32_fd_call(number, a, out))
        return 1;

    if (number == __NR_ioctl) {
        struct vdev_open_slot *slot = find_slot_by_fd((int)a[0]);
        if (!slot) {
            uint32_t c32 = (uint32_t)a[1];
            uint32_t ioc_type = (c32 >> 8) & 0xffu;
            if (c32 != SV_FIONBIO && c32 != SV_FIONREAD && c32 != SV_TCGETS && ioc_type != 0x89u)
                slot = vdev_try_adopt_fd((int)a[0]);
        }
        if (!slot)
            return 0;
        const struct vdev_entry *ve = &g_payload_config.vdevs[slot->vdev_idx];
        if (ve->type == VDEV_TYPE_TUN)
            return tun_ioctl(slot, (unsigned long)a[1], (unsigned long)a[2], out);
        if (ve->type == VDEV_TYPE_BINDER) {
            *out = vdev_binder_ioctl(slot, (unsigned long)a[1], (unsigned long)a[2]);
            return 1;
        }
        return generic_chr_ioctl(slot, (unsigned long)a[1], (unsigned long)a[2], out);
    }

    if (number == __NR_mmap) {
        int fd = (int)a[4];
        if (fd < 0 || (a[3] & MAP_ANONYMOUS_))
            return 0;
        struct vdev_open_slot *slot = find_slot_by_fd(fd);
        if (!slot)
            return 0;
        if (slot->memfd < 0) {
            *out = -ENODEV;
            return 1;
        }
        uint64_t len = (uint64_t)a[1];
        if (slot->memfd_size && len > slot->memfd_size)
            len = slot->memfd_size;
        /* Map the daemon-backed memfd MAP_SHARED so daemon writes are visible immediately,
         * while preserving caller's MAP_FIXED / MAP_FIXED_NOREPLACE placement flags. */
        long mflags = MAP_SHARED_ | (a[3] & (0x10L /* MAP_FIXED */ | 0x100000L /* MAP_FIXED_NOREPLACE */));
        long addr = raw_syscall(__NR_mmap, a[0], (long)len, a[2] & (PROT_READ_ | PROT_WRITE_),
                                mflags, slot->memfd, a[5]);
        if ((addr == -ENOSYS || addr == -EOPNOTSUPP) && (mflags & 0x100000L)) {
            addr = raw_syscall(__NR_mmap, a[0], (long)len, a[2] & (PROT_READ_ | PROT_WRITE_),
                               mflags & ~0x100000L, slot->memfd, a[5]);
            if (addr >= 0 && (uint64_t)addr != (uint64_t)a[0]) {
                raw_syscall(__NR_munmap, addr, (long)len, 0, 0, 0, 0);
                addr = -EEXIST;
            }
        }
        if (addr < 0) {
            *out = addr;
            return 1;
        }
        slot->map_base = (uint64_t)addr;
        slot->map_len = len;
        if (slot->vdev_idx >= 0 && slot->vdev_idx < g_payload_config.vdev_count) {
            const struct vdev_entry *ve = &g_payload_config.vdevs[slot->vdev_idx];
            uint64_t rdev = ((uint64_t)(slot->major & 0xfffu) << 8) |
                            ((uint64_t)(slot->minor & 0xffu)) |
                            ((uint64_t)(slot->minor & ~0xffu) << 12);
            vma_track_add_guest((uintptr_t)addr, (size_t)len, (uint64_t)a[5],
                                rdev, (uint64_t)(0x50000u + (uint32_t)slot->vdev_idx),
                                ve->guest);
        }
        int rpc_fd = vdev_get_thread_rpc_fd(slot);
        if (rpc_fd >= 0) {
            struct vdev_mmap_req mreq = { (uint64_t)addr, len };
            struct vdev_hdr rep;
            if (vdev_send_msg(rpc_fd, VDEV_OP_MMAP, slot->proc_id, 0, 0, &mreq, sizeof(mreq), NULL, 0) == 0)
                vdev_recv_msg(rpc_fd, &rep, NULL, 0, NULL, 0, NULL);
        }
        *out = addr;
        return 1;
    }

    if (number == __NR_fstat) {
        struct vdev_open_slot *slot = vdev_find_or_adopt_sock_fd((int)a[0]);
        if (!slot)
            return 0;
        struct stat st;
        vdev_fill_chr_stat(&st, slot->major, slot->minor);
        if (!a[1]) {
            *out = -EFAULT;
            return 1;
        }
        memcpy((void *)a[1], &st, sizeof(st));
        *out = 0;
        return 1;
    }

    if (number == __NR_newfstatat && (a[3] & AT_EMPTY_PATH) && a[1] && ((const char *)a[1])[0] == '\0') {
        struct vdev_open_slot *slot = vdev_find_or_adopt_sock_fd((int)a[0]);
        if (!slot)
            return 0;
        struct stat st;
        vdev_fill_chr_stat(&st, slot->major, slot->minor);
        if (!a[2]) {
            *out = -EFAULT;
            return 1;
        }
        memcpy((void *)a[2], &st, sizeof(st));
        *out = 0;
        return 1;
    }

    if (number == __NR_statx && (a[2] & AT_EMPTY_PATH) && a[1] && ((const char *)a[1])[0] == '\0') {
        struct vdev_open_slot *slot = vdev_find_or_adopt_sock_fd((int)a[0]);
        if (!slot)
            return 0;
        unsigned char sx[256];
        vdev_fill_chr_statx(sx, slot->major, slot->minor);
        if (!a[4]) {
            *out = -EFAULT;
            return 1;
        }
        memcpy((void *)a[4], sx, sizeof(sx));
        *out = 0;
        return 1;
    }

    if (number == __NR_dup) {
        struct vdev_open_slot *slot = find_slot_by_fd((int)a[0]);
        if (!slot)
            return 0;
        long nfd = raw_syscall(__NR_dup, a[0], 0, 0, 0, 0, 0);
        if (nfd >= 0)
            slot_add_dup_fd(slot, (int)nfd);
        *out = nfd;
        return 1;
    }

    if (number == __NR_dup3) {
        struct vdev_open_slot *slot = find_slot_by_fd((int)a[0]);
        struct vdev_open_slot *target = find_slot_by_fd((int)a[1]);
        if (!slot && !target)
            return 0;
        if (target && (int)a[0] != (int)a[1]) {
            if (slot_detach_fd(target, (int)a[1]))
                close_slot(target);
        }
        long nfd = raw_syscall(__NR_dup3, a[0], a[1], a[2], 0, 0, 0);
        if (nfd >= 0 && slot)
            slot_add_dup_fd(slot, (int)nfd);
        *out = nfd;
        return 1;
    }

    if (number == __NR_fcntl && (a[1] == F_DUPFD || a[1] == F_DUPFD_CLOEXEC)) {
        struct vdev_open_slot *slot = find_slot_by_fd((int)a[0]);
        if (!slot)
            return 0;
        long nfd = raw_syscall(__NR_fcntl, a[0], a[1], a[2], 0, 0, 0);
        if (nfd >= 0)
            slot_add_dup_fd(slot, (int)nfd);
        *out = nfd;
        return 1;
    }

    if (number == __NR_close) {
        struct vdev_open_slot *slot = find_slot_by_fd((int)a[0]);
        if (!slot)
            return 0;
        if (slot_detach_fd(slot, (int)a[0]))
            close_slot(slot);
        *out = raw_syscall(__NR_close, a[0], 0, 0, 0, 0, 0);
        return 1;
    }

    return 0;
}
