/* SPDX-License-Identifier: MIT */
/* Generic userspace virtual Unix98 PTY client driver (--pty-sock PATH).
 *
 * Emulates /dev/ptmx, /dev/pts, /dev/pts/<N>, and /dev/tty backed by real
 * AF_UNIX SOCK_STREAM socketpairs from svbox-pty + a shared MAP_SHARED memfd
 * state table so poll/epoll/select/read/write/fork/exec/SCM_RIGHTS work
 * natively in the host kernel without requiring host /dev/ptmx access.
 * Supports TIOCPKT packet mode, canonical empty-line VEOF (Ctrl-D), VMIN/VTIME
 * non-canonical timed reads, job-control SIGTTIN/SIGTTOU/TOSTOP, live TIOCOUTQ,
 * TCSETSW/TCSBRK output drain, and TCXONC flow control. */
#include <asm/unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>

#include "vpty.h"
#include "pty_proto.h"
#include "config.h"
#include "fake_ids.h"
#include "hook_runtime.h"
#include "payload_util.h"
#include "sigsafe_lock.h"
#include "syscall_nums.h"

#define VPTY_ROLE_NONE    0u
#define VPTY_ROLE_MASTER  1u
#define VPTY_ROLE_SLAVE   2u
#define VPTY_ROLE_PTS_DIR 3u

#define VPTY_FD_CACHE_MAX 64u

struct vpty_fd_entry {
    int32_t  fd;
    int32_t  ptn;
    uint32_t generation;
    uint8_t  role;
    uint8_t  _pad[3];
    uint32_t dir_pos; /* getdents64 cursor for VPTY_ROLE_PTS_DIR */
};

struct vpty_sockaddr_un {
    uint16_t sun_family;
    char     sun_path[108];
};

struct vpty_iovec {
    void  *iov_base;
    size_t iov_len;
};

struct vpty_msghdr {
    void              *msg_name;
    uint32_t           msg_namelen;
    uint32_t           _pad0;
    struct vpty_iovec *msg_iov;
    size_t             msg_iovlen;
    void              *msg_control;
    size_t             msg_controllen;
    int                msg_flags;
    int                _pad1;
};

struct vpty_cmsghdr {
    size_t cmsg_len;
    int    cmsg_level;
    int    cmsg_type;
};

struct vpty_pollfd {
    int   fd;
    short events;
    short revents;
};

struct vpty_timespec {
    long tv_sec;
    long tv_nsec;
};

struct vpty_sigaction {
    uint64_t sa_handler;
    uint64_t sa_flags;
    uint64_t sa_restorer;
    uint64_t sa_mask;
};

#define VPTY_ALIGN8(x)     (((x) + 7ul) & ~7ul)
#define VPTY_CMSG_SPACE(n) (VPTY_ALIGN8(sizeof(struct vpty_cmsghdr)) + VPTY_ALIGN8(n))

static struct vpty_shm *g_vpty_shm;
static struct vpty_fd_entry g_vpty_fds[VPTY_FD_CACHE_MAX];
static uint32_t g_vpty_fd_count;
static struct svbox_sigsafe_lock g_vpty_lock;

static inline void vpty_lock(void) { svbox_sigsafe_lock(&g_vpty_lock); }
static inline void vpty_unlock(void) { svbox_sigsafe_unlock(&g_vpty_lock); }

void vpty_post_fork(void)
{
    svbox_sigsafe_lock_reset(&g_vpty_lock);
}

static size_t vpty_shm_bytes(void)
{
    return (sizeof(struct vpty_shm) + 4095u) & ~4095u;
}

static inline void vpty_shm_lock(struct vpty_shm *s)
{
    int spins = 0;
    while (__atomic_exchange_n(&s->lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        if (++spins > 1000) {
            raw_syscall(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
            spins = 0;
        }
    }
}

static inline void vpty_shm_unlock(struct vpty_shm *s)
{
    __atomic_store_n(&s->lock, 0u, __ATOMIC_RELEASE);
}

/* ---- Ephemeral AF_UNIX RPC helpers (0 persistent FDs kept open) ---- */

static long vpty_connect_ctl(void)
{
    const char *path = g_payload_config.pty_sock;
    if (!path[0])
        return -ENOENT;
    struct vpty_sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = SV_AF_UNIX;
    size_t len = strlen(path);
    if (len >= sizeof(sa.sun_path))
        return -ENAMETOOLONG;
    memcpy(sa.sun_path, path, len + 1);

    long rc = -ENOENT;
    for (int attempt = 0; attempt < 25; attempt++) {
        long fd = raw_syscall(__NR_socket, SV_AF_UNIX, SV_SOCK_STREAM | SV_SOCK_CLOEXEC, 0, 0, 0, 0);
        if (fd < 0)
            return fd;
        rc = raw_syscall(__NR_connect, fd, (long)&sa,
                         (long)(sizeof(sa.sun_family) + len + 1), 0, 0, 0);
        if (rc == 0)
            return fd;
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        if (rc != -ECONNREFUSED && rc != -EAGAIN && rc != -EINTR)
            return rc;
        struct vpty_timespec ts = { 0, 2000000 }; /* 2 ms */
        raw_syscall(__NR_nanosleep, (long)&ts, 0, 0, 0, 0, 0);
    }
    return rc;
}

static long vpty_send_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        struct vpty_iovec iov = { (void *)(p + sent), len - sent };
        struct vpty_msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        long n = raw_syscall(__NR_sendmsg, fd, (long)&msg, SV_MSG_NOSIGNAL, 0, 0, 0);
        if (n == -EINTR)
            continue;
        if (n <= 0)
            return n < 0 ? n : -EPIPE;
        sent += (size_t)n;
    }
    return 0;
}

static long vpty_recv_all(int fd, void *buf, size_t len, int *out_fd)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    if (out_fd)
        *out_fd = -1;
    while (got < len) {
        struct vpty_iovec iov = { p + got, len - got };
        struct vpty_msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        unsigned char cbuf[VPTY_CMSG_SPACE(sizeof(int) * 4)];
        if (out_fd && *out_fd < 0) {
            memset(cbuf, 0, sizeof(cbuf));
            msg.msg_control = cbuf;
            msg.msg_controllen = sizeof(cbuf);
        }
        long n = raw_syscall(__NR_recvmsg, fd, (long)&msg, SV_MSG_CMSG_CLOEXEC, 0, 0, 0);
        if (n == -EINTR)
            continue;
        if (n <= 0)
            return n < 0 ? n : -EPIPE;
        if (out_fd && msg.msg_controllen >= sizeof(struct vpty_cmsghdr)) {
            size_t off = 0;
            while (off + sizeof(struct vpty_cmsghdr) <= msg.msg_controllen) {
                struct vpty_cmsghdr *c = (struct vpty_cmsghdr *)(cbuf + off);
                if (c->cmsg_len < sizeof(struct vpty_cmsghdr) || off + c->cmsg_len > msg.msg_controllen)
                    break;
                if (c->cmsg_level == SV_SOL_SOCKET && c->cmsg_type == SV_SCM_RIGHTS) {
                    size_t doff = VPTY_ALIGN8(sizeof(struct vpty_cmsghdr));
                    size_t nf = (c->cmsg_len - doff) / sizeof(int);
                    const int *rfds = (const int *)(cbuf + off + doff);
                    for (size_t i = 0; i < nf; i++) {
                        if (*out_fd < 0)
                            *out_fd = rfds[i];
                        else
                            raw_syscall(__NR_close, rfds[i], 0, 0, 0, 0, 0);
                    }
                }
                off += VPTY_ALIGN8(c->cmsg_len);
            }
        }
        got += (size_t)n;
    }
    return 0;
}

static long vpty_rpc(const struct vpty_msg *req, struct vpty_msg *rep, int *out_fd)
{
    if (out_fd)
        *out_fd = -1;
    long cfd = vpty_connect_ctl();
    if (cfd < 0)
        return cfd;
    long rc = vpty_send_all((int)cfd, req, sizeof(*req));
    if (rc == 0)
        rc = vpty_recv_all((int)cfd, rep, sizeof(*rep), out_fd);
    raw_syscall(__NR_close, cfd, 0, 0, 0, 0, 0);
    if (rc < 0) {
        if (out_fd && *out_fd >= 0) {
            raw_syscall(__NR_close, *out_fd, 0, 0, 0, 0, 0);
            *out_fd = -1;
        }
        return rc;
    }
    if (rep->magic != VPTY_PROTO_MAGIC) {
        if (out_fd && *out_fd >= 0) {
            raw_syscall(__NR_close, *out_fd, 0, 0, 0, 0, 0);
            *out_fd = -1;
        }
        return -EPROTO;
    }
    if (rep->status < 0) {
        if (out_fd && *out_fd >= 0) {
            raw_syscall(__NR_close, *out_fd, 0, 0, 0, 0, 0);
            *out_fd = -1;
        }
        return rep->status;
    }
    return 0;
}

static struct vpty_shm *vpty_ensure_shm(void)
{
    struct vpty_shm *s = __atomic_load_n(&g_vpty_shm, __ATOMIC_ACQUIRE);
    if (s)
        return s;
    if (!vpty_enabled())
        return NULL;
    struct vpty_msg req, rep;
    memset(&req, 0, sizeof(req));
    memset(&rep, 0, sizeof(rep));
    req.magic = VPTY_PROTO_MAGIC;
    req.op = VPTY_OP_GET_SHM;
    int mfd = -1;
    if (vpty_rpc(&req, &rep, &mfd) < 0 || mfd < 0)
        return NULL;
    size_t sz = vpty_shm_bytes();
    long addr = svbox_internal_mmap(sz, SV_PROT_READ | SV_PROT_WRITE, SV_MAP_SHARED, mfd, 0);
    raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
    if (addr < 0 && addr >= -4095)
        return NULL;
    struct vpty_shm *cand = (struct vpty_shm *)(uintptr_t)addr;
    if (cand->magic != VPTY_PROTO_MAGIC || cand->version != VPTY_PROTO_VERSION) {
        svbox_internal_munmap(cand, sz);
        return NULL;
    }
    hook_note_internal((uintptr_t)cand, sz);
    struct vpty_shm *exp = NULL;
    if (!__atomic_compare_exchange_n(&g_vpty_shm, &exp, cand, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        svbox_internal_munmap(cand, sz);
        return exp;
    }
    return cand;
}

/* ---- Per-process FD cache ---- */

static void vpty_cache_set(int fd, uint8_t role, int ptn, uint32_t gen)
{
    if (fd < 0)
        return;
    vpty_lock();
    int free_idx = -1;
    for (unsigned i = 0; i < VPTY_FD_CACHE_MAX; i++) {
        if (g_vpty_fds[i].role != VPTY_ROLE_NONE && g_vpty_fds[i].fd == fd) {
            g_vpty_fds[i].role = role;
            g_vpty_fds[i].ptn = ptn;
            g_vpty_fds[i].generation = gen;
            g_vpty_fds[i].dir_pos = 0;
            vpty_unlock();
            return;
        }
        if (g_vpty_fds[i].role == VPTY_ROLE_NONE && free_idx < 0)
            free_idx = (int)i;
    }
    if (free_idx >= 0) {
        g_vpty_fds[free_idx].fd = fd;
        g_vpty_fds[free_idx].role = role;
        g_vpty_fds[free_idx].ptn = ptn;
        g_vpty_fds[free_idx].generation = gen;
        g_vpty_fds[free_idx].dir_pos = 0;
        __atomic_fetch_add(&g_vpty_fd_count, 1u, __ATOMIC_RELEASE);
    }
    vpty_unlock();
}

void vpty_on_close(int fd)
{
    if (fd < 0 || !__atomic_load_n(&g_vpty_fd_count, __ATOMIC_ACQUIRE))
        return;
    vpty_lock();
    for (unsigned i = 0; i < VPTY_FD_CACHE_MAX; i++) {
        if (g_vpty_fds[i].role != VPTY_ROLE_NONE && g_vpty_fds[i].fd == fd) {
            g_vpty_fds[i].role = VPTY_ROLE_NONE;
            g_vpty_fds[i].fd = -1;
            g_vpty_fds[i].ptn = -1;
            g_vpty_fds[i].dir_pos = 0;
            __atomic_fetch_sub(&g_vpty_fd_count, 1u, __ATOMIC_RELEASE);
            break;
        }
    }
    vpty_unlock();
}

void vpty_on_close_range(unsigned first, unsigned last)
{
    if (first > last || !__atomic_load_n(&g_vpty_fd_count, __ATOMIC_ACQUIRE))
        return;
    vpty_lock();
    for (unsigned i = 0; i < VPTY_FD_CACHE_MAX; i++) {
        if (g_vpty_fds[i].role != VPTY_ROLE_NONE && g_vpty_fds[i].fd >= 0 &&
            (unsigned)g_vpty_fds[i].fd >= first && (unsigned)g_vpty_fds[i].fd <= last) {
            g_vpty_fds[i].role = VPTY_ROLE_NONE;
            g_vpty_fds[i].fd = -1;
            g_vpty_fds[i].ptn = -1;
            g_vpty_fds[i].dir_pos = 0;
            __atomic_fetch_sub(&g_vpty_fd_count, 1u, __ATOMIC_RELEASE);
        }
    }
    vpty_unlock();
}

void vpty_on_dup(int oldfd, int newfd)
{
    if (oldfd < 0 || newfd < 0 || oldfd == newfd)
        return;
    if (!__atomic_load_n(&g_vpty_fd_count, __ATOMIC_ACQUIRE))
        return;
    uint8_t role = VPTY_ROLE_NONE;
    int ptn = -1;
    uint32_t gen = 0;
    vpty_lock();
    for (unsigned i = 0; i < VPTY_FD_CACHE_MAX; i++) {
        if (g_vpty_fds[i].role != VPTY_ROLE_NONE && g_vpty_fds[i].fd == oldfd) {
            role = g_vpty_fds[i].role;
            ptn = g_vpty_fds[i].ptn;
            gen = g_vpty_fds[i].generation;
            break;
        }
    }
    vpty_unlock();
    if (role != VPTY_ROLE_NONE)
        vpty_cache_set(newfd, role, ptn, gen);
    else
        vpty_on_close(newfd);
}

static int vpty_cache_get(int fd, uint8_t *role_out, int *ptn_out, uint32_t *gen_out)
{
    if (fd < 0 || !__atomic_load_n(&g_vpty_fd_count, __ATOMIC_ACQUIRE))
        return 0;
    int found = 0;
    vpty_lock();
    for (unsigned i = 0; i < VPTY_FD_CACHE_MAX; i++) {
        if (g_vpty_fds[i].role != VPTY_ROLE_NONE && g_vpty_fds[i].fd == fd) {
            if (role_out) *role_out = g_vpty_fds[i].role;
            if (ptn_out) *ptn_out = g_vpty_fds[i].ptn;
            if (gen_out) *gen_out = g_vpty_fds[i].generation;
            found = 1;
            break;
        }
    }
    vpty_unlock();
    return found;
}

static int vpty_lookup_sock_inode(struct vpty_shm *shm, uint64_t dev, uint64_t ino,
                                  uint8_t *role_out, int *ptn_out, uint32_t *gen_out)
{
    if (!shm || !__atomic_load_n(&shm->active_count, __ATOMIC_ACQUIRE))
        return 0;
    for (unsigned i = 0; i < VPTY_MAX_SLOTS; i++) {
        struct vpty_slot *s = &shm->slots[i];
        if (!__atomic_load_n(&s->active, __ATOMIC_ACQUIRE))
            continue;
        if (s->master_ino == ino && s->master_dev == dev) {
            if (role_out) *role_out = VPTY_ROLE_MASTER;
            if (ptn_out) *ptn_out = (int)i;
            if (gen_out) *gen_out = s->generation;
            return 1;
        }
        uint32_t n = __atomic_load_n(&s->slave_ino_count, __ATOMIC_ACQUIRE);
        if (n > VPTY_MAX_SLAVE_INOS) n = VPTY_MAX_SLAVE_INOS;
        for (uint32_t k = 0; k < n; k++) {
            if (s->slave_ino[k] == ino && s->slave_dev[k] == dev) {
                if (role_out) *role_out = VPTY_ROLE_SLAVE;
                if (ptn_out) *ptn_out = (int)i;
                if (gen_out) *gen_out = s->generation;
                return 1;
            }
        }
    }
    return 0;
}

static int vpty_resolve_fd(int fd, uint8_t *role_out, int *ptn_out, struct vpty_shm **shm_out)
{
    if (fd < 0 || !vpty_enabled())
        return 0;
    uint8_t role = VPTY_ROLE_NONE;
    int ptn = -1;
    uint32_t gen = 0;
    if (vpty_cache_get(fd, &role, &ptn, &gen)) {
        if (role == VPTY_ROLE_PTS_DIR) {
            if (role_out) *role_out = role;
            if (ptn_out) *ptn_out = -1;
            if (shm_out) *shm_out = vpty_ensure_shm();
            return 1;
        }
        struct vpty_shm *shm = vpty_ensure_shm();
        if (shm && ptn >= 0 && (unsigned)ptn < VPTY_MAX_SLOTS &&
            __atomic_load_n(&shm->slots[ptn].active, __ATOMIC_ACQUIRE) &&
            shm->slots[ptn].generation == gen) {
            if (role_out) *role_out = role;
            if (ptn_out) *ptn_out = ptn;
            if (shm_out) *shm_out = shm;
            return 1;
        }
        vpty_on_close(fd);
    }

    struct stat st;
    if (raw_syscall(__NR_fstat, fd, (long)&st, 0, 0, 0, 0) != 0)
        return 0;
    if ((st.st_mode & S_IFMT) != 0140000u /* S_IFSOCK */)
        return 0;

    struct vpty_shm *shm = vpty_ensure_shm();
    if (!shm)
        return 0;
    if (!vpty_lookup_sock_inode(shm, (uint64_t)st.st_dev, (uint64_t)st.st_ino,
                                &role, &ptn, &gen))
        return 0;
    vpty_cache_set(fd, role, ptn, gen);
    if (role_out) *role_out = role;
    if (ptn_out) *ptn_out = ptn;
    if (shm_out) *shm_out = shm;
    return 1;
}

void vpty_bootstrap_stdio(void)
{
    if (!vpty_enabled())
        return;
    struct vpty_shm *shm = NULL;
    for (int f = 0; f <= 2; f++) {
        struct stat st;
        if (raw_syscall(__NR_fstat, f, (long)&st, 0, 0, 0, 0) != 0)
            continue;
        if ((st.st_mode & S_IFMT) != 0140000u /* S_IFSOCK */)
            continue;
        if (!shm) {
            shm = vpty_ensure_shm();
            if (!shm)
                return;
        }
        uint8_t role = VPTY_ROLE_NONE;
        int ptn = -1;
        uint32_t gen = 0;
        if (vpty_lookup_sock_inode(shm, (uint64_t)st.st_dev, (uint64_t)st.st_ino,
                                   &role, &ptn, &gen))
            vpty_cache_set(f, role, ptn, gen);
    }
}

/* ---- Path parsing & synthetic stat helpers ---- */

#define VPTY_PATH_NONE    0
#define VPTY_PATH_PTMX    1
#define VPTY_PATH_PTS_DIR 2
#define VPTY_PATH_PTS_NUM 3
#define VPTY_PATH_TTY     4

static int vpty_parse_path(const char *guest, int *ptn_out)
{
    if (!guest || guest[0] != '/')
        return VPTY_PATH_NONE;
    if (!strcmp(guest, "/dev/ptmx") || !strcmp(guest, "/dev/pts/ptmx"))
        return VPTY_PATH_PTMX;
    if (!strcmp(guest, "/dev/tty"))
        return VPTY_PATH_TTY;
    if (!strcmp(guest, "/dev/pts") || !strcmp(guest, "/dev/pts/"))
        return VPTY_PATH_PTS_DIR;
    if (!strncmp(guest, "/dev/pts/", 9)) {
        const char *p = guest + 9;
        if (*p < '0' || *p > '9')
            return VPTY_PATH_NONE;
        if (*p == '0' && p[1] != '\0')
            return VPTY_PATH_NONE;
        unsigned v = 0;
        while (*p >= '0' && *p <= '9') {
            v = v * 10u + (unsigned)(*p++ - '0');
            if (v >= VPTY_MAX_SLOTS)
                return VPTY_PATH_NONE;
        }
        if (*p != '\0')
            return VPTY_PATH_NONE;
        if (ptn_out) *ptn_out = (int)v;
        return VPTY_PATH_PTS_NUM;
    }
    return VPTY_PATH_NONE;
}

int vpty_match_path(const char *guest)
{
    return vpty_parse_path(guest, NULL) != VPTY_PATH_NONE;
}

static void vpty_fill_stat_or_statx(void *buf, int is_statx,
                                    uint32_t mode, uint32_t nlink,
                                    uint32_t uid, uint32_t gid,
                                    uint32_t dev_minor, uint64_t ino,
                                    uint32_t rdev_maj, uint32_t rdev_min)
{
    if (!buf)
        return;
    if (!is_statx) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        st.st_dev = dev_minor;
        st.st_ino = ino;
        st.st_mode = mode;
        st.st_nlink = nlink;
        st.st_uid = uid;
        st.st_gid = gid;
        st.st_rdev = (rdev_min & 0xffu) | ((uint64_t)rdev_maj << 8) |
                     ((uint64_t)(rdev_min & ~0xffu) << 12);
        st.st_blksize = 4096;
        memcpy(buf, &st, sizeof(st));
        return;
    }
    uint8_t sx[256];
    memset(sx, 0, sizeof(sx));
    uint32_t mask = 0x07ffu; /* STATX_BASIC_STATS */
    uint32_t blksize = 4096u;
    uint16_t smode = (uint16_t)mode;
    memcpy(sx + 0, &mask, 4);
    memcpy(sx + 4, &blksize, 4);
    memcpy(sx + 16, &nlink, 4);
    memcpy(sx + 20, &uid, 4);
    memcpy(sx + 24, &gid, 4);
    memcpy(sx + 28, &smode, 2);
    memcpy(sx + 32, &ino, 8);
    memcpy(sx + 128, &rdev_maj, 4);
    memcpy(sx + 132, &rdev_min, 4);
    memcpy(sx + 140, &dev_minor, 4);
    memcpy(buf, sx, sizeof(sx));
}

static long vpty_fill_statfs(uint64_t magic, void *buf)
{
    if (!buf)
        return -EFAULT;
    unsigned char sf[120];
    memset(sf, 0, sizeof(sf));
    uint64_t bsize = 4096ull;
    uint64_t namelen = 255ull;
    memcpy(sf + 0, &magic, 8);
    memcpy(sf + 8, &bsize, 8);
    memcpy(sf + 64, &namelen, 8);
    memcpy(sf + 72, &bsize, 8);
    memcpy(buf, sf, sizeof(sf));
    return 0;
}

static void vpty_apply_open_flags(int fd, int flags)
{
    if (!(flags & O_CLOEXEC))
        raw_syscall(__NR_fcntl, fd, F_SETFD, 0, 0, 0, 0);
    if (flags & O_NONBLOCK) {
        long fl = raw_syscall(__NR_fcntl, fd, F_GETFL, 0, 0, 0, 0);
        if (fl >= 0)
            raw_syscall(__NR_fcntl, fd, F_SETFL, fl | O_NONBLOCK, 0, 0, 0);
    }
}

/* ---- Open operations ---- */

static long vpty_open_master(int flags)
{
    struct vpty_shm *shm = vpty_ensure_shm();
    if (!shm)
        return -ENODEV;
    uint32_t ids[8];
    fake_ids_current(ids);
    struct vpty_msg req, rep;
    memset(&req, 0, sizeof(req));
    memset(&rep, 0, sizeof(rep));
    req.magic = VPTY_PROTO_MAGIC;
    req.op = VPTY_OP_OPEN_MASTER;
    req.uid = ids[1];
    req.gid = ids[5];
    req.flags = (uint32_t)flags;
    int mfd = -1;
    long rc = vpty_rpc(&req, &rep, &mfd);
    if (rc < 0)
        return rc;
    if (mfd < 0 || rep.ptn < 0 || (unsigned)rep.ptn >= VPTY_MAX_SLOTS) {
        if (mfd >= 0) raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
        return -EIO;
    }
    vpty_apply_open_flags(mfd, flags);
    uint32_t gen = shm->slots[rep.ptn].generation;
    vpty_cache_set(mfd, VPTY_ROLE_MASTER, rep.ptn, gen);
    return mfd;
}

static int vpty_find_local_slave_fd(struct vpty_shm *shm, int ptn, uint32_t gen)
{
    vpty_lock();
    for (unsigned i = 0; i < VPTY_FD_CACHE_MAX; i++) {
        if (g_vpty_fds[i].role == VPTY_ROLE_SLAVE &&
            g_vpty_fds[i].ptn == ptn && g_vpty_fds[i].generation == gen) {
            int f = g_vpty_fds[i].fd;
            vpty_unlock();
            long fl = raw_syscall(__NR_fcntl, f, F_GETFL, 0, 0, 0, 0);
            if (fl >= 0 && !(fl & O_NONBLOCK))
                return f;
            vpty_lock();
        }
    }
    vpty_unlock();

    for (int f = 0; f <= 2; f++) {
        struct stat st;
        if (raw_syscall(__NR_fstat, f, (long)&st, 0, 0, 0, 0) != 0)
            continue;
        if ((st.st_mode & S_IFMT) != 0140000u /* S_IFSOCK */)
            continue;
        uint8_t role = VPTY_ROLE_NONE;
        int fptn = -1;
        uint32_t fgen = 0;
        if (vpty_lookup_sock_inode(shm, (uint64_t)st.st_dev, (uint64_t)st.st_ino,
                                   &role, &fptn, &fgen) &&
            role == VPTY_ROLE_SLAVE && fptn == ptn && fgen == gen) {
            vpty_cache_set(f, role, fptn, fgen);
            long fl = raw_syscall(__NR_fcntl, f, F_GETFL, 0, 0, 0, 0);
            if (fl >= 0 && !(fl & O_NONBLOCK))
                return f;
        }
    }
    return -1;
}

static void vpty_maybe_acquire_ctty(struct vpty_shm *shm, int ptn, int flags)
{
    if (flags & O_NOCTTY)
        return;
    long pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    long sid = raw_syscall(__NR_getsid, 0, 0, 0, 0, 0, 0);
    if (pid <= 0 || sid != pid)
        return;
    long pg = raw_syscall(__NR_getpgid, 0, 0, 0, 0, 0, 0);
    vpty_shm_lock(shm);
    int has_other = 0;
    for (unsigned i = 0; i < VPTY_MAX_SLOTS; i++) {
        if (shm->slots[i].active && shm->slots[i].sid == (int32_t)sid) {
            has_other = 1;
            break;
        }
    }
    if (!has_other && shm->slots[ptn].active && shm->slots[ptn].sid == 0) {
        shm->slots[ptn].sid = (int32_t)sid;
        shm->slots[ptn].fg_pgrp = (int32_t)(pg > 0 ? pg : pid);
    }
    vpty_shm_unlock(shm);
}

static long vpty_open_slave(int ptn, int flags, int allow_local_dup)
{
    if (ptn < 0 || (unsigned)ptn >= VPTY_MAX_SLOTS)
        return -ENOENT;
    struct vpty_shm *shm = vpty_ensure_shm();
    if (!shm)
        return -ENODEV;
    struct vpty_slot *s = &shm->slots[ptn];
    if (!__atomic_load_n(&s->active, __ATOMIC_ACQUIRE))
        return -ENOENT;
    if (__atomic_load_n(&s->locked, __ATOMIC_ACQUIRE))
        return -EIO;
    uint32_t gen = s->generation;

    if (allow_local_dup && !(flags & O_NONBLOCK)) {
        int local = vpty_find_local_slave_fd(shm, ptn, gen);
        if (local >= 0) {
            long dup_cmd = (flags & O_CLOEXEC) ? F_DUPFD_CLOEXEC : F_DUPFD;
            long dfd = raw_syscall(__NR_fcntl, local, dup_cmd, 0, 0, 0, 0);
            if (dfd >= 0) {
                vpty_cache_set((int)dfd, VPTY_ROLE_SLAVE, ptn, gen);
                vpty_maybe_acquire_ctty(shm, ptn, flags);
                return dfd;
            }
        }
    }

    struct vpty_msg req, rep;
    memset(&req, 0, sizeof(req));
    memset(&rep, 0, sizeof(rep));
    req.magic = VPTY_PROTO_MAGIC;
    req.op = VPTY_OP_OPEN_SLAVE;
    req.ptn = ptn;
    req.flags = (uint32_t)flags;
    int sfd = -1;
    long rc = vpty_rpc(&req, &rep, &sfd);
    if (rc < 0)
        return rc;
    if (sfd < 0)
        return -EIO;
    vpty_apply_open_flags(sfd, flags);
    vpty_cache_set(sfd, VPTY_ROLE_SLAVE, ptn, s->generation);
    vpty_maybe_acquire_ctty(shm, ptn, flags);
    return sfd;
}

static long vpty_open_ctty(int flags)
{
    struct vpty_shm *shm = vpty_ensure_shm();
    if (!shm)
        return -ENXIO;
    long sid = raw_syscall(__NR_getsid, 0, 0, 0, 0, 0, 0);
    if (sid <= 0)
        return -ENXIO;
    int found_ptn = -1;
    for (unsigned i = 0; i < VPTY_MAX_SLOTS; i++) {
        if (__atomic_load_n(&shm->slots[i].active, __ATOMIC_ACQUIRE) &&
            shm->slots[i].sid == (int32_t)sid) {
            found_ptn = (int)i;
            break;
        }
    }
    if (found_ptn < 0)
        return -ENXIO;
    return vpty_open_slave(found_ptn, flags | O_NOCTTY, 1);
}

static long vpty_open_pts_dir(int flags)
{
    const char *host_dir = g_payload_config.root[0] ? g_payload_config.root : "/";
    int ofl = O_RDONLY | O_DIRECTORY | (flags & O_CLOEXEC);
    long fd = raw_syscall(__NR_openat, AT_FDCWD, (long)host_dir, ofl, 0, 0, 0);
    if (fd < 0)
        return fd;
    vpty_cache_set((int)fd, VPTY_ROLE_PTS_DIR, -1, 0);
    return fd;
}

/* ---- Path-based syscall dispatch ---- */

long vpty_path_call(long number, const char *guest, const long a[6])
{
    int ptn = -1;
    int kind = vpty_parse_path(guest, &ptn);
    if (kind == VPTY_PATH_NONE)
        return -ENOENT;

    if (number == __NR_openat || number == __NR_openat2) {
        int flags = 0;
        if (number == __NR_openat) {
            flags = (int)a[2];
        } else {
            if (!a[2]) return -EFAULT;
            uint64_t o2_flags = 0;
            memcpy(&o2_flags, (const void *)(uintptr_t)a[2], sizeof(o2_flags));
            flags = (int)o2_flags;
        }
        if (kind == VPTY_PATH_PTMX)
            return vpty_open_master(flags);
        if (kind == VPTY_PATH_PTS_DIR)
            return vpty_open_pts_dir(flags);
        if (kind == VPTY_PATH_PTS_NUM)
            return vpty_open_slave(ptn, flags, 1);
        if (kind == VPTY_PATH_TTY)
            return vpty_open_ctty(flags);
        return -ENOENT;
    }

    if (number == __NR_newfstatat || number == __NR_statx) {
        int is_statx = (number == __NR_statx);
        void *buf = (void *)(uintptr_t)(is_statx ? a[4] : a[2]);
        if (!buf)
            return -EFAULT;
        if (kind == VPTY_PATH_PTMX) {
            vpty_fill_stat_or_statx(buf, is_statx, 0020000u | 0666u, 1u, 0u, 0u,
                                    VPTY_DEV_DEV, VPTY_INO_PTMX, 5u, 2u);
            return 0;
        }
        if (kind == VPTY_PATH_TTY) {
            vpty_fill_stat_or_statx(buf, is_statx, 0020000u | 0666u, 1u, 0u, 0u,
                                    VPTY_DEV_DEV, VPTY_INO_TTY, 5u, 0u);
            return 0;
        }
        if (kind == VPTY_PATH_PTS_DIR) {
            vpty_fill_stat_or_statx(buf, is_statx, S_IFDIR | 0755u, 2u, 0u, 0u,
                                    VPTY_DEV_PTS, VPTY_INO_PTS_DIR, 0u, 0u);
            return 0;
        }
        struct vpty_shm *shm = vpty_ensure_shm();
        if (!shm || ptn < 0 || (unsigned)ptn >= VPTY_MAX_SLOTS ||
            !__atomic_load_n(&shm->slots[ptn].active, __ATOMIC_ACQUIRE))
            return -ENOENT;
        struct vpty_slot *s = &shm->slots[ptn];
        vpty_fill_stat_or_statx(buf, is_statx, 0020000u | (s->mode & 07777u), 1u,
                                s->uid, s->gid, VPTY_DEV_PTS,
                                VPTY_INO_PTS_BASE + (uint64_t)ptn, 136u, (uint32_t)ptn);
        return 0;
    }

    if (number == __NR_faccessat || number == __NR_faccessat2) {
        unsigned req = (unsigned)a[2] & 7u;
        if (kind == VPTY_PATH_PTMX || kind == VPTY_PATH_TTY)
            return (req & 1u /* X_OK */) ? -EACCES : 0;
        if (kind == VPTY_PATH_PTS_DIR) {
            if ((req & 2u /* W_OK */) &&
                fake_ids_effective(0) != 0 && !fake_ids_capable(1 /* CAP_DAC_OVERRIDE */))
                return -EACCES;
            return 0;
        }
        struct vpty_shm *shm = vpty_ensure_shm();
        if (!shm || ptn < 0 || (unsigned)ptn >= VPTY_MAX_SLOTS ||
            !__atomic_load_n(&shm->slots[ptn].active, __ATOMIC_ACQUIRE))
            return -ENOENT;
        return (req & 1u /* X_OK */) ? -EACCES : 0;
    }

    if (number == __NR_statfs) {
        uint64_t magic = (kind == VPTY_PATH_PTS_DIR || kind == VPTY_PATH_PTS_NUM)
                       ? VPTY_DEVPTS_MAGIC : VPTY_TMPFS_MAGIC;
        return vpty_fill_statfs(magic, (void *)(uintptr_t)a[1]);
    }

    if (number == __NR_fchmodat || number == __NR_fchmodat2) {
        if (kind == VPTY_PATH_PTS_NUM) {
            struct vpty_shm *shm = vpty_ensure_shm();
            if (!shm || ptn < 0 || (unsigned)ptn >= VPTY_MAX_SLOTS ||
                !__atomic_load_n(&shm->slots[ptn].active, __ATOMIC_ACQUIRE))
                return -ENOENT;
            shm->slots[ptn].mode = (uint32_t)a[2] & 07777u;
        }
        return 0;
    }

    if (number == __NR_fchownat) {
        if (kind == VPTY_PATH_PTS_NUM) {
            struct vpty_shm *shm = vpty_ensure_shm();
            if (!shm || ptn < 0 || (unsigned)ptn >= VPTY_MAX_SLOTS ||
                !__atomic_load_n(&shm->slots[ptn].active, __ATOMIC_ACQUIRE))
                return -ENOENT;
            if ((int32_t)a[2] >= 0) shm->slots[ptn].uid = (uint32_t)a[2];
            if ((int32_t)a[3] >= 0) shm->slots[ptn].gid = (uint32_t)a[3];
        }
        return 0;
    }

    if (number == __NR_readlinkat)
        return -EINVAL;

    return -EACCES;
}

/* ---- /dev/pts virtual getdents64 ---- */

static size_t vpty_fmt_u32(char *dst, uint32_t v)
{
    char tmp[12];
    int n = 0;
    do { tmp[n++] = (char)('0' + (v % 10u)); v /= 10u; } while (v && n < 12);
    for (int i = 0; i < n; i++)
        dst[i] = tmp[n - 1 - i];
    dst[n] = '\0';
    return (size_t)n;
}

static long vpty_pts_getdents64(int fd, void *buf, unsigned long count)
{
    if (!buf)
        return -EFAULT;
    if (count < 24u)
        return -EINVAL;
    struct vpty_shm *shm = vpty_ensure_shm();

    uint32_t pos = 0;
    vpty_lock();
    for (unsigned i = 0; i < VPTY_FD_CACHE_MAX; i++) {
        if (g_vpty_fds[i].role == VPTY_ROLE_PTS_DIR && g_vpty_fds[i].fd == fd) {
            pos = g_vpty_fds[i].dir_pos;
            break;
        }
    }
    vpty_unlock();

    uint8_t *out = (uint8_t *)buf;
    size_t written = 0;
    uint32_t total_idx = 3u + VPTY_MAX_SLOTS;

    while (pos < total_idx) {
        const char *name = NULL;
        char num_buf[16];
        uint64_t ino = 0;
        uint8_t dtype = 2u;
        if (pos == 0u) {
            name = ".";
            ino = VPTY_INO_PTS_DIR;
            dtype = 4u;
        } else if (pos == 1u) {
            name = "..";
            ino = VPTY_INO_PTS_DIR;
            dtype = 4u;
        } else if (pos == 2u) {
            name = "ptmx";
            ino = VPTY_INO_PTMX;
            dtype = 2u;
        } else {
            uint32_t ptn = pos - 3u;
            if (!shm || !__atomic_load_n(&shm->slots[ptn].active, __ATOMIC_ACQUIRE)) {
                pos++;
                continue;
            }
            vpty_fmt_u32(num_buf, ptn);
            name = num_buf;
            ino = VPTY_INO_PTS_BASE + ptn;
            dtype = 2u;
        }
        size_t nlen = strlen(name);
        size_t reclen = (19u + nlen + 1u + 7u) & ~7u;
        if (written + reclen > count) {
            if (written == 0)
                return -EINVAL;
            break;
        }
        uint64_t d_off = (uint64_t)(pos + 1u);
        uint16_t d_reclen = (uint16_t)reclen;
        memset(out + written, 0, reclen);
        memcpy(out + written + 0, &ino, 8);
        memcpy(out + written + 8, &d_off, 8);
        memcpy(out + written + 16, &d_reclen, 2);
        out[written + 18] = dtype;
        memcpy(out + written + 19, name, nlen + 1u);
        written += reclen;
        pos++;
    }

    vpty_lock();
    for (unsigned i = 0; i < VPTY_FD_CACHE_MAX; i++) {
        if (g_vpty_fds[i].role == VPTY_ROLE_PTS_DIR && g_vpty_fds[i].fd == fd) {
            g_vpty_fds[i].dir_pos = pos;
            break;
        }
    }
    vpty_unlock();
    return (long)written;
}

/* ---- Job-control SIGTTIN / SIGTTOU helper ---- */

static long vpty_check_bg_job(struct vpty_slot *s, int sig)
{
    int32_t sid = __atomic_load_n(&s->sid, __ATOMIC_ACQUIRE);
    int32_t fg = __atomic_load_n(&s->fg_pgrp, __ATOMIC_ACQUIRE);
    if (sid <= 0 || fg <= 0)
        return 0;
    long my_pg = raw_syscall(__NR_getpgid, 0, 0, 0, 0, 0, 0);
    if (my_pg <= 0 || (int32_t)my_pg == fg)
        return 0;
    long my_sid = raw_syscall(__NR_getsid, 0, 0, 0, 0, 0, 0);
    if ((int32_t)my_sid != sid)
        return 0;

    uint64_t sigmask = 0;
    raw_syscall(__NR_rt_sigprocmask, 0, 0, (long)&sigmask, 8, 0, 0);
    struct vpty_sigaction sa;
    memset(&sa, 0, sizeof(sa));
    raw_syscall(__NR_rt_sigaction, sig, 0, (long)&sa, 8, 0, 0);
    int blocked = (sigmask & (1ull << (unsigned)(sig - 1))) != 0;
    int ignored = (sa.sa_handler == 1ull /* SIG_IGN */);

    if (sig == 21 /* SIGTTIN */) {
        if (blocked || ignored)
            return -EIO;
    } else if (sig == 22 /* SIGTTOU */) {
        if (blocked || ignored)
            return 0;
    } else {
        return 0;
    }

    long krc = raw_syscall(__NR_kill, -my_pg, sig, 0, 0, 0, 0);
    if (krc < 0)
        return (sig == 21) ? -EIO : -EINTR;
    /* If SIG_DFL stopped us and a shell resumed us via tcsetpgrp() + SIGCONT
     * (or cleared TOSTOP), transparently allow the syscall to proceed just like
     * kernel -ERESTARTSYS without spurious -EINTR. */
    if (sa.sa_handler == 0ull) {
        int32_t fg_now = __atomic_load_n(&s->fg_pgrp, __ATOMIC_ACQUIRE);
        if (fg_now <= 0 || fg_now == (int32_t)my_pg)
            return 0;
        if (sig == 22 && !(__atomic_load_n(&s->tios.c_lflag, __ATOMIC_ACQUIRE) & VPTY_TOSTOP))
            return 0;
    }
    return -EINTR;
}

/* ---- Read/Write semantics (TIOCPKT, VEOF, VMIN/VTIME, SIGTTIN/SIGTTOU) ---- */

static long vpty_read_master(int fd, struct vpty_slot *s, uint8_t *buf, size_t count)
{
    uint32_t flags = __atomic_load_n(&s->flags, __ATOMIC_ACQUIRE);
    if (!(flags & VPTY_SF_PACKET))
        return raw_syscall(__NR_read, fd, (long)buf, (long)count, 0, 0, 0);
    if (count == 0)
        return 0;
    uint32_t ev = __atomic_exchange_n(&s->pkt_events, 0u, __ATOMIC_ACQ_REL);
    if (ev != 0u) {
        buf[0] = (uint8_t)(ev & 0xffu);
        return 1;
    }
    if (count < 2u)
        return 0;
    long n = raw_syscall(__NR_read, fd, (long)(buf + 1), (long)(count - 1u), 0, 0, 0);
    if (n > 0) {
        buf[0] = VPTY_PKT_DATA;
        return n + 1;
    }
    return n;
}

static long vpty_read_slave_once(int fd, struct vpty_shm *shm, struct vpty_slot *s,
                                 uint8_t *buf, size_t count)
{
    if (count == 0)
        return 0;
    /* Check if a canonical empty-line VEOF sentinel is pending at or ahead of slave_rx_bytes. */
    size_t req_len = count;
    int consume_eof_now = 0;
    uint64_t rx_before = 0;
    vpty_shm_lock(shm);
    rx_before = s->slave_rx_bytes;
    if (s->eof_tail != s->eof_head) {
        uint64_t eof_pos = s->eof_offsets[s->eof_tail & (VPTY_EOF_RING - 1u)];
        if (eof_pos == UINT64_MAX) {
            /* Previously drained inline with preceding data: emit deferred 0-byte EOF now. */
            s->eof_tail++;
            vpty_shm_unlock(shm);
            return 0;
        }
        if (rx_before == eof_pos) {
            consume_eof_now = 1;
        } else if (rx_before < eof_pos) {
            uint64_t rem = eof_pos - rx_before;
            if (rem < (uint64_t)req_len)
                req_len = (size_t)rem;
        }
    }
    vpty_shm_unlock(shm);

    if (consume_eof_now) {
        uint8_t dummy = 0;
        long d = raw_syscall(__NR_read, fd, (long)&dummy, 1, 0, 0, 0);
        if (d < 0)
            return d;
        vpty_shm_lock(shm);
        if (d == 1)
            s->slave_rx_bytes += 1u;
        if (s->eof_tail != s->eof_head)
            s->eof_tail++;
        vpty_shm_unlock(shm);
        return 0;
    }

    long n = raw_syscall(__NR_read, fd, (long)buf, (long)req_len, 0, 0, 0);
    if (n <= 0)
        return n;

    /* Handle VEOF arriving while we were already sleeping inside kernel read(). */
    vpty_shm_lock(shm);
    uint64_t start = s->slave_rx_bytes;
    s->slave_rx_bytes = start + (uint64_t)n;
    if (s->eof_tail != s->eof_head) {
        uint32_t tidx = s->eof_tail & (VPTY_EOF_RING - 1u);
        uint64_t eof_pos = s->eof_offsets[tidx];
        if (eof_pos != UINT64_MAX && eof_pos >= start && eof_pos < start + (uint64_t)n) {
            size_t before_eof = (size_t)(eof_pos - start);
            if (before_eof == 0) {
                /* First byte read was the VEOF sentinel itself. */
                s->eof_tail++;
                vpty_shm_unlock(shm);
                return 0;
            }
            /* Preceding bytes + VEOF sentinel arrived in one read: return preceding bytes now
             * and mark this VEOF as already-drained so the next read() returns 0 immediately. */
            s->eof_offsets[tidx] = UINT64_MAX;
            vpty_shm_unlock(shm);
            return (long)before_eof;
        }
    }
    vpty_shm_unlock(shm);
    return n;
}

static long vpty_read_slave(int fd, struct vpty_shm *shm, struct vpty_slot *s,
                            uint8_t *buf, size_t count)
{
    long jrc = vpty_check_bg_job(s, 21 /* SIGTTIN */);
    if (jrc < 0)
        return jrc;
    if (count == 0)
        return 0;

    uint32_t lflag = 0;
    uint8_t vmin = 1u, vtime = 0u;
    vpty_shm_lock(shm);
    lflag = s->tios.c_lflag;
    vmin = s->tios.c_cc[VPTY_VMIN];
    vtime = s->tios.c_cc[VPTY_VTIME];
    vpty_shm_unlock(shm);

    /* Fast path: canonical mode, or default raw (VMIN=1, VTIME=0), or O_NONBLOCK. */
    if ((lflag & VPTY_ICANON) || (vmin == 1u && vtime == 0u))
        return vpty_read_slave_once(fd, shm, s, buf, count);
    long fl = raw_syscall(__NR_fcntl, fd, F_GETFL, 0, 0, 0, 0);
    if (fl >= 0 && (fl & O_NONBLOCK))
        return vpty_read_slave_once(fd, shm, s, buf, count);

    /* Full POSIX 4-quadrant VMIN / VTIME non-canonical read semantics. */
    if (vmin == 0u) {
        struct vpty_pollfd pfd = { fd, 0x0001 /* POLLIN */, 0 };
        struct vpty_timespec ts = { (long)(vtime / 10u), (long)((vtime % 10u) * 100000000u) };
        long pr = raw_syscall(__NR_ppoll, (long)&pfd, 1, (long)&ts, 0, 0, 0);
        if (pr <= 0)
            return pr < 0 ? pr : 0;
        return vpty_read_slave_once(fd, shm, s, buf, count);
    }

    size_t target = vmin < count ? (size_t)vmin : count;
    size_t got = 0;
    while (got < target) {
        if (got > 0 && vtime > 0u) {
            struct vpty_pollfd pfd = { fd, 0x0001 /* POLLIN */, 0 };
            struct vpty_timespec ts = { (long)(vtime / 10u), (long)((vtime % 10u) * 100000000u) };
            long pr = raw_syscall(__NR_ppoll, (long)&pfd, 1, (long)&ts, 0, 0, 0);
            if (pr <= 0)
                return got > 0 ? (long)got : pr;
        }
        long n = vpty_read_slave_once(fd, shm, s, buf + got, count - got);
        if (n < 0)
            return got > 0 ? (long)got : n;
        if (n == 0)
            return (long)got;
        got += (size_t)n;
    }
    return (long)got;
}

/* ---- TTY ioctl implementation ---- */

static void vpty_send_ctl_op(uint32_t op, int ptn, uint32_t arg)
{
    struct vpty_msg req, rep;
    memset(&req, 0, sizeof(req));
    memset(&rep, 0, sizeof(rep));
    req.magic = VPTY_PROTO_MAGIC;
    req.op = op;
    req.ptn = ptn;
    req.arg = arg;
    (void)vpty_rpc(&req, &rep, NULL);
}

static void vpty_drain_output(struct vpty_slot *s)
{
    /* Wait up to 200 ms for svbox-pty to flush pending slave->master bytes. */
    for (int i = 0; i < 200; i++) {
        if (__atomic_load_n(&s->outq_bytes, __ATOMIC_ACQUIRE) == 0u ||
            __atomic_load_n(&s->stopped, __ATOMIC_ACQUIRE) != 0u)
            break;
        struct vpty_timespec ts = { 0, 1000000 }; /* 1 ms */
        raw_syscall(__NR_nanosleep, (long)&ts, 0, 0, 0, 0, 0);
    }
}

static void vpty_note_termios_pkt(struct vpty_slot *s, const struct vpty_termios2 *old_t,
                                  const struct vpty_termios2 *new_t)
{
    if (!(__atomic_load_n(&s->flags, __ATOMIC_ACQUIRE) & VPTY_SF_PACKET))
        return;
    uint32_t ev = VPTY_PKT_IOCTL;
    int old_stop = (old_t->c_iflag & VPTY_IXON) &&
                   old_t->c_cc[VPTY_VSTOP] == 0x13u && old_t->c_cc[VPTY_VSTART] == 0x11u;
    int new_stop = (new_t->c_iflag & VPTY_IXON) &&
                   new_t->c_cc[VPTY_VSTOP] == 0x13u && new_t->c_cc[VPTY_VSTART] == 0x11u;
    if (old_stop != new_stop)
        ev |= new_stop ? VPTY_PKT_DOSTOP : VPTY_PKT_NOSTOP;
    __atomic_fetch_or(&s->pkt_events, ev, __ATOMIC_RELEASE);
}

static long vpty_handle_ioctl(int fd, uint8_t role, int ptn, struct vpty_shm *shm,
                              unsigned long req, long arg)
{
    if (role == VPTY_ROLE_PTS_DIR)
        return -ENOTTY;
    if (!shm || ptn < 0 || (unsigned)ptn >= VPTY_MAX_SLOTS)
        return -EIO;
    struct vpty_slot *s = &shm->slots[ptn];
    uint32_t cmd = (uint32_t)req;

    switch (cmd) {
    case VPTY_TIOCGPTN: {
        if (role != VPTY_ROLE_MASTER) return -ENOTTY;
        if (!arg) return -EFAULT;
        uint32_t v = (uint32_t)ptn;
        memcpy((void *)(uintptr_t)arg, &v, sizeof(v));
        return 0;
    }
    case VPTY_TIOCSPTLCK: {
        if (role != VPTY_ROLE_MASTER) return -ENOTTY;
        if (!arg) return -EFAULT;
        int32_t v = 0;
        memcpy(&v, (const void *)(uintptr_t)arg, sizeof(v));
        __atomic_store_n(&s->locked, v ? 1 : 0, __ATOMIC_RELEASE);
        return 0;
    }
    case VPTY_TIOCGPTLCK: {
        if (role != VPTY_ROLE_MASTER) return -ENOTTY;
        if (!arg) return -EFAULT;
        int32_t v = __atomic_load_n(&s->locked, __ATOMIC_ACQUIRE);
        memcpy((void *)(uintptr_t)arg, &v, sizeof(v));
        return 0;
    }
    case VPTY_TIOCGPTPEER: {
        if (role != VPTY_ROLE_MASTER) return -ENOTTY;
        return vpty_open_slave(ptn, (int)arg, 0);
    }
    case VPTY_TCGETS: {
        if (!arg) return -EFAULT;
        vpty_shm_lock(shm);
        memcpy((void *)(uintptr_t)arg, &s->tios, 36u);
        vpty_shm_unlock(shm);
        return 0;
    }
    case VPTY_TCSETS:
    case VPTY_TCSETSW:
    case VPTY_TCSETSF: {
        if (!arg) return -EFAULT;
        if (role == VPTY_ROLE_SLAVE) {
            long jrc = vpty_check_bg_job(s, 22 /* SIGTTOU */);
            if (jrc < 0) return jrc;
        }
        if (cmd == VPTY_TCSETSW || cmd == VPTY_TCSETSF)
            vpty_drain_output(s);
        struct vpty_termios2 old_t, new_t;
        vpty_shm_lock(shm);
        old_t = s->tios;
        new_t = s->tios;
        memcpy(&new_t, (const void *)(uintptr_t)arg, 36u);
        s->tios = new_t;
        s->seq++;
        vpty_shm_unlock(shm);
        vpty_note_termios_pkt(s, &old_t, &new_t);
        if (cmd == VPTY_TCSETSF)
            vpty_send_ctl_op(VPTY_OP_FLUSH, ptn, 0u /* TCIFLUSH */);
        return 0;
    }
    case VPTY_TCGETS2: {
        if (!arg) return -EFAULT;
        vpty_shm_lock(shm);
        memcpy((void *)(uintptr_t)arg, &s->tios, sizeof(s->tios));
        vpty_shm_unlock(shm);
        return 0;
    }
    case VPTY_TCSETS2:
    case VPTY_TCSETSW2:
    case VPTY_TCSETSF2: {
        if (!arg) return -EFAULT;
        if (role == VPTY_ROLE_SLAVE) {
            long jrc = vpty_check_bg_job(s, 22 /* SIGTTOU */);
            if (jrc < 0) return jrc;
        }
        if (cmd == VPTY_TCSETSW2 || cmd == VPTY_TCSETSF2)
            vpty_drain_output(s);
        struct vpty_termios2 old_t, new_t;
        vpty_shm_lock(shm);
        old_t = s->tios;
        memcpy(&new_t, (const void *)(uintptr_t)arg, sizeof(new_t));
        s->tios = new_t;
        s->seq++;
        vpty_shm_unlock(shm);
        vpty_note_termios_pkt(s, &old_t, &new_t);
        if (cmd == VPTY_TCSETSF2)
            vpty_send_ctl_op(VPTY_OP_FLUSH, ptn, 0u /* TCIFLUSH */);
        return 0;
    }
    case VPTY_TIOCGWINSZ: {
        if (!arg) return -EFAULT;
        vpty_shm_lock(shm);
        memcpy((void *)(uintptr_t)arg, &s->winsz, sizeof(s->winsz));
        vpty_shm_unlock(shm);
        return 0;
    }
    case VPTY_TIOCSWINSZ: {
        if (!arg) return -EFAULT;
        struct vpty_winsize nw;
        memcpy(&nw, (const void *)(uintptr_t)arg, sizeof(nw));
        int changed = 0;
        int32_t fg = 0;
        vpty_shm_lock(shm);
        if (nw.ws_row != s->winsz.ws_row || nw.ws_col != s->winsz.ws_col ||
            nw.ws_xpixel != s->winsz.ws_xpixel || nw.ws_ypixel != s->winsz.ws_ypixel)
            changed = 1;
        s->winsz = nw;
        fg = s->fg_pgrp;
        s->seq++;
        vpty_shm_unlock(shm);
        if (changed && fg > 0)
            raw_syscall(__NR_kill, -(long)fg, 28 /* SIGWINCH */, 0, 0, 0, 0);
        return 0;
    }
    case VPTY_TIOCSCTTY: {
        if (role != VPTY_ROLE_SLAVE) return -ENOTTY;
        long sid = raw_syscall(__NR_getsid, 0, 0, 0, 0, 0, 0);
        long pg = raw_syscall(__NR_getpgid, 0, 0, 0, 0, 0, 0);
        vpty_shm_lock(shm);
        if (sid > 0) s->sid = (int32_t)sid;
        if (pg > 0) s->fg_pgrp = (int32_t)pg;
        vpty_shm_unlock(shm);
        return 0;
    }
    case VPTY_TIOCNOTTY: {
        long sid = raw_syscall(__NR_getsid, 0, 0, 0, 0, 0, 0);
        vpty_shm_lock(shm);
        if (s->sid == (int32_t)sid) {
            s->sid = 0;
            s->fg_pgrp = 0;
        }
        vpty_shm_unlock(shm);
        return 0;
    }
    case VPTY_TIOCGPGRP: {
        if (!arg) return -EFAULT;
        vpty_shm_lock(shm);
        int32_t pg = s->fg_pgrp;
        vpty_shm_unlock(shm);
        if (pg <= 0)
            pg = (int32_t)raw_syscall(__NR_getpgid, 0, 0, 0, 0, 0, 0);
        memcpy((void *)(uintptr_t)arg, &pg, sizeof(pg));
        return 0;
    }
    case VPTY_TIOCSPGRP: {
        if (!arg) return -EFAULT;
        if (role == VPTY_ROLE_SLAVE) {
            long jrc = vpty_check_bg_job(s, 22 /* SIGTTOU */);
            if (jrc < 0) return jrc;
        }
        int32_t pg = 0;
        memcpy(&pg, (const void *)(uintptr_t)arg, sizeof(pg));
        if (pg <= 0)
            return -EINVAL;
        vpty_shm_lock(shm);
        s->fg_pgrp = pg;
        vpty_shm_unlock(shm);
        return 0;
    }
    case VPTY_TIOCGSID: {
        if (!arg) return -EFAULT;
        vpty_shm_lock(shm);
        int32_t sid = s->sid;
        vpty_shm_unlock(shm);
        if (sid <= 0)
            sid = (int32_t)raw_syscall(__NR_getsid, 0, 0, 0, 0, 0, 0);
        memcpy((void *)(uintptr_t)arg, &sid, sizeof(sid));
        return 0;
    }
    case VPTY_TCFLSH: {
        vpty_send_ctl_op(VPTY_OP_FLUSH, ptn, (uint32_t)arg);
        return 0;
    }
    case VPTY_TCXONC: {
        if (arg == 0 || arg == 1)
            vpty_send_ctl_op(VPTY_OP_FLOW, ptn, (uint32_t)arg);
        return 0;
    }
    case VPTY_TCSBRK: {
        if (arg != 0)
            vpty_drain_output(s);
        return 0;
    }
    case VPTY_TIOCOUTQ: {
        if (!arg) return -EFAULT;
        int32_t qlen = (int32_t)__atomic_load_n(&s->outq_bytes, __ATOMIC_ACQUIRE);
        memcpy((void *)(uintptr_t)arg, &qlen, sizeof(qlen));
        return 0;
    }
    case VPTY_FIONREAD: {
        if (!arg) return -EFAULT;
        if (role == VPTY_ROLE_MASTER &&
            (__atomic_load_n(&s->flags, __ATOMIC_ACQUIRE) & VPTY_SF_PACKET) &&
            __atomic_load_n(&s->pkt_events, __ATOMIC_ACQUIRE) != 0u) {
            int avail = 1;
            memcpy((void *)(uintptr_t)arg, &avail, sizeof(avail));
            return 0;
        }
        long rc = raw_syscall(__NR_ioctl, fd, (long)VPTY_FIONREAD, arg, 0, 0, 0);
        if (rc == 0)
            return 0;
        struct vpty_pollfd pfd = { fd, 0x0001 /* POLLIN */, 0 };
        struct vpty_timespec zts = { 0, 0 };
        long pr = raw_syscall(__NR_ppoll, (long)&pfd, 1, (long)&zts, 0, 0, 0);
        int avail = (pr > 0 && (pfd.revents & 0x0001)) ? 1 : 0;
        memcpy((void *)(uintptr_t)arg, &avail, sizeof(avail));
        return 0;
    }
    case VPTY_FIONBIO: {
        if (!arg) return -EFAULT;
        int32_t on = 0;
        memcpy(&on, (const void *)(uintptr_t)arg, sizeof(on));
        long fl = raw_syscall(__NR_fcntl, fd, F_GETFL, 0, 0, 0, 0);
        if (fl < 0) return fl;
        long nfl = on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
        return raw_syscall(__NR_fcntl, fd, F_SETFL, nfl, 0, 0, 0);
    }
    case VPTY_TIOCPKT: {
        if (!arg) return -EFAULT;
        int32_t on = 0;
        memcpy(&on, (const void *)(uintptr_t)arg, sizeof(on));
        vpty_shm_lock(shm);
        if (on) {
            s->flags |= VPTY_SF_PACKET;
            s->pkt_events = 0;
        } else {
            s->flags &= ~VPTY_SF_PACKET;
            s->pkt_events = 0;
        }
        vpty_shm_unlock(shm);
        return 0;
    }
    case VPTY_TIOCGPKT: {
        if (!arg) return -EFAULT;
        int32_t on = (s->flags & VPTY_SF_PACKET) ? 1 : 0;
        memcpy((void *)(uintptr_t)arg, &on, sizeof(on));
        return 0;
    }
    case VPTY_TIOCEXCL:
        vpty_shm_lock(shm);
        s->flags |= VPTY_SF_EXCL;
        vpty_shm_unlock(shm);
        return 0;
    case VPTY_TIOCNXCL:
        vpty_shm_lock(shm);
        s->flags &= ~VPTY_SF_EXCL;
        vpty_shm_unlock(shm);
        return 0;
    case VPTY_TIOCGEXCL: {
        if (!arg) return -EFAULT;
        int32_t on = (s->flags & VPTY_SF_EXCL) ? 1 : 0;
        memcpy((void *)(uintptr_t)arg, &on, sizeof(on));
        return 0;
    }
    case VPTY_TIOCMGET: {
        if (!arg) return -EFAULT;
        int32_t bits = 0x002 | 0x004 | 0x020 | 0x040; /* DTR|RTS|CTS|CAR */
        memcpy((void *)(uintptr_t)arg, &bits, sizeof(bits));
        return 0;
    }
    case VPTY_TCSBRKP:
    case VPTY_TIOCMBIS:
    case VPTY_TIOCMBIC:
    case VPTY_TIOCMSET:
        return 0;
    default:
        return -ENOTTY;
    }
}

/* ---- Pre-dispatch FD hook ---- */

int vpty_fd_call(long number, const long a[6], long *out)
{
    if (!vpty_enabled())
        return 0;

    /* Ultra-fast read/write/readv/writev path: 1 atomic load skips all non-PTY processes! */
    if (number == __NR_read || number == __NR_write ||
        number == __NR_readv || number == __NR_writev) {
        if (!__atomic_load_n(&g_vpty_fd_count, __ATOMIC_RELAXED))
            return 0;
        uint8_t role = VPTY_ROLE_NONE;
        int ptn = -1;
        uint32_t gen = 0;
        if (!vpty_cache_get((int)a[0], &role, &ptn, &gen))
            return 0;
        if (role != VPTY_ROLE_MASTER && role != VPTY_ROLE_SLAVE)
            return 0;
        struct vpty_shm *shm = __atomic_load_n(&g_vpty_shm, __ATOMIC_ACQUIRE);
        if (!shm || ptn < 0 || (unsigned)ptn >= VPTY_MAX_SLOTS ||
            !__atomic_load_n(&shm->slots[ptn].active, __ATOMIC_ACQUIRE) ||
            shm->slots[ptn].generation != gen) {
            vpty_on_close((int)a[0]);
            return 0;
        }
        struct vpty_slot *s = &shm->slots[ptn];
        if (number == __NR_read) {
            if (!a[1] && a[2] > 0) {
                *out = -EFAULT;
                return 1;
            }
            if (role == VPTY_ROLE_MASTER)
                *out = vpty_read_master((int)a[0], s, (uint8_t *)(uintptr_t)a[1], (size_t)a[2]);
            else
                *out = vpty_read_slave((int)a[0], shm, s, (uint8_t *)(uintptr_t)a[1], (size_t)a[2]);
            return 1;
        }
        if (number == __NR_readv) {
            const struct vpty_iovec *iov = (const struct vpty_iovec *)(uintptr_t)a[1];
            int iovcnt = (int)a[2];
            if (iovcnt < 0) {
                *out = -EINVAL;
                return 1;
            }
            if (iovcnt == 0) {
                *out = 0;
                return 1;
            }
            if (!iov) {
                *out = -EFAULT;
                return 1;
            }
            if (role == VPTY_ROLE_MASTER &&
                !(__atomic_load_n(&s->flags, __ATOMIC_ACQUIRE) & VPTY_SF_PACKET))
                return 0;
            for (int i = 0; i < iovcnt; i++) {
                if (iov[i].iov_len > 0) {
                    if (!iov[i].iov_base) {
                        *out = -EFAULT;
                        return 1;
                    }
                    if (role == VPTY_ROLE_MASTER) {
                        uint32_t ev = __atomic_exchange_n(&s->pkt_events, 0u, __ATOMIC_ACQ_REL);
                        if (ev != 0u) {
                            ((uint8_t *)iov[i].iov_base)[0] = (uint8_t)(ev & 0xffu);
                            *out = 1;
                            return 1;
                        }
                        if (iov[i].iov_len == 1u && i + 1 < iovcnt) {
                            long n = raw_syscall(__NR_readv, (int)a[0], (long)(iov + i + 1),
                                                 (long)(iovcnt - i - 1), 0, 0, 0);
                            if (n > 0) {
                                ((uint8_t *)iov[i].iov_base)[0] = VPTY_PKT_DATA;
                                *out = n + 1;
                            } else {
                                *out = n;
                            }
                            return 1;
                        }
                        *out = vpty_read_master((int)a[0], s, (uint8_t *)iov[i].iov_base,
                                                iov[i].iov_len);
                    } else {
                        *out = vpty_read_slave((int)a[0], shm, s, (uint8_t *)iov[i].iov_base,
                                               iov[i].iov_len);
                    }
                    return 1;
                }
            }
            *out = 0;
            return 1;
        }
        /* __NR_write / __NR_writev on slave: enforce POSIX TOSTOP -> SIGTTOU for background pgrps. */
        if (role == VPTY_ROLE_SLAVE &&
            (__atomic_load_n(&s->tios.c_lflag, __ATOMIC_ACQUIRE) & VPTY_TOSTOP)) {
            long jrc = vpty_check_bg_job(s, 22 /* SIGTTOU */);
            if (jrc < 0) {
                *out = jrc;
                return 1;
            }
        }
        return 0;
    }

    if (number == __NR_ioctl) {
        uint32_t cmd = (uint32_t)a[1];
        if ((cmd & 0xff00u) != 0x5400u)
            return 0;
        uint8_t role = VPTY_ROLE_NONE;
        int ptn = -1;
        struct vpty_shm *shm = NULL;
        if (!vpty_resolve_fd((int)a[0], &role, &ptn, &shm))
            return 0;
        *out = vpty_handle_ioctl((int)a[0], role, ptn, shm, (unsigned long)a[1], a[2]);
        return 1;
    }

    if (number == __NR_getdents64) {
        uint8_t role = VPTY_ROLE_NONE;
        if (vpty_cache_get((int)a[0], &role, NULL, NULL) && role == VPTY_ROLE_PTS_DIR) {
            *out = vpty_pts_getdents64((int)a[0], (void *)(uintptr_t)a[1], (unsigned long)a[2]);
            return 1;
        }
        return 0;
    }

    if (number == __NR_lseek) {
        uint8_t role = VPTY_ROLE_NONE;
        if (vpty_cache_get((int)a[0], &role, NULL, NULL) && role == VPTY_ROLE_PTS_DIR) {
            if (a[2] == 0 /* SEEK_SET */ && a[1] >= 0) {
                vpty_lock();
                for (unsigned i = 0; i < VPTY_FD_CACHE_MAX; i++) {
                    if (g_vpty_fds[i].role == VPTY_ROLE_PTS_DIR && g_vpty_fds[i].fd == (int)a[0]) {
                        g_vpty_fds[i].dir_pos = (uint32_t)a[1];
                        break;
                    }
                }
                vpty_unlock();
                *out = a[1];
                return 1;
            }
            *out = 0;
            return 1;
        }
        return 0;
    }

    if (number == __NR_fstatfs) {
        uint8_t role = VPTY_ROLE_NONE;
        int ptn = -1;
        if (!vpty_resolve_fd((int)a[0], &role, &ptn, NULL))
            return 0;
        uint64_t magic = (role == VPTY_ROLE_MASTER) ? VPTY_TMPFS_MAGIC : VPTY_DEVPTS_MAGIC;
        *out = vpty_fill_statfs(magic, (void *)(uintptr_t)a[1]);
        return 1;
    }

    if (number == __NR_fchmod || number == __NR_fchown) {
        uint8_t role = VPTY_ROLE_NONE;
        int ptn = -1;
        struct vpty_shm *shm = NULL;
        if (!vpty_resolve_fd((int)a[0], &role, &ptn, &shm))
            return 0;
        if (role == VPTY_ROLE_SLAVE && shm && ptn >= 0 && (unsigned)ptn < VPTY_MAX_SLOTS) {
            if (number == __NR_fchmod) {
                shm->slots[ptn].mode = (uint32_t)a[1] & 07777u;
            } else {
                if ((int32_t)a[1] >= 0) shm->slots[ptn].uid = (uint32_t)a[1];
                if ((int32_t)a[2] >= 0) shm->slots[ptn].gid = (uint32_t)a[2];
            }
        }
        *out = 0;
        return 1;
    }

    return 0;
}

/* ---- Post-stat hook (rewrites S_IFSOCK fstat/statx(AT_EMPTY_PATH) with zero extra syscalls) ---- */

int vpty_post_stat(long number, const long a[6])
{
    int fd = -1;
    int is_statx = 0;
    void *buf = NULL;

    if (number == __NR_fstat) {
        fd = (int)a[0];
        buf = (void *)(uintptr_t)a[1];
    } else if (number == __NR_newfstatat && (a[3] & AT_EMPTY_PATH) && a[1] &&
               ((const char *)(uintptr_t)a[1])[0] == '\0' && (int)a[0] != AT_FDCWD) {
        fd = (int)a[0];
        buf = (void *)(uintptr_t)a[2];
    } else if (number == __NR_statx && (a[2] & AT_EMPTY_PATH) && a[1] &&
               ((const char *)(uintptr_t)a[1])[0] == '\0' && (int)a[0] != AT_FDCWD) {
        fd = (int)a[0];
        is_statx = 1;
        buf = (void *)(uintptr_t)a[4];
    } else {
        return 0;
    }
    if (fd < 0 || !buf)
        return 0;

    uint8_t role = VPTY_ROLE_NONE;
    int ptn = -1;
    uint32_t gen = 0;
    if (vpty_cache_get(fd, &role, &ptn, &gen) && role == VPTY_ROLE_PTS_DIR) {
        vpty_fill_stat_or_statx(buf, is_statx, S_IFDIR | 0755u, 2u, 0u, 0u,
                                VPTY_DEV_PTS, VPTY_INO_PTS_DIR, 0u, 0u);
        return 1;
    }

    uint32_t mode = 0;
    uint64_t dev = 0, ino = 0;
    if (!is_statx) {
        struct stat st;
        memcpy(&st, buf, sizeof(st));
        mode = st.st_mode;
        dev = (uint64_t)st.st_dev;
        ino = (uint64_t)st.st_ino;
    } else {
        uint16_t smode = 0;
        uint32_t dmaj = 0, dmin = 0;
        memcpy(&smode, (const uint8_t *)buf + 28, 2);
        memcpy(&ino, (const uint8_t *)buf + 32, 8);
        memcpy(&dmaj, (const uint8_t *)buf + 136, 4);
        memcpy(&dmin, (const uint8_t *)buf + 140, 4);
        mode = smode;
        dev = (dmin & 0xffu) | ((uint64_t)(dmaj & 0xfffu) << 8) |
              ((uint64_t)(dmin & ~0xffu) << 12) | ((uint64_t)(dmaj & ~0xfffu) << 32);
    }

    if ((mode & S_IFMT) != 0140000u /* S_IFSOCK */)
        return 0;

    struct vpty_shm *shm = vpty_ensure_shm();
    if (!shm)
        return 0;
    if (!vpty_lookup_sock_inode(shm, dev, ino, &role, &ptn, &gen))
        return 0;
    vpty_cache_set(fd, role, ptn, gen);
    if (role == VPTY_ROLE_MASTER) {
        vpty_fill_stat_or_statx(buf, is_statx, 0020000u | 0666u, 1u, 0u, 0u,
                                VPTY_DEV_DEV, VPTY_INO_PTMX, 5u, 2u);
        return 1;
    }
    if (role == VPTY_ROLE_SLAVE && ptn >= 0 && (unsigned)ptn < VPTY_MAX_SLOTS) {
        struct vpty_slot *s = &shm->slots[ptn];
        vpty_fill_stat_or_statx(buf, is_statx, 0020000u | (s->mode & 07777u), 1u,
                                s->uid, s->gid, VPTY_DEV_PTS,
                                VPTY_INO_PTS_BASE + (uint64_t)ptn, 136u, (uint32_t)ptn);
        return 1;
    }
    return 0;
}

/* ---- /proc/<self>/fd/<N> readlink resolution ---- */

int vpty_fd_guest_path(int fd, char *out, size_t cap)
{
    if (!vpty_enabled() || !out || cap < 16u)
        return -1;
    uint8_t role = VPTY_ROLE_NONE;
    int ptn = -1;
    if (!vpty_resolve_fd(fd, &role, &ptn, NULL))
        return -1;
    if (role == VPTY_ROLE_MASTER) {
        memcpy(out, "/dev/ptmx", 10u);
        return 0;
    }
    if (role == VPTY_ROLE_PTS_DIR) {
        memcpy(out, "/dev/pts", 9u);
        return 0;
    }
    if (role == VPTY_ROLE_SLAVE && ptn >= 0) {
        memcpy(out, "/dev/pts/", 9u);
        vpty_fmt_u32(out + 9, (uint32_t)ptn);
        return 0;
    }
    return -1;
}
