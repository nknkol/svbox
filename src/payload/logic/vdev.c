/* SPDX-License-Identifier: MIT */
/* Generic userspace virtual character-device proxy (--vdev GUEST:SOCK[:TYPE]).
 *
 * When a guest opens a configured virtual device path, svbox connects to the
 * external device daemon over AF_UNIX SOCK_STREAM and returns that live socket
 * FD to the guest so poll/epoll works natively in the kernel. For Binder
 * devices, per-thread RPC channels avoid contention between looper threads and
 * outgoing calls, while a shared memfd serves zero-copy transaction buffers. */
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include "syscall_nums.h"
#include "config.h"
#include "fake_ids.h"
#include "hook_runtime.h"
#include "payload_util.h"
#include "vdev.h"
#include "vdev_proto.h"
#include "net_proto.h"

#define AF_UNIX_          SV_AF_UNIX
#define SOCK_STREAM_      SV_SOCK_STREAM
#define SOCK_CLOEXEC_     SV_SOCK_CLOEXEC
#define SOL_SOCKET_       SV_SOL_SOCKET
#define SCM_RIGHTS_       SV_SCM_RIGHTS
#define MSG_DONTWAIT_     SV_MSG_DONTWAIT
#define MSG_NOSIGNAL_     SV_MSG_NOSIGNAL
#define MSG_CMSG_CLOEXEC_ SV_MSG_CMSG_CLOEXEC
#define PROT_READ_        SV_PROT_READ
#define PROT_WRITE_       SV_PROT_WRITE
#define MAP_SHARED_       SV_MAP_SHARED
#define MAP_PRIVATE_      SV_MAP_PRIVATE
#define MAP_ANONYMOUS_    SV_MAP_ANONYMOUS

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

#define VDEV_MAX_OPEN        32
#define VDEV_INIT_THREADS    256
#define VDEV_MAX_THREADS     4096
#define VDEV_BWR_STACK_CAP   8192u
#define VDEV_BWR_SCRATCH_CAP 262144u
#define VDEV_FDA_SLOTS       512u

struct vdev_thread_chan {
    int32_t tid;
    int32_t pid;
    int32_t rpc_fd;
    int32_t used;
    uint8_t *bwr_scratch; /* lazily cached 256 KiB scratch buffer for large BWR calls */
};

/* Per-transaction BINDER_TYPE_FDA file descriptors owned by the binder driver
 * until userspace frees the transaction buffer via BC_FREE_BUFFER (matching
 * Linux drivers/android/binder.c binder_transaction_buffer_release()). */
struct vdev_fda_entry {
    uint64_t buf_ptr;
    uint32_t fd_count;
    int32_t  fds[VDEV_MAX_FDS];
};

struct vdev_open_slot {
    int32_t active;
    int32_t vdev_idx;
    int32_t fd;          /* guest-visible notify socket FD */
    int32_t memfd;       /* backing shared memfd from daemon, or -1 */
    uint32_t proc_id;
    uint32_t major;
    uint32_t minor;
    uint32_t memfd_size;
    int32_t owner_pid;
    uint64_t map_base;
    uint64_t map_len;
    struct vdev_thread_chan *threads;
    uint32_t threads_cap;
    struct vdev_fda_entry *fda_entries;
};

static struct vdev_open_slot g_open_slots[VDEV_MAX_OPEN];
static volatile int g_vdev_lock = 0;
static volatile int g_vdev_open_count = 0;

/* In-process virtual compat32 ioctl/mmap helper device (VDEV_TYPE_COMPAT32,
 * e.g. --vdev /dev/tango32::compat32). Stored as an FD bitmap so open handles
 * survive fork() and dup/fcntl/close with zero socket IPC overhead. */
#define COMPAT32_MAX_FD      4096
#define COMPAT32_BIT_WORDS   (COMPAT32_MAX_FD / 64)
static uint64_t g_compat32_fd_bits[COMPAT32_BIT_WORDS];
static volatile int g_compat32_fd_count = 0;
static volatile int g_compat32_opened = 0;
static volatile uint64_t g_compat32_mmap_base = 0;
static volatile int g_compat32_mm_valid = 0;
static struct vdev_compat32_mm g_compat32_mm;

int vdev_compat32_active(void)
{
    return __atomic_load_n(&g_compat32_opened, __ATOMIC_ACQUIRE) != 0;
}

int vdev_compat32_get_mm(struct vdev_compat32_mm *out)
{
    if (!__atomic_load_n(&g_compat32_mm_valid, __ATOMIC_ACQUIRE))
        return 0;
    if (out)
        memcpy(out, &g_compat32_mm, sizeof(*out));
    return 1;
}

static inline int compat32_fd_has(int fd)
{
    if (fd < 0 || fd >= COMPAT32_MAX_FD)
        return 0;
    uint64_t w = __atomic_load_n(&g_compat32_fd_bits[fd >> 6], __ATOMIC_ACQUIRE);
    return (int)((w >> (fd & 63)) & 1ull);
}

static void compat32_fd_set(int fd)
{
    if (fd < 0 || fd >= COMPAT32_MAX_FD)
        return;
    __atomic_store_n(&g_compat32_opened, 1, __ATOMIC_RELEASE);
    uint64_t mask = 1ull << (fd & 63);
    uint64_t prev = __atomic_fetch_or(&g_compat32_fd_bits[fd >> 6], mask, __ATOMIC_RELEASE);
    if (!(prev & mask))
        __atomic_add_fetch(&g_compat32_fd_count, 1, __ATOMIC_RELEASE);
}

static void compat32_fd_clear(int fd)
{
    if (fd < 0 || fd >= COMPAT32_MAX_FD)
        return;
    uint64_t mask = 1ull << (fd & 63);
    uint64_t prev = __atomic_fetch_and(&g_compat32_fd_bits[fd >> 6], ~mask, __ATOMIC_RELEASE);
    if (prev & mask)
        __atomic_sub_fetch(&g_compat32_fd_count, 1, __ATOMIC_RELEASE);
}

#define SV_TANGO32_GET_VERSION           0x800474a0u
#define SV_TANGO32_SET_MM                0x406874a1u
#define SV_TANGO32_SET_MMAP_BASE         0x000074a2u
#define SV_TANGO32_COMPAT_IOCTL          0x400c74a3u
#define SV_TANGO32_COMPAT_SET_ROBUST     0x400874a4u
#define SV_TANGO32_COMPAT_GET_ROBUST     0x800874a5u
#define SV_TANGO32_COMPAT_GETDENTS64     0x401074a6u
#define SV_TANGO32_COMPAT_LSEEK          0xc01874a7u

#define SV_ASHMEM32_SET_SIZE             0x40047703u
#define SV_ASHMEM64_SET_SIZE             0x40087703u
#define SV_ASHMEM32_SET_PROT_MASK        0x40047705u
#define SV_ASHMEM64_SET_PROT_MASK        0x40087705u

struct sv_tango32_abi_version {
    uint16_t major;
    uint16_t minor;
};

struct sv_tango32_mm {
    uint64_t start_code;
    uint64_t end_code;
    uint64_t start_data;
    uint64_t end_data;
    uint64_t start_brk;
    uint64_t brk;
    uint64_t start_stack;
    uint64_t arg_start;
    uint64_t arg_end;
    uint64_t env_start;
    uint64_t env_end;
    uint64_t auxv;
    uint64_t auxv_size;
};

struct sv_tango32_compat_ioctl {
    uint32_t fd;
    uint32_t cmd;
    uint32_t arg;
};

struct sv_tango32_compat_robust_list {
    uint32_t head;
    uint32_t len;
};

struct sv_tango32_compat_getdents64 {
    uint32_t fd;
    uint32_t count;
    uint64_t dirp;
};

struct sv_tango32_compat_lseek {
    uint32_t fd;
    uint32_t whence;
    uint64_t offset;
    uint64_t result;
};

static long compat32_ioctl(unsigned long cmd, unsigned long arg)
{
    uint32_t c32 = (uint32_t)cmd;
    switch (c32) {
    case SV_TANGO32_GET_VERSION: {
        if (!arg)
            return -EFAULT;
        struct sv_tango32_abi_version ver = { 2u, 0u };
        memcpy((void *)arg, &ver, sizeof(ver));
        return 0;
    }
    case SV_TANGO32_SET_MM: {
        if (!arg)
            return -EFAULT;
        struct sv_tango32_mm mm;
        memcpy(&mm, (const void *)arg, sizeof(mm));
        g_compat32_mm.start_code  = mm.start_code;
        g_compat32_mm.end_code    = mm.end_code;
        g_compat32_mm.start_data  = mm.start_data;
        g_compat32_mm.end_data    = mm.end_data;
        g_compat32_mm.start_brk   = mm.start_brk;
        g_compat32_mm.brk         = mm.brk;
        g_compat32_mm.start_stack = mm.start_stack;
        g_compat32_mm.arg_start   = mm.arg_start;
        g_compat32_mm.arg_end     = mm.arg_end;
        g_compat32_mm.env_start   = mm.env_start;
        g_compat32_mm.env_end     = mm.env_end;
        __atomic_store_n(&g_compat32_mm_valid, 1, __ATOMIC_RELEASE);
        if (mm.auxv && mm.auxv_size > 0 && mm.auxv_size <= sizeof(g_payload_config.guest_auxv)) {
            memcpy(g_payload_config.guest_auxv, (const void *)(uintptr_t)mm.auxv, (size_t)mm.auxv_size);
            g_payload_config.guest_auxv_bytes = mm.auxv_size;
        }
        return 0;
    }
    case SV_TANGO32_SET_MMAP_BASE:
        __atomic_store_n(&g_compat32_mmap_base, (uint64_t)arg, __ATOMIC_RELEASE);
        return 0;
    case SV_TANGO32_COMPAT_IOCTL: {
        if (!arg)
            return -EFAULT;
        struct sv_tango32_compat_ioctl ci;
        memcpy(&ci, (const void *)arg, sizeof(ci));
        int tfd = (int)ci.fd;
        if (compat32_fd_has(tfd))
            return -ENOTTY;
        unsigned long tcmd = (unsigned long)ci.cmd;
        if (ci.cmd == SV_ASHMEM32_SET_SIZE)
            tcmd = SV_ASHMEM64_SET_SIZE;
        else if (ci.cmd == SV_ASHMEM32_SET_PROT_MASK)
            tcmd = SV_ASHMEM64_SET_PROT_MASK;
        return svbox_run_ioctl(tfd, tcmd, (unsigned long)ci.arg);
    }
    case SV_TANGO32_COMPAT_SET_ROBUST:
        if (!arg)
            return -EFAULT;
        return 0;
    case SV_TANGO32_COMPAT_GET_ROBUST: {
        if (!arg)
            return -EFAULT;
        struct sv_tango32_compat_robust_list rl = { 0u, 0u };
        memcpy((void *)arg, &rl, sizeof(rl));
        return 0;
    }
    case SV_TANGO32_COMPAT_GETDENTS64: {
        if (!arg)
            return -EFAULT;
        struct sv_tango32_compat_getdents64 gd;
        memcpy(&gd, (const void *)arg, sizeof(gd));
        if (!gd.dirp)
            return -EFAULT;
        return svbox_run_getdents64((int)gd.fd, (void *)(uintptr_t)gd.dirp, (unsigned long)gd.count);
    }
    case SV_TANGO32_COMPAT_LSEEK: {
        if (!arg)
            return -EFAULT;
        struct sv_tango32_compat_lseek ls;
        memcpy(&ls, (const void *)arg, sizeof(ls));
        long rc = raw_syscall(__NR_lseek, (long)(int32_t)ls.fd, (long)ls.offset,
                              (long)ls.whence, 0, 0, 0);
        if (rc < 0)
            return rc;
        ls.result = (uint64_t)rc;
        memcpy((void *)arg, &ls, sizeof(ls));
        return 0;
    }
    default:
        return -ENOTTY;
    }
}

static void vdev_lock(void)
{
    while (__sync_lock_test_and_set(&g_vdev_lock, 1)) {
        __asm__ volatile("yield" ::: "memory");
    }
}

static void vdev_unlock(void)
{
    __sync_lock_release(&g_vdev_lock);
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

static long send_msg(int fd, uint32_t op, uint32_t proc_id, uint64_t arg0, uint64_t arg1,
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

static long recv_msg(int fd, struct vdev_hdr *hdr, void *payload, uint32_t cap,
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

static struct vdev_open_slot *find_slot_by_fd(int fd)
{
    if (fd < 0 || __atomic_load_n(&g_vdev_open_count, __ATOMIC_RELAXED) == 0)
        return NULL;
    int32_t pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    for (int i = 0; i < VDEV_MAX_OPEN; i++) {
        if (g_open_slots[i].active && g_open_slots[i].fd == fd &&
            g_open_slots[i].owner_pid == pid)
            return &g_open_slots[i];
    }
    return NULL;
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

static int get_thread_rpc_fd_ex(struct vdev_open_slot *slot, int32_t *out_pid, int32_t *out_tid)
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
    long rc = send_msg((int)rfd, VDEV_OP_ATTACH_THREAD, slot->proc_id, 0, 0,
                       &req, sizeof(req), NULL, 0);
    struct vdev_hdr rep;
    if (rc == 0)
        rc = recv_msg((int)rfd, &rep, NULL, 0, NULL, 0, NULL);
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

static int get_thread_rpc_fd(struct vdev_open_slot *slot)
{
    return get_thread_rpc_fd_ex(slot, NULL, NULL);
}

static uint8_t *get_thread_bwr_scratch(struct vdev_open_slot *slot, int32_t pid, int32_t tid)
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

static void drop_thread_rpc_fd(struct vdev_open_slot *slot)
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

static void fill_chr_stat(struct stat *st, uint32_t major, uint32_t minor)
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

long vdev_path_call(long number, long a[6], int vdev_idx)
{
    if (vdev_idx < 0 || vdev_idx >= g_payload_config.vdev_count)
        return -ENOENT;
    const struct vdev_entry *ve = &g_payload_config.vdevs[vdev_idx];
    uint32_t major = 10;
    uint32_t minor = (ve->type == VDEV_TYPE_TUN) ? 200u :
                     (ve->type == VDEV_TYPE_COMPAT32) ? 239u :
                     (220u + (uint32_t)vdev_idx);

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
                compat32_fd_set((int)fd);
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

        long rc = send_msg((int)fd, VDEV_OP_OPEN, 0, 0, 0, &req, sizeof(req), NULL, 0);
        struct vdev_hdr hdr;
        struct vdev_open_rep rep;
        memset(&rep, 0, sizeof(rep));
        int rfds[2] = { -1, -1 };
        uint32_t nfds = 0;
        if (rc == 0)
            rc = recv_msg((int)fd, &hdr, &rep, sizeof(rep), rfds, 2, &nfds);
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
        fill_chr_stat(&st, major, minor);
        if (!a[2])
            return -EFAULT;
        memcpy((void *)a[2], &st, sizeof(st));
        return 0;
    }
    case __NR_statx: {
        unsigned char sx[256];
        memset(sx, 0, sizeof(sx));
        uint32_t mask = 0x7ff, blksize = 4096, nlink = 1;
        uint16_t mode = 0020666;
        memcpy(sx, &mask, 4);
        memcpy(sx + 4, &blksize, 4);
        memcpy(sx + 16, &nlink, 4);
        memcpy(sx + 28, &mode, 2);
        memcpy(sx + 128, &major, 4);
        memcpy(sx + 132, &minor, 4);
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

/* ---- Binder BINDER_WRITE_READ marshaler ---- */
static uint32_t binder_bc_arg_size(uint32_t cmd)
{
    return (cmd >> 16) & 0x3fffu;
}

static void slot_record_fda_fds(struct vdev_open_slot *slot, uint64_t buf_ptr,
                                const int32_t *fds, uint32_t count)
{
    if (!buf_ptr || !fds || count == 0)
        return;
    if (count > VDEV_MAX_FDS)
        count = VDEV_MAX_FDS;
    vdev_lock();
    struct vdev_fda_entry *tbl = slot->fda_entries;
    if (!tbl) {
        size_t bytes = (size_t)VDEV_FDA_SLOTS * sizeof(struct vdev_fda_entry);
        long addr = svbox_internal_mmap(bytes, PROT_READ_ | PROT_WRITE_,
                                        MAP_PRIVATE_ | MAP_ANONYMOUS_, -1, 0);
        if (addr < 0 && addr >= -4095) {
            vdev_unlock();
            return;
        }
        tbl = (struct vdev_fda_entry *)(uintptr_t)addr;
        __atomic_store_n(&slot->fda_entries, tbl, __ATOMIC_RELEASE);
    }
    int free_idx = -1;
    for (uint32_t i = 0; i < VDEV_FDA_SLOTS; i++) {
        if (tbl[i].buf_ptr == buf_ptr) {
            free_idx = (int)i;
            break;
        }
        if (tbl[i].buf_ptr == 0 && free_idx < 0)
            free_idx = (int)i;
    }
    if (free_idx >= 0) {
        tbl[free_idx].buf_ptr = buf_ptr;
        tbl[free_idx].fd_count = count;
        for (uint32_t j = 0; j < count; j++)
            tbl[free_idx].fds[j] = fds[j];
    }
    vdev_unlock();
}

static void slot_record_fda_from_br(struct vdev_open_slot *slot, const uint8_t *br, size_t br_len)
{
    uint64_t mb = slot->map_base;
    uint64_t me = mb + slot->map_len;
    if (!mb || me <= mb)
        return;
    size_t pos = 0;
    while (pos + 4 <= br_len) {
        uint32_t br_cmd = 0;
        memcpy(&br_cmd, br + pos, 4);
        uint32_t br_asz = binder_bc_arg_size(br_cmd);
        if (pos + 4 + br_asz > br_len)
            break;
        if ((br_cmd == SV_BR_TRANSACTION || br_cmd == SV_BR_REPLY) &&
            br_asz >= sizeof(struct sv_binder_transaction_data)) {
            struct sv_binder_transaction_data txn;
            memcpy(&txn, br + pos + 4, sizeof(txn));
            if (txn.offsets_size >= sizeof(uint64_t) && (txn.offsets_size & 7u) == 0 &&
                txn.data.ptr.buffer >= mb && txn.data.ptr.buffer <= me &&
                txn.data_size <= me - txn.data.ptr.buffer &&
                txn.data.ptr.offsets >= mb && txn.data.ptr.offsets <= me &&
                txn.offsets_size <= me - txn.data.ptr.offsets) {
                const uint8_t *data = (const uint8_t *)(uintptr_t)txn.data.ptr.buffer;
                const uint64_t *offs = (const uint64_t *)(uintptr_t)txn.data.ptr.offsets;
                size_t n_offs = (size_t)(txn.offsets_size / sizeof(uint64_t));
                int32_t fda_fds[VDEV_MAX_FDS];
                uint32_t fda_count = 0;
                for (size_t k = 0; k < n_offs; k++) {
                    uint64_t o = offs[k];
                    if (o > txn.data_size || txn.data_size - o < sizeof(struct sv_binder_fd_array_object))
                        continue;
                    uint32_t otype = 0;
                    memcpy(&otype, data + o, 4);
                    if (otype != SV_BINDER_TYPE_FDA)
                        continue;
                    struct sv_binder_fd_array_object fda;
                    memcpy(&fda, data + o, sizeof(fda));
                    if (fda.parent >= k || fda.parent >= n_offs)
                        continue;
                    uint64_t po = offs[fda.parent];
                    if (po > txn.data_size || txn.data_size - po < sizeof(struct sv_binder_buffer_object))
                        continue;
                    struct sv_binder_buffer_object bbo;
                    memcpy(&bbo, data + po, sizeof(bbo));
                    if (bbo.type != SV_BINDER_TYPE_PTR)
                        continue;
                    if (bbo.buffer < mb || bbo.buffer > me || bbo.length > me - bbo.buffer)
                        continue;
                    const uint8_t *pbuf = (const uint8_t *)(uintptr_t)bbo.buffer;
                    for (uint64_t j = 0; j < fda.num_fds; j++) {
                        uint64_t foff = fda.parent_offset + j * 4u;
                        if (foff > bbo.length || bbo.length - foff < 4u)
                            break;
                        int32_t fd = -1;
                        memcpy(&fd, pbuf + foff, 4);
                        if (fd >= 0 && fda_count < VDEV_MAX_FDS)
                            fda_fds[fda_count++] = fd;
                    }
                }
                if (fda_count > 0)
                    slot_record_fda_fds(slot, txn.data.ptr.buffer, fda_fds, fda_count);
            }
        }
        pos += 4 + br_asz;
    }
}

static void slot_close_fda_for_buffer(struct vdev_open_slot *slot, uint64_t buf_ptr)
{
    if (!buf_ptr || !__atomic_load_n(&slot->fda_entries, __ATOMIC_ACQUIRE))
        return;
    int32_t to_close[VDEV_MAX_FDS];
    uint32_t close_count = 0;
    vdev_lock();
    struct vdev_fda_entry *tbl = slot->fda_entries;
    if (tbl) {
        for (uint32_t i = 0; i < VDEV_FDA_SLOTS; i++) {
            if (tbl[i].buf_ptr == buf_ptr) {
                close_count = tbl[i].fd_count;
                if (close_count > VDEV_MAX_FDS)
                    close_count = VDEV_MAX_FDS;
                for (uint32_t j = 0; j < close_count; j++)
                    to_close[j] = tbl[i].fds[j];
                tbl[i].buf_ptr = 0;
                tbl[i].fd_count = 0;
                break;
            }
        }
    }
    vdev_unlock();
    for (uint32_t j = 0; j < close_count; j++) {
        if (to_close[j] >= 0)
            raw_syscall(__NR_close, to_close[j], 0, 0, 0, 0, 0);
    }
}

static long binder_write_read(struct vdev_open_slot *slot, unsigned long arg)
{
    if (!arg)
        return -EFAULT;
    struct sv_binder_write_read bwr;
    memcpy(&bwr, (const void *)arg, sizeof(bwr));

    int32_t cur_pid = 0, cur_tid = 0;
    int rpc_fd = get_thread_rpc_fd_ex(slot, &cur_pid, &cur_tid);
    if (rpc_fd < 0)
        return rpc_fd;

    /* Drain level-triggered epoll wakeup bytes only when actually reading. */
    if (bwr.read_size > 0) {
        char drain[64];
        while (raw_syscall(__NR_recvfrom, slot->fd, (long)drain, sizeof(drain),
                           MSG_DONTWAIT_, 0, 0) > 0) {
        }
    }

    uint64_t rcap = bwr.read_size > bwr.read_consumed ? bwr.read_size - bwr.read_consumed : 0;
    if (rcap > 65536)
        rcap = 65536;
    uint64_t wrem = bwr.write_size > bwr.write_consumed ? bwr.write_size - bwr.write_consumed : 0;
    const uint8_t *src = (const uint8_t *)(uintptr_t)(bwr.write_buffer + bwr.write_consumed);

    /* Estimate total marshaled payload size for write commands so we can choose:
     * 1) 8 KiB stack fast-path (99% of calls, zero mmap),
     * 2) 256 KiB cached per-thread scratch, or
     * 3) one-shot mmap up to VDEV_MAX_PAYLOAD (2 MiB) for large IPC transfers. */
    size_t est = sizeof(struct vdev_binder_wr_req);
    int has_sg = 0;
    {
        size_t p = 0;
        while (p + 4 <= wrem) {
            uint32_t cmd;
            memcpy(&cmd, src + p, 4);
            uint32_t asz = binder_bc_arg_size(cmd);
            if (p + 4 + asz > wrem)
                break;
            if (cmd == SV_BC_TRANSACTION || cmd == SV_BC_REPLY ||
                cmd == SV_BC_TRANSACTION_SG || cmd == SV_BC_REPLY_SG) {
                struct sv_binder_transaction_data txn;
                memcpy(&txn, src + p + 4, sizeof(txn));
                if (txn.data_size > VDEV_MAX_PAYLOAD || txn.offsets_size > VDEV_MAX_PAYLOAD) {
                    est = (size_t)VDEV_MAX_PAYLOAD + 1u;
                    break;
                }
                est += 4 + asz + (size_t)txn.data_size + (size_t)txn.offsets_size;
                if (cmd == SV_BC_TRANSACTION_SG || cmd == SV_BC_REPLY_SG) {
                    has_sg = 1;
                    if (p + 4 + sizeof(struct sv_binder_transaction_data_sg) <= wrem) {
                        struct sv_binder_transaction_data_sg tsg;
                        memcpy(&tsg, src + p + 4, sizeof(tsg));
                        if (tsg.buffers_size > VDEV_MAX_PAYLOAD) {
                            est = (size_t)VDEV_MAX_PAYLOAD + 1u;
                            break;
                        }
                        est += (size_t)tsg.buffers_size;
                    }
                }
            } else {
                est += 4 + asz;
            }
            if (est > VDEV_MAX_PAYLOAD) {
                est = (size_t)VDEV_MAX_PAYLOAD + 1u;
                break;
            }
            p += 4 + asz;
        }
    }

    int use_stack = (!has_sg && rcap <= VDEV_BWR_STACK_CAP - 1024u && est <= VDEV_BWR_STACK_CAP);
    uint8_t stack_buf[VDEV_BWR_STACK_CAP];
    uint8_t *scratch;
    size_t buf_cap;
    size_t dyn_mmap_cap = 0;
    if (use_stack) {
        scratch = stack_buf;
        buf_cap = sizeof(stack_buf);
    } else if (est <= VDEV_BWR_SCRATCH_CAP) {
        scratch = get_thread_bwr_scratch(slot, cur_pid, cur_tid);
        if (!scratch)
            return -ENOMEM;
        buf_cap = VDEV_BWR_SCRATCH_CAP;
    } else if (est <= VDEV_MAX_PAYLOAD) {
        size_t need_cap = est;
        if (need_cap < (size_t)rcap + 4096u)
            need_cap = (size_t)rcap + 4096u;
        need_cap = (need_cap + 4095ul) & ~4095ul;
        if (need_cap > VDEV_MAX_PAYLOAD)
            need_cap = VDEV_MAX_PAYLOAD;
        long addr = svbox_internal_mmap(need_cap, PROT_READ_ | PROT_WRITE_,
                                        MAP_PRIVATE_ | MAP_ANONYMOUS_, -1, 0);
        if (addr < 0 && addr >= -4095)
            return -ENOMEM;
        scratch = (uint8_t *)(uintptr_t)addr;
        buf_cap = need_cap;
        dyn_mmap_cap = need_cap;
    } else {
        return -ENOMEM;
    }

    struct vdev_binder_wr_req *wreq = (struct vdev_binder_wr_req *)scratch;
    memset(wreq, 0, sizeof(*wreq));
    wreq->pid = (uint32_t)cur_pid;
    wreq->tid = (uint32_t)cur_tid;
    wreq->uid = g_payload_config.fake_ids[1];
    wreq->read_cap = (uint32_t)rcap;

    uint8_t *dst = scratch + sizeof(*wreq);
    size_t dst_cap = buf_cap - sizeof(*wreq);
    size_t dst_off = 0;

    int send_fds[VDEV_MAX_FDS];
    uint32_t send_fd_count = 0;

    uint64_t freed_bufs[32];
    uint32_t freed_buf_count = 0;

    wreq->raw_write_size = (uint32_t)wrem;
    size_t soff = 0;
    long rc = 0;

    while (soff + 4 <= wrem) {
        uint32_t cmd;
        memcpy(&cmd, src + soff, 4);
        uint32_t asz = binder_bc_arg_size(cmd);
        if (soff + 4 + asz > wrem) {
            rc = -EINVAL;
            break;
        }
        if (cmd == SV_BC_TRANSACTION || cmd == SV_BC_REPLY ||
            cmd == SV_BC_TRANSACTION_SG || cmd == SV_BC_REPLY_SG) {
            struct sv_binder_transaction_data txn;
            memcpy(&txn, src + soff + 4, sizeof(txn));
            size_t total = 4 + asz + (size_t)txn.data_size + (size_t)txn.offsets_size;
            if (dst_off + total > dst_cap) {
                rc = -ENOMEM;
                break;
            }
            memcpy(dst + dst_off, src + soff, 4 + asz);
            uint8_t *tdata = dst + dst_off + 4 + asz;
            uint8_t *toffs = tdata + txn.data_size;
            if (txn.data_size > 0 && txn.data.ptr.buffer)
                memcpy(tdata, (const void *)(uintptr_t)txn.data.ptr.buffer, (size_t)txn.data_size);
            if (txn.offsets_size > 0 && txn.data.ptr.offsets)
                memcpy(toffs, (const void *)(uintptr_t)txn.data.ptr.offsets, (size_t)txn.offsets_size);

            /* Extract any BINDER_TYPE_FD / BINDER_TYPE_FDA objects into SCM_RIGHTS
             * array, and append BINDER_TYPE_PTR scatter-gather payloads right after offsets. */
            size_t sg_extra = 0;
            size_t n_offs = (size_t)txn.offsets_size / sizeof(uint64_t);
            uint8_t *sg_packed_ptrs[64];
            size_t sg_packed_lens[64];
            memset(sg_packed_ptrs, 0, sizeof(sg_packed_ptrs));
            memset(sg_packed_lens, 0, sizeof(sg_packed_lens));
            for (size_t k = 0; k < n_offs; k++) {
                uint64_t o;
                memcpy(&o, toffs + k * sizeof(uint64_t), sizeof(uint64_t));
                if (o + 4 <= txn.data_size) {
                    uint32_t otype;
                    memcpy(&otype, tdata + o, 4);
                    if (otype == SV_BINDER_TYPE_FD && o + sizeof(struct sv_binder_fd_object) <= txn.data_size) {
                        struct sv_binder_fd_object fobj;
                        memcpy(&fobj, tdata + o, sizeof(fobj));
                        if (send_fd_count >= VDEV_MAX_FDS) {
                            rc = -EMFILE;
                            break;
                        }
                        uint32_t fidx = send_fd_count;
                        send_fds[send_fd_count++] = (int)fobj.fd;
                        fobj.fd = fidx;
                        memcpy(tdata + o, &fobj, sizeof(fobj));
                    } else if (otype == SV_BINDER_TYPE_PTR && o + sizeof(struct sv_binder_buffer_object) <= txn.data_size) {
                        struct sv_binder_buffer_object bbo;
                        memcpy(&bbo, tdata + o, sizeof(bbo));
                        if (dst_off + total + sg_extra + bbo.length > dst_cap) {
                            rc = -ENOMEM;
                            break;
                        }
                        uint8_t *sg_dst = dst + dst_off + total + sg_extra;
                        if (bbo.length > 0 && bbo.buffer)
                            memcpy(sg_dst, (const void *)(uintptr_t)bbo.buffer, (size_t)bbo.length);
                        if (k < 64) {
                            sg_packed_ptrs[k] = sg_dst;
                            sg_packed_lens[k] = (size_t)bbo.length;
                        }
                        sg_extra += (size_t)bbo.length;
                    } else if (otype == SV_BINDER_TYPE_FDA && o + sizeof(struct sv_binder_fd_array_object) <= txn.data_size) {
                        struct sv_binder_fd_array_object fda;
                        memcpy(&fda, tdata + o, sizeof(fda));
                        if (fda.parent < k && fda.parent < 64 && sg_packed_ptrs[fda.parent]) {
                            for (uint64_t j = 0; j < fda.num_fds; j++) {
                                size_t foff = (size_t)fda.parent_offset + (size_t)j * 4;
                                if (foff + 4 > sg_packed_lens[fda.parent])
                                    break;
                                int32_t raw_fd = -1;
                                memcpy(&raw_fd, sg_packed_ptrs[fda.parent] + foff, 4);
                                int32_t fidx = -1;
                                if (raw_fd >= 0) {
                                    if (send_fd_count >= VDEV_MAX_FDS) {
                                        rc = -EMFILE;
                                        break;
                                    }
                                    fidx = (int32_t)send_fd_count;
                                    send_fds[send_fd_count++] = raw_fd;
                                }
                                memcpy(sg_packed_ptrs[fda.parent] + foff, &fidx, 4);
                            }
                            if (rc < 0)
                                break;
                        }
                    }
                }
            }
            if (rc < 0)
                break;
            dst_off += total + sg_extra;
        } else {
            if (dst_off + 4 + asz > dst_cap) {
                rc = -ENOMEM;
                break;
            }
            if (cmd == SV_BC_FREE_BUFFER && asz >= 8 && freed_buf_count < 32) {
                uint64_t fptr = 0;
                memcpy(&fptr, src + soff + 4, 8);
                if (fptr != 0)
                    freed_bufs[freed_buf_count++] = fptr;
            }
            memcpy(dst + dst_off, src + soff, 4 + asz);
            dst_off += 4 + asz;
        }
        soff += 4 + asz;
    }

    if (rc == 0) {
        /* Close BINDER_TYPE_FDA FDs owned by freed transaction buffers before sending
         * BC_FREE_BUFFER to the daemon so no reuse race on the same buf_ptr can occur. */
        for (uint32_t i = 0; i < freed_buf_count; i++)
            slot_close_fda_for_buffer(slot, freed_bufs[i]);
        wreq->packed_len = (uint32_t)dst_off;
        rc = send_msg(rpc_fd, VDEV_OP_BINDER_WR, slot->proc_id, 0, 0,
                      scratch, (uint32_t)(sizeof(*wreq) + dst_off),
                      send_fds, send_fd_count);
    }

    struct vdev_hdr rhdr;
    int recv_fds[VDEV_MAX_FDS];
    uint32_t recv_fd_count = 0;
    if (rc == 0)
        rc = recv_msg(rpc_fd, &rhdr, scratch, (uint32_t)buf_cap,
                      recv_fds, VDEV_MAX_FDS, &recv_fd_count);

    if (rc == 0 && rhdr.status < 0)
        rc = rhdr.status;

    if (rc == 0 && rhdr.payload_len >= sizeof(struct vdev_binder_wr_rep)) {
        struct vdev_binder_wr_rep wrep;
        memcpy(&wrep, scratch, sizeof(wrep));
        size_t patch_bytes = (size_t)wrep.fd_patch_count * sizeof(uint64_t);
        if (sizeof(wrep) + patch_bytes + wrep.read_bytes <= rhdr.payload_len) {
            /* Patch received FDs into guest's shared memfd mapping if any. */
            uint32_t patched_fds = 0;
            if (wrep.fd_patch_count > 0 && slot->map_base && slot->map_len) {
                /* Daemon wrote the memfd; guest mapping is PROT_READ unless
                 * daemon passed memfd offsets that we patch via pwrite on slot->memfd. */
                const uint8_t *poffs = scratch + sizeof(wrep);
                for (uint32_t i = 0; i < wrep.fd_patch_count && i < recv_fd_count; i++) {
                    uint64_t fd_off;
                    memcpy(&fd_off, poffs + i * sizeof(uint64_t), sizeof(uint64_t));
                    if (slot->memfd >= 0 && fd_off + 4 <= slot->map_len) {
                        uint32_t new_fd = (uint32_t)recv_fds[i];
                        raw_syscall(__NR_pwrite64, slot->memfd, (long)&new_fd, 4, (long)fd_off, 0, 0);
                        patched_fds = i + 1;
                    } else if (recv_fds[i] >= 0) {
                        raw_syscall(__NR_close, recv_fds[i], 0, 0, 0, 0, 0);
                        recv_fds[i] = -1;
                    }
                }
            }
            for (uint32_t i = patched_fds; i < recv_fd_count; i++) {
                if (recv_fds[i] >= 0) {
                    raw_syscall(__NR_close, recv_fds[i], 0, 0, 0, 0, 0);
                    recv_fds[i] = -1;
                }
            }
            const uint8_t *br = scratch + sizeof(wrep) + patch_bytes;
            if (patched_fds > 0 && wrep.read_bytes > 0 && slot->map_base && slot->map_len)
                slot_record_fda_from_br(slot, br, wrep.read_bytes);
            if (wrep.read_bytes > 0 && bwr.read_buffer) {
                size_t copy_n = wrep.read_bytes;
                if (copy_n > rcap)
                    copy_n = (size_t)rcap;
                memcpy((void *)(uintptr_t)(bwr.read_buffer + bwr.read_consumed), br, copy_n);
                bwr.read_consumed += copy_n;
            }
            bwr.write_consumed += wrep.write_consumed;
            memcpy((void *)arg, &bwr, sizeof(bwr));
        } else {
            rc = -EPROTO;
        }
    }

    if (rc < 0) {
        for (uint32_t i = 0; i < recv_fd_count; i++) {
            if (recv_fds[i] >= 0)
                raw_syscall(__NR_close, recv_fds[i], 0, 0, 0, 0, 0);
        }
    }
    if (dyn_mmap_cap > 0) {
        svbox_internal_munmap(scratch, dyn_mmap_cap);
    }
    return rc;
}

static long binder_ioctl(struct vdev_open_slot *slot, unsigned long cmd, unsigned long arg)
{
    uint32_t c32 = (uint32_t)cmd;
    if (c32 == SV_BINDER_VERSION) {
        int32_t ver = SV_BINDER_PROTOCOL_VERSION;
        if (!arg)
            return -EFAULT;
        memcpy((void *)arg, &ver, sizeof(ver));
        return 0;
    }
    if (c32 == SV_BINDER_ENABLE_ONEWAY_SPAM_DET)
        return 0;
    if (c32 == SV_BINDER_WRITE_READ)
        return binder_write_read(slot, arg);

    int rpc_fd = get_thread_rpc_fd(slot);
    if (rpc_fd < 0)
        return rpc_fd;

    if (c32 == SV_BINDER_SET_MAX_THREADS ||
        c32 == SV_BINDER_SET_CONTEXT_MGR ||
        c32 == SV_BINDER_SET_CONTEXT_MGR_EXT ||
        c32 == SV_BINDER_THREAD_EXIT) {
        uint8_t data[32];
        uint32_t dlen = 0;
        memset(data, 0, sizeof(data));
        if (c32 == SV_BINDER_SET_MAX_THREADS && arg) {
            memcpy(data, (const void *)arg, 4);
            dlen = 4;
        } else if (c32 == SV_BINDER_SET_CONTEXT_MGR_EXT && arg) {
            memcpy(data, (const void *)arg, sizeof(struct sv_flat_binder_object));
            dlen = sizeof(struct sv_flat_binder_object);
        }
        uint32_t tid = (uint32_t)raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
        long rc = send_msg(rpc_fd, VDEV_OP_BINDER_CTL, slot->proc_id, c32, tid,
                           data, dlen, NULL, 0);
        struct vdev_hdr rep;
        if (rc == 0)
            rc = recv_msg(rpc_fd, &rep, NULL, 0, NULL, 0, NULL);
        if (c32 == SV_BINDER_THREAD_EXIT)
            drop_thread_rpc_fd(slot);
        if (rc < 0)
            return rc;
        return rep.status;
    }
    return -ENOTTY;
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

    int rpc_fd = get_thread_rpc_fd(slot);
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
        long rc = send_msg(rpc_fd, VDEV_OP_IOCTL, slot->proc_id, 0, 0,
                           buf, (uint32_t)(sizeof(*req) + req->in_len), NULL, 0);
        struct vdev_hdr rep;
        if (rc == 0)
            rc = recv_msg(rpc_fd, &rep, buf, sizeof(buf), NULL, 0, NULL);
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
    long rc = send_msg(rpc_fd, VDEV_OP_IOCTL, slot->proc_id, 0, 0,
                       buf, (uint32_t)(sizeof(*req) + req->in_len), NULL, 0);
    struct vdev_hdr rep;
    if (rc == 0)
        rc = recv_msg(rpc_fd, &rep, buf, sizeof(buf), NULL, 0, NULL);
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
    long rc = send_msg((int)ctl, VDEV_OP_IOCTL, slot->proc_id, 0, 0,
                       buf, (uint32_t)(sizeof(*req) + in_len), NULL, 0);
    struct vdev_hdr rep;
    if (rc == 0)
        rc = recv_msg((int)ctl, &rep, buf, sizeof(buf), NULL, 0, NULL);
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
    if (__atomic_load_n(&g_compat32_fd_count, __ATOMIC_RELAXED) > 0 && compat32_fd_has(fd)) {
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
            (g_open_slots[i].fd == fd || g_open_slots[i].memfd == fd)) {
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

int vdev_fd_call(long number, long a[6], long *out)
{
    if (!vdev_enabled())
        return 0;

    if (__atomic_load_n(&g_compat32_fd_count, __ATOMIC_RELAXED) > 0) {
        if (number == __NR_ioctl && compat32_fd_has((int)a[0])) {
            *out = compat32_ioctl((unsigned long)a[1], (unsigned long)a[2]);
            return 1;
        }
        if (number == __NR_fstat && compat32_fd_has((int)a[0])) {
            struct stat st;
            fill_chr_stat(&st, 10u, 239u);
            if (!a[1]) {
                *out = -EFAULT;
                return 1;
            }
            memcpy((void *)a[1], &st, sizeof(st));
            *out = 0;
            return 1;
        }
        if (number == __NR_close && compat32_fd_has((int)a[0])) {
            compat32_fd_clear((int)a[0]);
            *out = raw_syscall(__NR_close, a[0], 0, 0, 0, 0, 0);
            return 1;
        }
        if (number == __NR_dup && compat32_fd_has((int)a[0])) {
            long nfd = raw_syscall(__NR_dup, a[0], 0, 0, 0, 0, 0);
            if (nfd >= 0)
                compat32_fd_set((int)nfd);
            *out = nfd;
            return 1;
        }
        if (number == __NR_dup3 && (compat32_fd_has((int)a[0]) || compat32_fd_has((int)a[1]))) {
            int src_is_c32 = compat32_fd_has((int)a[0]);
            long nfd = raw_syscall(__NR_dup3, a[0], a[1], a[2], 0, 0, 0);
            if (nfd >= 0) {
                if (src_is_c32)
                    compat32_fd_set((int)nfd);
                else
                    compat32_fd_clear((int)nfd);
            }
            *out = nfd;
            return 1;
        }
        if (number == __NR_fcntl &&
            (a[1] == F_DUPFD || a[1] == F_DUPFD_CLOEXEC) &&
            compat32_fd_has((int)a[0])) {
            long nfd = raw_syscall(__NR_fcntl, a[0], a[1], a[2], 0, 0, 0);
            if (nfd >= 0)
                compat32_fd_set((int)nfd);
            *out = nfd;
            return 1;
        }
#ifdef __NR_close_range
        if (number == __NR_close_range && !(a[2] & 4 /* CLOSE_RANGE_CLOEXEC */)) {
            long rc = raw_syscall(__NR_close_range, a[0], a[1], a[2], 0, 0, 0);
            if (rc == 0) {
                unsigned long lo = (unsigned long)a[0];
                unsigned long hi = (unsigned long)a[1];
                if (hi >= COMPAT32_MAX_FD)
                    hi = COMPAT32_MAX_FD - 1;
                for (unsigned long fd = lo; fd <= hi; fd++)
                    compat32_fd_clear((int)fd);
            }
            *out = rc;
            return 1;
        }
#endif
    }

    if (number == __NR_ioctl) {
        struct vdev_open_slot *slot = find_slot_by_fd((int)a[0]);
        if (!slot)
            return 0;
        const struct vdev_entry *ve = &g_payload_config.vdevs[slot->vdev_idx];
        if (ve->type == VDEV_TYPE_TUN)
            return tun_ioctl(slot, (unsigned long)a[1], (unsigned long)a[2], out);
        if (ve->type == VDEV_TYPE_BINDER) {
            *out = binder_ioctl(slot, (unsigned long)a[1], (unsigned long)a[2]);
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
        int rpc_fd = get_thread_rpc_fd(slot);
        if (rpc_fd >= 0) {
            struct vdev_mmap_req mreq = { (uint64_t)addr, len };
            struct vdev_hdr rep;
            if (send_msg(rpc_fd, VDEV_OP_MMAP, slot->proc_id, 0, 0, &mreq, sizeof(mreq), NULL, 0) == 0)
                recv_msg(rpc_fd, &rep, NULL, 0, NULL, 0, NULL);
        }
        *out = addr;
        return 1;
    }

    if (number == __NR_fstat) {
        struct vdev_open_slot *slot = find_slot_by_fd((int)a[0]);
        if (!slot)
            return 0;
        struct stat st;
        fill_chr_stat(&st, slot->major, slot->minor);
        if (!a[1]) {
            *out = -EFAULT;
            return 1;
        }
        memcpy((void *)a[1], &st, sizeof(st));
        *out = 0;
        return 1;
    }

    if (number == __NR_close) {
        struct vdev_open_slot *slot = find_slot_by_fd((int)a[0]);
        if (!slot)
            return 0;
        close_slot(slot);
        *out = raw_syscall(__NR_close, a[0], 0, 0, 0, 0, 0);
        return 1;
    }

    return 0;
}
