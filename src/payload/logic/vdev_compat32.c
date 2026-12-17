/* SPDX-License-Identifier: MIT */
/* In-process virtual compat32 ioctl/mmap helper device (VDEV_TYPE_COMPAT32,
 * e.g. --vdev /dev/tango32::compat32). */
#include "vdev_internal.h"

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

void vdev_compat32_fd_set(int fd)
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


int vdev_compat32_fd_has(int fd)
{
    if (__atomic_load_n(&g_compat32_fd_count, __ATOMIC_RELAXED) <= 0)
        return 0;
    return compat32_fd_has(fd);
}

int vdev_compat32_fd_call(long number, long a[6], long *out)
{
    if (__atomic_load_n(&g_compat32_fd_count, __ATOMIC_RELAXED) > 0) {
        if (number == __NR_ioctl && compat32_fd_has((int)a[0])) {
            *out = compat32_ioctl((unsigned long)a[1], (unsigned long)a[2]);
            return 1;
        }
        if (number == __NR_fstat && compat32_fd_has((int)a[0])) {
            struct stat st;
            vdev_fill_chr_stat(&st, 10u, 239u);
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
                vdev_compat32_fd_set((int)nfd);
            *out = nfd;
            return 1;
        }
        if (number == __NR_dup3 && (compat32_fd_has((int)a[0]) || compat32_fd_has((int)a[1]))) {
            int src_is_c32 = compat32_fd_has((int)a[0]);
            long nfd = raw_syscall(__NR_dup3, a[0], a[1], a[2], 0, 0, 0);
            if (nfd >= 0) {
                if (src_is_c32)
                    vdev_compat32_fd_set((int)nfd);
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
                vdev_compat32_fd_set((int)nfd);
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
    return 0;
}
