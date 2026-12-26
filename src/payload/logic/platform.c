/* SPDX-License-Identifier: MIT */
#include <asm/unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/stat.h>
#include <string.h>
#include <sys/stat.h>
#include "elf_abi.h"
#include "payload_util.h"
#include "platform.h"
#include "sigsafe_lock.h"

#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif
#ifndef SEEK_SET
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#endif

static uint32_t g_platform_caps_cached = 0;
static int g_platform_caps_ready = 0;

uint32_t platform_caps(void)
{
    if (__atomic_load_n(&g_platform_caps_ready, __ATOMIC_ACQUIRE))
        return g_platform_caps_cached;

    uint32_t caps = 0;
    char u[6][65];
    static const char name_hm1[] = "HarmonyOS";
    static const char name_hm2[] = "HongMeng";
    if (raw_syscall(__NR_uname, (long)u, 0, 0, 0, 0, 0) >= 0) {
        size_t i = 0;
        while (i < sizeof(name_hm1) && u[0][i] == name_hm1[i])
            i++;
        int is_hm = (i == sizeof(name_hm1));
        if (!is_hm) {
            i = 0;
            while (i < sizeof(name_hm2) - 1 && u[0][i] == name_hm2[i])
                i++;
            is_hm = (i == sizeof(name_hm2) - 1);
        }
        if (is_hm) {
            caps |= PLAT_CAP_HARMONYOS |
                    PLAT_CAP_HM_JIT |
                    PLAT_CAP_NO_TAGGED_ADDR |
                    PLAT_CAP_HIGH_ANON_HINT |
                    PLAT_CAP_NO_NATIVE_CLOSE_RANGE |
                    PLAT_CAP_SANDBOX_BLOCKED_EXT |
                    PLAT_CAP_DENY_PRIV_SYSCALLS;
        }
    }

    if (!(caps & PLAT_CAP_HARMONYOS)) {
        /* Detect Android host userspace without touching privileged syscalls:
         * Bionic's linker64 exists on Android and not on standard Linux. */
        if (raw_syscall(__NR_faccessat, AT_FDCWD, (long)"/system/bin/linker64", 0, 0, 0, 0) == 0) {
            caps |= PLAT_CAP_ANDROID |
                    PLAT_CAP_SANDBOX_BLOCKED_EXT |
                    PLAT_CAP_DENY_PRIV_SYSCALLS;
        }
    }

    g_platform_caps_cached = caps;
    __atomic_store_n(&g_platform_caps_ready, 1, __ATOMIC_RELEASE);
    return caps;
}

int platform_is_harmonyos(void)
{
    return platform_has_cap(PLAT_CAP_HARMONYOS);
}

/* PR_HM_JIT is a process-wide kernel switch on HongMeng Kernel.
 * Without reference counting, concurrent threads calling prctl(0,0)/prctl(0,1)
 * around mprotect(PROT_EXEC) close the JIT window under each other, causing
 * -EACCES storms and sched_yield retry loops. */
static struct svbox_sigsafe_lock g_hm_jit_lock;
static unsigned int g_hm_jit_refs = 0;

static inline void hm_jit_lock(void)
{
    svbox_sigsafe_lock(&g_hm_jit_lock);
}

static inline void hm_jit_unlock(void)
{
    svbox_sigsafe_unlock(&g_hm_jit_lock);
}

void platform_post_fork(void)
{
    svbox_sigsafe_lock_reset(&g_hm_jit_lock);
    g_hm_jit_refs = 0;
}

long platform_hm_jit_acquire(void)
{
    long rc = 0;
    hm_jit_lock();
    if (g_hm_jit_refs == 0) {
        rc = raw_syscall(__NR_prctl, PR_HM_JIT, 0, 0, 0, 0, 0);
        if (rc >= 0)
            g_hm_jit_refs = 1;
    } else {
        g_hm_jit_refs++;
    }
    hm_jit_unlock();
    return rc;
}

long platform_hm_jit_release(void)
{
    long rc = 0;
    hm_jit_lock();
    if (g_hm_jit_refs > 0) {
        g_hm_jit_refs--;
        if (g_hm_jit_refs == 0)
            rc = raw_syscall(__NR_prctl, PR_HM_JIT, 0, 1, 0, 0, 0);
    }
    hm_jit_unlock();
    return rc;
}

long platform_mprotect_exec(unsigned long addr, size_t len, int prot)
{
    /* Fast path: try direct mprotect first. When HarmonyOS grants
     * ohos.permission.kernel.ALLOW_WRITABLE_CODE_MEMORY, anonymous PROT_EXEC
     * transitions succeed directly with zero PR_HM_JIT syscalls and zero
     * cross-process contention across sibling container processes. */
    long rc = raw_syscall(__NR_mprotect, (long)addr, (long)len, prot, 0, 0, 0);
    if (rc == 0)
        return 0;
    if (!(prot & SV_PROT_EXEC) || !platform_has_cap(PLAT_CAP_HM_JIT) ||
        (rc != -EACCES && rc != -EINVAL))
        return rc;

    /* Fallback when ALLOW_WRITABLE_CODE_MEMORY is unavailable: wrap in
     * reference-counted PR_HM_JIT window with 32-attempt yield retry. */
    platform_hm_jit_acquire();
    rc = raw_syscall(__NR_mprotect, (long)addr, (long)len, prot, 0, 0, 0);
    for (int attempt = 1; (rc == -EACCES || rc == -EINVAL) && attempt < 32; attempt++) {
        raw_syscall(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
        raw_syscall(__NR_prctl, PR_HM_JIT, 0, 0, 0, 0, 0);
        rc = raw_syscall(__NR_mprotect, (long)addr, (long)len, prot, 0, 0, 0);
    }
    platform_hm_jit_release();
    return rc;
}

int platform_fixup_memfd_stat(long sys_no, const long a[6], long *ret_inout)
{
    long ret = *ret_inout;
    if (ret != -EACCES && !(sys_no == __NR_statx && ret == -EFAULT))
        return 0;

    int mfd = -1;
    int is_stat = 0, is_statx = 0;
    void *out_buf = NULL;
    if (sys_no == __NR_fstat && a[1]) {
        mfd = (int)a[0];
        is_stat = 1;
        out_buf = (void *)a[1];
    } else if (sys_no == __NR_newfstatat && a[1] && !((const char *)a[1])[0] &&
               (a[3] & AT_EMPTY_PATH) && a[0] != AT_FDCWD && a[2]) {
        mfd = (int)a[0];
        is_stat = 1;
        out_buf = (void *)a[2];
    } else if (sys_no == __NR_statx && a[1] && !((const char *)a[1])[0] &&
               (a[2] & AT_EMPTY_PATH) && a[0] != AT_FDCWD && a[4]) {
        mfd = (int)a[0];
        is_statx = 1;
        out_buf = (void *)a[4];
    }
    if (mfd < 0 || raw_syscall(__NR_fcntl, mfd, F_GET_SEALS, 0, 0, 0, 0) < 0)
        return 0;

    long cur = raw_syscall(__NR_lseek, mfd, 0, SEEK_CUR, 0, 0, 0);
    long sz = 0;
    if (cur >= 0) {
        long end = raw_syscall(__NR_lseek, mfd, 0, SEEK_END, 0, 0, 0);
        if (end >= 0)
            sz = end;
        raw_syscall(__NR_lseek, mfd, cur, SEEK_SET, 0, 0, 0);
    }

    uint64_t ino = 0x4d46440000000000ULL | (uint32_t)mfd;
    uint64_t usz = sz > 0 ? (uint64_t)sz : 0ULL;
    uint64_t blocks = (usz + 511ULL) / 512ULL;

    if (is_stat) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        st.st_dev = 1;
        st.st_ino = ino;
        st.st_mode = S_IFREG | 0644;
        st.st_nlink = 1;
        st.st_size = (off_t)usz;
        st.st_blksize = 4096;
        st.st_blocks = (blkcnt_t)blocks;
        memcpy(out_buf, &st, sizeof(st));
        *ret_inout = 0;
        return 1;
    }
    if (is_statx) {
        struct statx sx;
        memset(&sx, 0, sizeof(sx));
        sx.stx_mask = STATX_BASIC_STATS;
        sx.stx_blksize = 4096;
        sx.stx_nlink = 1;
        sx.stx_mode = S_IFREG | 0644;
        sx.stx_ino = ino;
        sx.stx_size = usz;
        sx.stx_blocks = blocks;
        sx.stx_dev_minor = 1;
        memcpy(out_buf, &sx, sizeof(sx));
        *ret_inout = 0;
        return 1;
    }
    return 0;
}

void platform_fixup_stat_dev(long sys_no, const long a[6])
{
    if ((sys_no == __NR_fstat && a[1]) || (sys_no == __NR_newfstatat && a[2])) {
        struct stat *st = (struct stat *)(sys_no == __NR_fstat ? a[1] : a[2]);
        if (st->st_dev == 0)
            st->st_dev = 1;
    } else if (sys_no == __NR_statx && a[4]) {
        struct statx *sx = (struct statx *)a[4];
        if (sx->stx_dev_major == 0 && sx->stx_dev_minor == 0)
            sx->stx_dev_minor = 1;
    }
}

long platform_netlink_uevent_fallback(const long a[6], long rc)
{
    if (rc == -EACCES || rc == -EPERM) {
        return raw_syscall(__NR_socket, SV_AF_UNIX,
                           (a[1] & ~0xffL) | SV_SOCK_DGRAM, 0, 0, 0, 0);
    }
    return rc;
}
