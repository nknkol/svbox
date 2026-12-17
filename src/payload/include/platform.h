/* SPDX-License-Identifier: MIT */
#ifndef PLATFORM_H
#define PLATFORM_H
#include <stddef.h>
#include <stdint.h>

/* Host platform capability flags (probed once and cached).
 * Prefer checking capability bits over OS-name branches so Linux, HarmonyOS,
 * and Android share uniform non-privileged behavior. */
enum platform_cap_bits {
    PLAT_CAP_HARMONYOS            = 1u << 0, /* HongMeng / HarmonyOS kernel */
    PLAT_CAP_ANDROID              = 1u << 1, /* Android userspace / app sandbox */
    PLAT_CAP_HM_JIT               = 1u << 2, /* Needs PR_HM_JIT fallback for anon PROT_EXEC */
    PLAT_CAP_NO_TAGGED_ADDR       = 1u << 3, /* TBID0 data-only TBI: refuse PR_*_TAGGED_ADDR_CTRL */
    PLAT_CAP_HIGH_ANON_HINT       = 1u << 4, /* Hint large anon mmap(NULL) above 4 GiB */
    PLAT_CAP_NO_NATIVE_CLOSE_RANGE = 1u << 5, /* Host sandbox kills close_range(2) */
    PLAT_CAP_SANDBOX_BLOCKED_EXT  = 1u << 6, /* Host sandbox kills unshare/mount/io_uring/bpf/etc. */
    PLAT_CAP_DENY_PRIV_SYSCALLS   = 1u << 7, /* Host sandbox kills settimeofday/reboot/syslog */
};

uint32_t platform_caps(void);

static inline int platform_has_cap(uint32_t cap)
{
    return (platform_caps() & cap) != 0u;
}

/* uname sysname is "HarmonyOS" / "HongMeng" (cached). */
int platform_is_harmonyos(void);

/* Reference-counted HarmonyOS PR_HM_JIT unlock/lock helpers (process-wide
 * kernel flag): prevents concurrent threads from locking PR_HM_JIT out from
 * under another thread's active mprotect(..., PROT_EXEC). */
long platform_hm_jit_acquire(void);
long platform_hm_jit_release(void);

/* mprotect that may add PROT_EXEC to anonymous memory (HarmonyOS needs its
 * JIT window around it when ALLOW_WRITABLE_CODE_MEMORY is absent). */
long platform_mprotect_exec(unsigned long addr, size_t len, int prot);

/* Synthesize POSIX stat/statx for memfd inodes when SELinux denies getattr.
 * Returns 1 if ret_inout was updated to 0, else 0. */
int platform_fixup_memfd_stat(long sys_no, const long a[6], long *ret_inout);

/* Ensure st_dev != 0 (HarmonyOS hmdfs reports st_dev == 0, breaking POSIX
 * (st_dev, st_ino) deduplication in dynamic linkers and tools). */
void platform_fixup_stat_dev(long sys_no, const long a[6]);

/* Fallback when host sandbox refuses AF_NETLINK/NETLINK_KOBJECT_UEVENT with
 * -EACCES/-EPERM: return an idle AF_UNIX SOCK_DGRAM so uevent listeners block
 * cleanly instead of aborting. */
long platform_netlink_uevent_fallback(const long a[6], long rc);

#endif
