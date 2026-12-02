/* SPDX-License-Identifier: MIT */
#include <asm/unistd.h>
#include "elf_abi.h"
#include "platform.h"

extern long raw_syscall(long number, long a1, long a2, long a3, long a4, long a5, long a6);

int platform_is_harmonyos(void)
{
    static int cached = -1;
    if (cached < 0) {
        char u[6][65];
        static const char name1[] = "HarmonyOS";
        static const char name2[] = "HongMeng";
        cached = 0;
        if (raw_syscall(__NR_uname, (long)u, 0, 0, 0, 0, 0) >= 0) {
            size_t i = 0;
            while (i < sizeof(name1) && u[0][i] == name1[i]) i++;
            if (i == sizeof(name1)) {
                cached = 1;
            } else {
                i = 0;
                while (i < sizeof(name2) - 1 && u[0][i] == name2[i]) i++;
                cached = (i == sizeof(name2) - 1);
            }
        }
    }
    return cached;
}

/* PR_HM_JIT is a process-wide kernel switch on HongMeng Kernel.
 * Without reference counting, concurrent threads calling prctl(0,0)/prctl(0,1)
 * around mprotect(PROT_EXEC) close the JIT window under each other, causing
 * -EACCES storms and sched_yield retry loops. */
static volatile int g_hm_jit_lock = 0;
static unsigned int g_hm_jit_refs = 0;

static inline void hm_jit_lock(void)
{
    while (__atomic_test_and_set(&g_hm_jit_lock, __ATOMIC_ACQUIRE))
        __asm__ volatile("yield" ::: "memory");
}

static inline void hm_jit_unlock(void)
{
    __atomic_clear(&g_hm_jit_lock, __ATOMIC_RELEASE);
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
    if (!(prot & 4 /* PROT_EXEC */) || !platform_is_harmonyos() ||
        (rc != -13 /* -EACCES */ && rc != -22 /* -EINVAL */))
        return rc;

    /* Fallback when ALLOW_WRITABLE_CODE_MEMORY is unavailable: wrap in
     * reference-counted PR_HM_JIT window with 32-attempt yield retry. */
    platform_hm_jit_acquire();
    rc = raw_syscall(__NR_mprotect, (long)addr, (long)len, prot, 0, 0, 0);
    for (int attempt = 1; (rc == -13 /* -EACCES */ || rc == -22 /* -EINVAL */) && attempt < 32; attempt++) {
        raw_syscall(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
        raw_syscall(__NR_prctl, PR_HM_JIT, 0, 0, 0, 0, 0);
        rc = raw_syscall(__NR_mprotect, (long)addr, (long)len, prot, 0, 0, 0);
    }
    platform_hm_jit_release();
    return rc;
}
