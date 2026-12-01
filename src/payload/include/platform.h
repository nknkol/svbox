/* SPDX-License-Identifier: MIT */
#ifndef PLATFORM_H
#define PLATFORM_H
#include <stddef.h>
/* uname sysname is "HarmonyOS" (cached). */
int platform_is_harmonyos(void);
/* Reference-counted HarmonyOS PR_HM_JIT unlock/lock helpers (process-wide
 * kernel flag): prevents concurrent threads from locking PR_HM_JIT out from
 * under another thread's active mprotect(..., PROT_EXEC). */
long platform_hm_jit_acquire(void);
long platform_hm_jit_release(void);
/* mprotect that may add PROT_EXEC to anonymous memory (HarmonyOS needs its
 * JIT window around it). Returns 0 or -errno. */
long platform_mprotect_exec(unsigned long addr, size_t len, int prot);
#endif
