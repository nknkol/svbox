/* SPDX-License-Identifier: MIT */
#ifndef SVBOX_SECCOMP_EMU_H
#define SVBOX_SECCOMP_EMU_H

#include <stdint.h>
#include <stddef.h>

/* Exposed to entry.S / clone_entry.S for zero-overhead fast paths:
 * - g_seccomp_active: 0 until guest installs a filter (or strict mode).
 * - g_seccomp_allow_bm[8]: 512-bit bitmap where bit `nr` is 1 iff EVERY
 *   installed filter unconditionally returns SECCOMP_RET_ALLOW for syscall
 *   `nr` without inspecting instruction_pointer or args[0..5].
 * - g_seccomp_pending_traps: count of threads with a queued SECCOMP_RET_TRAP
 *   delivery waiting after reentry_leave_owned in entry.S (usually 0). */
extern int g_seccomp_active;
extern uint64_t g_seccomp_allow_bm[8];
extern int g_seccomp_pending_traps;

/* O(1) fast-allow check for C callers (e.g. brk_handle_sigtrap). */
static inline int seccomp_emu_fast_allow(long nr)
{
    if (!__atomic_load_n(&g_seccomp_active, __ATOMIC_ACQUIRE))
        return 1;
    if ((unsigned long)nr >= 512ul)
        return 0;
    uint64_t w = __atomic_load_n(&g_seccomp_allow_bm[(unsigned long)nr >> 6], __ATOMIC_ACQUIRE);
    return (int)((w >> ((unsigned long)nr & 63ul)) & 1ull);
}

/* Guest prctl/seccomp management API. */
long seccomp_emu_install_filter(unsigned long flags, unsigned long fprog_addr);
long seccomp_emu_set_strict(void);
long seccomp_emu_get_action_avail(unsigned long action_ptr);
long seccomp_emu_get_notif_sizes(unsigned long sizes_ptr);
int  seccomp_emu_mode(void);          /* 0 = disabled, 1 = strict, 2 = filter */
int  seccomp_emu_filter_count(void);
int  seccomp_emu_no_new_privs(void);
long seccomp_emu_set_no_new_privs(long a1, long a2, long a3, long a4);

/* Recover guest return PC (svc_pc + 4) from a stub.c LR if applicable. */
uintptr_t seccomp_emu_stub_ret_pc(uintptr_t lr);

/* Evaluate installed filter stack for (nr, regs[0..5], guest_ret_pc).
 * Returns:
 *   0: ALLOW / LOG -> caller proceeds with syscall execution.
 *   1: handled (*out_ret set for ERRNO; or pending TRAP queued for this tid).
 * KILL_THREAD / KILL_PROCESS terminate directly and do not return. */
int seccomp_emu_eval(long nr, const unsigned long regs[31],
                     uintptr_t guest_ret_pc, long *out_ret);

/* Called from entry.S AFTER payload_stack_release and reentry_leave_owned
 * (on guest stack, with reentry free and SIMD regs saved) when
 * g_seccomp_pending_traps != 0. Returns updated x0 (or orig_ret if this
 * thread had no pending trap). */
long seccomp_emu_maybe_deliver_trap(unsigned long *pt_regs_ptr, long orig_ret);

/* Called from brk_handle_sigtrap after brk_dispatch_worker returns (reentry
 * and payload_stack are free). Delivers pending trap directly on uctx_p. */
void seccomp_emu_deliver_trap_uctx(void *uctx_p);

/* Called from clone_entry.S on payload_stack when g_seccomp_active != 0.
 * Returns {status, val}: status 0 = allow, 1 = errno (val = -errno), 2 = trap. */
struct seccomp_clone_res {
    long status;
    long val;
};
struct seccomp_clone_res seccomp_emu_check_clone(unsigned long *clone_regs,
                                                 uintptr_t guest_ret_pc,
                                                 long unused);

/* Called from clone_entry.S on guest stack (reentry free, SIMD saved) when
 * seccomp_emu_check_clone returned status == 2. Returns updated x0. */
long seccomp_emu_deliver_clone_trap(unsigned long *clone_regs, uintptr_t guest_sp);

/* Post-fork cleanup: discard any stale pending traps belonging to parent TIDs. */
void seccomp_emu_post_fork(void);

#endif
