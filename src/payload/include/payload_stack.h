/* SPDX-License-Identifier: MIT */
#ifndef PAYLOAD_STACK_H
#define PAYLOAD_STACK_H
/* Stacks for the intercepted calls (arch/aarch64/payload_stack.c), mapped
 * when first claimed: as many as threads in calls at once (one per
 * reentry slot). More than that: those run on their own stack. */
#define PAYLOAD_STACKS 1024
#define PAYLOAD_STACK_SIZE (64 * 1024)
#include <stdint.h>
/* The top of a stack now owned by this thread, or 0 (none free, or this
 * thread is on one already). guest_sp is saved so async signal trampolines
 * can switch back onto the thread's real stack before invoking guest handlers. */
void *payload_stack_claim(void *guest_sp);
void payload_stack_release(void *top);
void payload_stack_release_current(void);
void *payload_stack_lookup_guest_sp(uintptr_t cur_sp);
void *payload_stack_lookup_guest_ctx(uintptr_t cur_sp, const uint64_t **regs_out);
void payload_stack_bind_live_cpu(uint64_t *sp_ptr, const uint64_t *regs_ptr,
                                 uint64_t **prev_sp_out, const uint64_t **prev_regs_out);
uintptr_t payload_stack_enter_alt(uintptr_t guest_sp);
void payload_stack_leave_alt(uintptr_t prev_guest_sp);
void payload_stack_clone_finish(unsigned long flags, long result);
#endif
