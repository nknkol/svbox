.text
    .align 4
    .global _start
    .extern g_payload_config

#include "syscall_nums.h"
#include "stub.h"

/* The guest's stack holds only the saved general registers (the pt_regs
 * the dispatcher reads and writes); the SIMD registers and every C frame
 * after the two small general-registers-only calls go on a payload stack
 * (payload_stack.c says why). */
.equ    GPR_SIZE,       256
.equ    SIMD_SIZE,      512

_start:
    b       real_entry

    /* Payload Header: used by loader to find config block */
    .word   0x484F4F4B          /* Magic: "HOOK" */
    .word   g_payload_config - _start /* Offset to config struct */
    .word   PAYLOAD_ABI_VERSION /* elf_abi.h */

    /* Fixed offset 16, used only by the dedicated clone stub. */
    b clone_entry
real_entry:
    /* The kernel takes the syscall number as the int in w8: decide on the
     * same 32 bits (high bits must not route a known call past the slow
     * path). The guest's x8 upper half is not preserved by this entry. */
    mov     w8, w8
    /* rt_sigreturn must see the original user stack; bypass */
    cmp     x8, #__NR_rt_sigreturn
    b.eq    fast_path_sigreturn

    /* Stackless thread-stack teardown: mmap(own_stack, len, PROT_NONE,
     * MAP_FIXED|MAP_ANONYMOUS, -1, 0) turns the current SP into PROT_NONE, so
     * neither slow_path nor stub.c's post-call reload can read SP after svc #0.
     * Unwind stub.c's frame BEFORE svc #0 and branch directly to return_addr. */
    cmp     x8, #__NR_mmap
    b.ne    .Lnot_self_prot_none
    cbnz    x2, .Lnot_self_prot_none
    cmn     x4, #1
    b.ne    .Lnot_self_prot_none
    and     x16, x3, #0x30
    cmp     x16, #0x30
    b.ne    .Lnot_self_prot_none
    mov     x16, sp
    sub     x16, x16, x0
    cmp     x16, x1
    b.hs    .Lnot_self_prot_none
    ldr     w16, [x30, #16]
    lsr     w17, w16, #26
    cmp     w17, #5                     /* verify B <imm26> at stub word 15 */
    b.ne    .Lnot_self_prot_none
    sbfx    x17, x16, #0, #26
    add     x17, x30, x17, lsl #2
    add     x17, x17, #16               /* x17 = guest return_addr */
    ldr     x30, [sp, #0x10]
    ldr     x16, [sp, #0x00]
    add     sp, sp, #0x60
    svc     #0
    br      x17
.Lnot_self_prot_none:

    /* Direct entry callers keep raw clone when guard is off. When the FD
     * runtime is active (g_payload_config.guard != 0 at offset 0), clone and
     * FD-runtime syscalls route to slow_path; otherwise they stay on the fast
     * passthrough path. x16/x17 are caller-saved scratch in stub.c/backstop.c. */
    adrp    x16, g_payload_config
    ldr     w17, [x16, :lo12:g_payload_config]
    cmp     x8, #__NR_clone
    b.ne    1f
    cbnz    w17, slow_path
    b       fast_passthrough
1:
    cbz     w17, 2f
#define SLOW_SYSCALL(n) cmp x8, n; b.eq slow_path
#include "fd_runtime_syscalls.inc"
2:
#include "slow_syscalls.inc"
#undef SLOW_SYSCALL
    b       fast_passthrough

slow_path:
    sub     sp, sp, #GPR_SIZE
    stp     x0, x1, [sp, #0]
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x19, [sp, #144]
    stp     x20, x21, [sp, #160]
    stp     x22, x23, [sp, #176]
    stp     x24, x25, [sp, #192]
    stp     x26, x27, [sp, #208]
    stp     x28, x29, [sp, #224]
    str     x30, [sp, #240]

    /* The container's ids (fake_ids.c): answered here, nested or not. */
    ldr     x0, [sp, #64]
    mov     x1, sp
    bl      fake_ids_entry
    cbnz    x0, ids_done

    /* Reentry guard: bail out if this thread is already inside the hook.
     * Built general-registers-only, as payload_stack_claim: the SIMD
     * registers are not saved yet. */
    bl      reentry_try_enter
    cbnz    x0, 1f
    adrp    x16, g_payload_config
    ldr     w17, [x16, :lo12:g_payload_config]
    cbz     w17, reentry_bypass
    mov     x0, #-35 /* EDEADLK; never bypass nested metadata mutations */
    b       guard_error
1:
    tbnz    x0, #63, guard_error
    mov     x19, x0
    ldr     x21, [x19] /* Owner TID: leave releases only its own lease. */

    /* Onto a payload stack (none: stay on this one). x23 = the saved
     * general registers, x22 = the stack to give back. Pass guest SP so
     * payload_sig_trampoline can restore the real guest stack for async signals. */
    mov     x0, sp
    bl      payload_stack_claim
    mov     x22, x0
    mov     x23, sp
    cbz     x0, 2f
    mov     sp, x0
2:
    sub     sp, sp, #SIMD_SIZE
    stp     q0, q1, [sp, #0]
    stp     q2, q3, [sp, #32]
    stp     q4, q5, [sp, #64]
    stp     q6, q7, [sp, #96]
    stp     q8, q9, [sp, #128]
    stp     q10, q11, [sp, #160]
    stp     q12, q13, [sp, #192]
    stp     q14, q15, [sp, #224]
    stp     q16, q17, [sp, #256]
    stp     q18, q19, [sp, #288]
    stp     q20, q21, [sp, #320]
    stp     q22, q23, [sp, #352]
    stp     q24, q25, [sp, #384]
    stp     q26, q27, [sp, #416]
    stp     q28, q29, [sp, #448]
    stp     q30, q31, [sp, #480]

    /* Call dispatcher: x0=syscall no, x1=pt_regs (the syscall number as
     * saved: the calls above clobbered x8) */
    ldr     x0, [x23, #64]
    mov     x1, x23
    bl      syscall_dispatcher
    mov     x20, x0

    ldp     q30, q31, [sp, #480]
    ldp     q28, q29, [sp, #448]
    ldp     q26, q27, [sp, #416]
    ldp     q24, q25, [sp, #384]
    ldp     q22, q23, [sp, #352]
    ldp     q20, q21, [sp, #320]
    ldp     q18, q19, [sp, #288]
    ldp     q16, q17, [sp, #256]
    ldp     q14, q15, [sp, #224]
    ldp     q12, q13, [sp, #192]
    ldp     q10, q11, [sp, #160]
    ldp     q8, q9, [sp, #128]
    ldp     q6, q7, [sp, #96]
    ldp     q4, q5, [sp, #64]
    ldp     q2, q3, [sp, #32]
    ldp     q0, q1, [sp, #0]
    mov     sp, x23
    /* After the SIMD registers are back: general-registers-only calls. */
    mov     x0, x22
    bl      payload_stack_release
    mov     x0, x19
    mov     x1, x21
    bl      reentry_leave_owned
    mov     x0, x20
guard_error:
    /* Errors return to the guest without executing its syscall. */
    str     x0, [sp, #0]
    ldr     x30, [sp, #240]
    ldp     x28, x29, [sp, #224]
    ldp     x26, x27, [sp, #208]
    ldp     x24, x25, [sp, #192]
    ldp     x22, x23, [sp, #176]
    ldp     x20, x21, [sp, #160]
    ldp     x18, x19, [sp, #144]
    ldp     x16, x17, [sp, #128]
    ldp     x14, x15, [sp, #112]
    ldp     x12, x13, [sp, #96]
    ldp     x10, x11, [sp, #80]
    ldp     x8, x9, [sp, #64]
    ldp     x6, x7, [sp, #48]
    ldp     x4, x5, [sp, #32]
    ldp     x2, x3, [sp, #16]
    ldp     x0, x1, [sp, #0]
    add     sp, sp, #GPR_SIZE
    br      x30

ids_done:
    ldr     x30, [sp, #240]
    ldp     x28, x29, [sp, #224]
    ldp     x26, x27, [sp, #208]
    ldp     x24, x25, [sp, #192]
    ldp     x22, x23, [sp, #176]
    ldp     x20, x21, [sp, #160]
    ldp     x18, x19, [sp, #144]
    ldp     x16, x17, [sp, #128]
    ldp     x14, x15, [sp, #112]
    ldp     x12, x13, [sp, #96]
    ldp     x10, x11, [sp, #80]
    ldp     x8, x9,   [sp, #64]
    ldp     x6, x7,   [sp, #48]
    ldp     x4, x5,   [sp, #32]
    ldp     x2, x3,   [sp, #16]
    ldp     x0, x1,   [sp, #0]
    add     sp, sp, #GPR_SIZE
    br      x30

reentry_bypass:
    /* Already handling a syscall in this thread: restore state and fall back */
    ldr     x30, [sp, #240]
    ldp     x28, x29, [sp, #224]
    ldp     x26, x27, [sp, #208]
    ldp     x24, x25, [sp, #192]
    ldp     x22, x23, [sp, #176]
    ldp     x20, x21, [sp, #160]
    ldp     x18, x19, [sp, #144]
    ldp     x16, x17, [sp, #128]
    ldp     x14, x15, [sp, #112]
    ldp     x12, x13, [sp, #96]
    ldp     x10, x11, [sp, #80]
    ldp     x8, x9, [sp, #64]
    ldp     x6, x7, [sp, #48]
    ldp     x4, x5, [sp, #32]
    ldp     x2, x3, [sp, #16]
    ldp     x0, x1, [sp, #0]
    add     sp, sp, #GPR_SIZE
    svc     #0
    br      x30

    .global fast_passthrough_svc
    .global fast_passthrough_after
fast_passthrough:
fast_passthrough_svc:
    svc     #0
fast_passthrough_after:
    br      x30

fast_path_sigreturn:
    svc     #0
    br      x30

/* Pre-signed offline SVC trampoline entry (0-WCM compliant):
 *   Entry: x16 = exact return PC (site_va + 4), x30 = authentic guest LR,
 *          x0..x5 = syscall args, x8 = syscall number, sp = guest SP, x18 = SCS.
 *   Fast path (non-intercepted syscalls): zero stack touch, direct `svc #0; br x16`
 *   inside seccomp-allowlisted payload RX (0 SIGSYS).
 *   Slow path (intercepted syscalls): preserves {x16, x30} in 16B on guest stack,
 *   routes through shared `slow_path` -> `syscall_dispatcher`, restores authentic
 *   x30 & sp, and branches back to x16. */
    .align 4
    .global offline_svc_entry
    .type offline_svc_entry, %function
offline_svc_entry:
    mov     w8, w8
    cmp     x8, #__NR_rt_sigreturn
    b.eq    .Loff_direct_svc

    /* Tier 1 fast-path: mirror seccomp backstop's fast_io allowlist so hot I/O
     * and synchronization syscalls execute direct `svc #0` without entering
     * slow_path or scanning the full slow_syscalls table. */
    adrp    x17, g_offline_svc_fast_io
    ldr     w17, [x17, :lo12:g_offline_svc_fast_io]
    cbz     w17, .Loff_slow_check
    /* Hot contiguous I/O block: lseek(62), read(63), write(64), readv(65),
     * writev(66), pread64(67), pwrite64(68). */
    sub     x17, x8, #62
    cmp     x17, #6
    b.ls    .Loff_direct_svc
    cmp     x8, #98             /* futex */
    b.eq    .Loff_direct_svc
    cmp     x8, #113            /* clock_gettime */
    b.eq    .Loff_direct_svc
    cmp     x8, #22             /* epoll_pwait */
    b.eq    .Loff_direct_svc
    cmp     x8, #21             /* epoll_ctl */
    b.eq    .Loff_direct_svc
    cmp     x8, #172            /* getpid */
    b.eq    .Loff_direct_svc
    cmp     x8, #173            /* getppid */
    b.eq    .Loff_direct_svc
    cmp     x8, #178            /* gettid */
    b.eq    .Loff_direct_svc
    cmp     x8, #124            /* sched_yield */
    b.eq    .Loff_direct_svc
    cmp     x8, #73             /* ppoll */
    b.eq    .Loff_direct_svc
    cmp     x8, #101            /* nanosleep */
    b.eq    .Loff_direct_svc
    cmp     x8, #115            /* clock_nanosleep */
    b.eq    .Loff_direct_svc
    cmp     x8, #278            /* getrandom */
    b.eq    .Loff_direct_svc
    cmp     x8, #283            /* membarrier */
    b.eq    .Loff_direct_svc
    /* Connected sendto(206)/recvfrom(207) with addr == NULL */
    sub     x17, x8, #206
    cmp     x17, #1
    b.hi    .Loff_slow_check
    cbz     x4, .Loff_direct_svc

.Loff_slow_check:
    /* Stackless self-teardown mmap(own_stack, len, PROT_NONE, MAP_FIXED|MAP_ANON, -1, 0):
     * execute directly without touching guest SP. */
    cmp     x8, #__NR_mmap
    b.ne    .Loff_not_self_prot_none
    cbnz    x2, .Loff_not_self_prot_none
    cmn     x4, #1
    b.ne    .Loff_not_self_prot_none
    and     x17, x3, #0x30
    cmp     x17, #0x30
    b.ne    .Loff_not_self_prot_none
    mov     x17, sp
    sub     x17, x17, x0
    cmp     x17, x1
    b.lo    .Loff_direct_svc
.Loff_not_self_prot_none:

    adrp    x17, g_payload_config
    ldr     w17, [x17, :lo12:g_payload_config]
    cmp     x8, #__NR_clone
    b.ne    .Loff_not_clone
    cbnz    w17, .Loff_slow
    b       .Loff_direct_svc
.Loff_not_clone:
    cbz     w17, .Loff_check_slow
#define SLOW_SYSCALL(n) cmp x8, n; b.eq .Loff_slow
#include "fd_runtime_syscalls.inc"
.Loff_check_slow:
#include "slow_syscalls.inc"
#undef SLOW_SYSCALL
.Loff_direct_svc:
    svc     #0
    br      x16

.Loff_slow:
    stp     x16, x30, [sp, #-16]!
    adr     x30, .Loff_slow_ret
    b       slow_path

.Loff_slow_ret:
    ldp     x16, x30, [sp], #16
    br      x16

/* Generic async signal trampoline: if a guest signal handler (installed without
 * SA_ONSTACK) interrupts a thread while SP is on svbox's payload_stack, switch
 * SP back onto the thread's saved real guest stack (right below pt_regs), patch
 * ucontext->uc_mcontext.sp, temporarily suspend the reentry lease, invoke the
 * guest handler, and restore everything cleanly before returning to rt_sigreturn. */
    .align 4
    .global payload_sig_trampoline
    .type payload_sig_trampoline, %function
payload_sig_trampoline:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    str     xzr, [sp, #80]      /* live_regs_ptr output slot */

    mov     x19, x0             /* sig */
    mov     x20, x1             /* siginfo_t * */
    mov     x21, x2             /* ucontext_t * */

    mov     x0, x19
    bl      integrity_get_sig_handler
    mov     x22, x0             /* guest sa_handler */
    cbz     x22, .Lsig_done

    mov     x0, sp
    add     x1, sp, #80
    bl      payload_stack_lookup_guest_ctx
    cbnz    x0, .Lsig_on_pstack
    cbz     x21, .Lsig_direct
    ldr     x0, [x21, #432]     /* ucontext->uc_mcontext.sp (e.g. SA_ONSTACK interrupting payload_stack) */
    add     x1, sp, #80
    bl      payload_stack_lookup_guest_ctx
    cbz     x0, .Lsig_direct

.Lsig_on_pstack:
    /* Interrupted on payload_stack: switch onto real guest stack (x0).
     * If live_regs_ptr is non-NULL (interrupted while interpreting guest code),
     * spill all 31 live guest GPRs (x0..x30) onto the guest stack below guest SP
     * so conservative stack scanners see every live register root. */
    mov     x23, sp             /* saved payload SP */
    and     x24, x0, #-16       /* 16-byte aligned real guest SP */
    ldr     x25, [x23, #80]     /* live_regs_ptr (or 0) */
    cbz     x25, .Lsig_no_spill
    sub     sp, x24, #288       /* 32B scratch + 256B for 31 guest GPRs */
    add     x9, sp, #32
    mov     x10, #31
.Lsig_spill_loop:
    ldr     x11, [x25], #8
    str     x11, [x9], #8
    subs    x10, x10, #1
    b.ne    .Lsig_spill_loop
    b       .Lsig_sp_ready
.Lsig_no_spill:
    sub     sp, x24, #32
.Lsig_sp_ready:
    add     x0, sp, #8          /* &saved_tid */
    bl      reentry_suspend_current
    str     x0, [sp, #0]        /* saved reentry_slot */

    cbz     x21, 1f
    ldr     x9, [x21, #432]     /* ucontext->uc_mcontext.sp */
    str     x9, [sp, #16]
    str     x24, [x21, #432]
1:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    blr     x22

    cbz     x21, 2f
    ldr     x9, [sp, #16]
    str     x9, [x21, #432]
2:
    ldr     x0, [sp, #0]
    ldr     x1, [sp, #8]
    bl      reentry_resume_current
    mov     sp, x23
    b       .Lsig_done

.Lsig_direct:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    blr     x22

.Lsig_done:
    mov     x0, x21
    bl      integrity_sanitize_sigreturn_mask
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

/* Run fn(a0, a1, a2) on a dedicated 64 KiB payload stack so signal-context
 * dispatch (e.g. hybrid-exec fault handling and nested guest syscalls like
 * openat/walk) cannot overflow small thread sigaltstacks (8-16 KiB). */
    .align 4
    .global payload_call_on_stack
    .type payload_call_on_stack, %function
payload_call_on_stack:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    mov     x19, x0             /* fn */
    mov     x20, x1             /* a0 */
    mov     x21, x2             /* a1 */
    mov     x22, x3             /* a2 */
    mov     x0, x4              /* guest_sp */
    bl      payload_stack_claim
    mov     x23, x0             /* claimed stack top (or 0) */
    mov     x24, sp             /* saved caller sp */
    cbz     x23, 1f
    mov     sp, x23
1:
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    blr     x19
    mov     x19, x0             /* return value */
    mov     sp, x24             /* restore caller sp before releasing stack */
    cbz     x23, 2f
    mov     x0, x23
    bl      payload_stack_release
2:
    mov     x0, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
