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
    /* Even with guard=none, generic syscall(__NR_clone, CLONE_NEW*, 0, ...)
     * must enter slow_path so Stage 4 namespace domains handle CLONE_NEW*. */
    movz    x16, #0x0080
    movk    x16, #0x7e02, lsl #16   /* SV_CLONE_NEW_MASK (0x7e020080) */
    tst     x0, x16
    b.ne    slow_path
    b       fast_passthrough
1:
    cbz     w17, 2f
#define SLOW_SYSCALL(n) cmp x8, n; b.eq slow_path
#include "fd_runtime_syscalls.inc"
2:
    /* Fast-path SYS_futex (98): zero overhead unless multi-waiter futex_waitv
     * threads are actively sleeping AND this is a FUTEX_WAKE / FUTEX_WAKE_BITSET. */
    cmp     x8, #__NR_futex
    b.ne    .Lnot_fp_futex
    adrp    x16, g_fwaitv_multi_active
    ldr     w16, [x16, :lo12:g_fwaitv_multi_active]
    cbz     w16, fast_passthrough
    and     w16, w1, #0x7f
    cmp     w16, #1                     /* FUTEX_WAKE */
    b.eq    slow_path
    cmp     w16, #10                    /* FUTEX_WAKE_BITSET */
    b.eq    slow_path
    b       fast_passthrough
.Lnot_fp_futex:
    /* Fast-path SYS_rt_sigprocmask (135): SIG_UNBLOCK (how==1) or query (set==NULL)
     * never blocks protected signals (SIGSYS/SIGSEGV), so skip slow_path safely. */
    cmp     x8, #__NR_rt_sigprocmask
    b.ne    .Lnot_fp_rtsig
    cmp     w0, #1                      /* SIG_UNBLOCK */
    b.eq    fast_passthrough
    cbz     x1, fast_passthrough        /* query current mask */
.Lnot_fp_rtsig:
    /* Stage 1: O(1) memory syscall fast paths (mmap=222, mprotect=226,
     * madvise=233, munmap=215 all fall in [215, 233]). */
    sub     x16, x8, #215
    cmp     x16, #18
    b.hi    .Lfp_slow_table
    cmp     x8, #__NR_mmap
    b.eq    .Lfp_mmap
    cmp     x8, #__NR_mprotect
    b.eq    .Lfp_mprotect
    cmp     x8, #__NR_madvise
    b.eq    .Lfp_madvise
    cmp     x8, #__NR_munmap
    b.eq    .Lfp_munmap
.Lfp_slow_table:
#include "slow_syscalls.inc"
#undef SLOW_SYSCALL
    /* Stage 4B: zero-overhead in parent domain (g_ns_pid_active == 0). Inside
     * a CLONE_NEWPID domain, route PID-sensitive syscalls to slow_path. */
    adrp    x16, g_ns_pid_active
    ldr     w17, [x16, :lo12:g_ns_pid_active]
    cbnz    w17, .Lns_pid_slow_check
    /* --enforce-dac: route cross-UID signal/ptrace syscalls to slow_path. */
    adrp    x16, g_dac_signal_guard
    ldr     w17, [x16, :lo12:g_dac_signal_guard]
    cbz     w17, fast_passthrough
    cmp     x8, #__NR_kill
    b.eq    slow_path
    cmp     x8, #__NR_tgkill
    b.eq    slow_path
    cmp     x8, #__NR_tkill
    b.eq    slow_path
    cmp     x8, #__NR_ptrace
    b.eq    slow_path
    b       fast_passthrough
.Lns_pid_slow_check:
    cmp     x8, #__NR_getpid
    b.eq    slow_path
    cmp     x8, #__NR_getppid
    b.eq    slow_path
    cmp     x8, #__NR_gettid
    b.eq    slow_path
    cmp     x8, #__NR_wait4
    b.eq    slow_path
    cmp     x8, #__NR_waitid
    b.eq    slow_path
    cmp     x8, #__NR_kill
    b.eq    slow_path
    cmp     x8, #__NR_tgkill
    b.eq    slow_path
    cmp     x8, #__NR_tkill
    b.eq    slow_path
    cmp     x8, #__NR_getpgid
    b.eq    slow_path
    cmp     x8, #__NR_setpgid
    b.eq    slow_path
    cmp     x8, #__NR_getsid
    b.eq    slow_path
    cmp     x8, #__NR_set_tid_address
    b.eq    slow_path
    cmp     x8, #__NR_sched_getparam
    b.eq    slow_path
    cmp     x8, #__NR_sched_getscheduler
    b.eq    slow_path
    cmp     x8, #__NR_sched_getattr
    b.eq    slow_path
    cmp     x8, #__NR_prlimit64
    b.eq    slow_path
    cmp     x8, #__NR_getpriority
    b.eq    slow_path
    cmp     x8, #__NR_setpriority
    b.eq    slow_path
    b       fast_passthrough

.Lfp_mmap:
    adrp    x16, g_mem_fastpath
    add     x16, x16, :lo12:g_mem_fastpath
    ldr     x17, [x16]                  /* lo32=enabled, hi32=offline_pending */
    cmp     x17, #1
    b.ne    slow_path
    tst     w2, #4                      /* PROT_EXEC */
    b.ne    slow_path
    tbz     x3, #5, slow_path           /* MAP_ANONYMOUS (0x20) required */
    mov     x16, #0x1010                /* MAP_FIXED | MAP_EXECUTABLE */
    orr     x16, x16, #0x100000         /* | MAP_FIXED_NOREPLACE */
    tst     x3, x16
    b.ne    slow_path
    lsr     x16, x1, #28                /* len >= 256 MiB -> slow_path (39-bit hint) */
    cbnz    x16, slow_path
    cbnz    w2, 1f                      /* PROT_NONE >= 256 KiB -> slow_path (zero-anon JIT tracker) */
    lsr     x16, x1, #18
    cbnz    x16, slow_path
1:
    mov     x17, #0
    b       .Lmem_fast_hit

.Lfp_mprotect:
    adrp    x16, g_mem_fastpath
    add     x16, x16, :lo12:g_mem_fastpath
    ldr     x17, [x16]
    cmp     x17, #1
    b.ne    slow_path
    tst     w2, #4                      /* PROT_EXEC (32-bit ABI) */
    b.ne    slow_path
    cbz     x1, slow_path
    mov     x17, #0x100000
    cmp     x1, x17
    b.hi    slow_path
    adds    x17, x0, x1
    b.cs    slow_path
    add     x16, x16, #8                /* mprot_slow_bm */
    ubfx    x17, x0, #26, #6
    ldr     x16, [x16, x17, lsl #3]
    ubfx    x17, x0, #20, #6
    lsr     x16, x16, x17
    tbnz    x16, #0, slow_path
    add     x17, x0, x1
    sub     x17, x17, #1
    lsr     x16, x0, #20
    cmp     x16, x17, lsr #20
    b.eq    1f
    adrp    x16, g_mem_fastpath
    add     x16, x16, :lo12:g_mem_fastpath
    add     x16, x16, #8
    ubfx    x17, x17, #26, #6
    ldr     x16, [x16, x17, lsl #3]
    add     x17, x0, x1
    sub     x17, x17, #1
    ubfx    x17, x17, #20, #6
    lsr     x16, x16, x17
    tbnz    x16, #0, slow_path
1:
    mov     x17, #1
    b       .Lmem_fast_hit

.Lfp_madvise:
    adrp    x16, g_mem_fastpath
    ldr     w17, [x16, :lo12:g_mem_fastpath]
    cbz     w17, slow_path
    /* Check 32-bit int advice (w2) per kernel ABI. */
    cmp     w2, #4                      /* MADV_DONTNEED */
    b.eq    .Lfp_madv_destr
    cmp     w2, #8                      /* MADV_FREE */
    b.eq    .Lfp_madv_destr
    cmp     w2, #9                      /* MADV_REMOVE */
    b.eq    .Lfp_madv_destr
    cmp     w2, #10                     /* MADV_DONTFORK */
    b.eq    .Lfp_madv_destr
    cmp     w2, #18                     /* MADV_WIPEONFORK */
    b.eq    .Lfp_madv_destr
    cmp     w2, #24                     /* MADV_DONTNEED_LOCKED */
    b.eq    .Lfp_madv_destr
    mov     x17, #2
    b       .Lmem_fast_hit
.Lfp_madv_destr:
    tst     x0, #0xfff
    b.ne    slow_path
    cbz     x1, slow_path
    mov     x17, #0x100000
    cmp     x1, x17
    b.hi    slow_path
    adds    x17, x0, x1
    b.cs    slow_path
    /* Keep [sp - 16 KiB, sp + 16 KiB) out of destructive madvise fast path. */
    mov     x16, sp
    sub     x16, x16, #16384
    cmp     x17, x16
    b.ls    1f
    mov     x16, sp
    add     x16, x16, #16384
    cmp     x0, x16
    b.lo    slow_path
1:
    adrp    x16, g_mem_fastpath
    add     x16, x16, :lo12:g_mem_fastpath
    add     x16, x16, #520              /* munmap_slow_bm */
    ubfx    x17, x0, #26, #6
    ldr     x16, [x16, x17, lsl #3]
    ubfx    x17, x0, #20, #6
    lsr     x16, x16, x17
    tbnz    x16, #0, slow_path
    add     x17, x0, x1
    sub     x17, x17, #1
    lsr     x16, x0, #20
    cmp     x16, x17, lsr #20
    b.eq    2f
    adrp    x16, g_mem_fastpath
    add     x16, x16, :lo12:g_mem_fastpath
    add     x16, x16, #520
    ubfx    x17, x17, #26, #6
    ldr     x16, [x16, x17, lsl #3]
    add     x17, x0, x1
    sub     x17, x17, #1
    ubfx    x17, x17, #20, #6
    lsr     x16, x16, x17
    tbnz    x16, #0, slow_path
2:
    mov     x17, #2
    b       .Lmem_fast_hit

.Lfp_munmap:
    adrp    x16, g_mem_fastpath
    add     x16, x16, :lo12:g_mem_fastpath
    ldr     x17, [x16]
    cmp     x17, #1
    b.ne    slow_path
    cbz     x1, slow_path
    mov     x17, #0x100000
    cmp     x1, x17
    b.hi    slow_path
    adds    x17, x0, x1
    b.cs    slow_path
    /* Protect self-stack teardown (__unmapself). */
    mov     x17, sp
    sub     x17, x17, x0
    cmp     x17, x1
    b.lo    slow_path
    add     x16, x16, #520              /* munmap_slow_bm */
    ubfx    x17, x0, #26, #6
    ldr     x16, [x16, x17, lsl #3]
    ubfx    x17, x0, #20, #6
    lsr     x16, x16, x17
    tbnz    x16, #0, slow_path
    add     x17, x0, x1
    sub     x17, x17, #1
    lsr     x16, x0, #20
    cmp     x16, x17, lsr #20
    b.eq    1f
    adrp    x16, g_mem_fastpath
    add     x16, x16, :lo12:g_mem_fastpath
    add     x16, x16, #520
    ubfx    x17, x17, #26, #6
    ldr     x16, [x16, x17, lsl #3]
    add     x17, x0, x1
    sub     x17, x17, #1
    ubfx    x17, x17, #20, #6
    lsr     x16, x16, x17
    tbnz    x16, #0, slow_path
1:
    mov     x17, #3
    b       .Lmem_fast_hit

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
    stp     x30, xzr, [sp, #240]

    /* The container's ids (fake_ids.c): answered here, nested or not.
     * When user-space seccomp is active, skip so syscall_dispatcher runs
     * seccomp_emu_eval before fake_ids_syscall. */
    adrp    x16, g_seccomp_active
    ldr     w16, [x16, :lo12:g_seccomp_active]
    cbnz    w16, .Lskip_fake_ids
    ldr     x0, [sp, #64]
    mov     x1, sp
    bl      fake_ids_entry
    cbnz    x0, ids_done
.Lskip_fake_ids:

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
    adrp    x16, g_seccomp_pending_traps
    ldr     w16, [x16, :lo12:g_seccomp_pending_traps]
    cbnz    w16, .Lseccomp_deliver_trap
.Lseccomp_trap_done:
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
    adrp    x16, g_seccomp_active
    ldr     w16, [x16, :lo12:g_seccomp_active]
    cbnz    w16, .Lseccomp_fast_check
.Lfast_passthrough_allowed:
    adrp    x16, g_prof_state
    ldr     x16, [x16, :lo12:g_prof_state]
    cbnz    x16, .Lprof_fast
fast_passthrough_call:
    mov     x16, x0
fast_passthrough_svc:
    svc     #0
fast_passthrough_after:
    cmn     x0, #14                     /* -EFAULT? */
    b.eq    .Lfast_efault
    br      x30

.Lfast_efault:
    adrp    x17, g_lazy_seg_active
    ldr     w17, [x17, :lo12:g_lazy_seg_active]
    cbz     w17, .Lfast_efault_ret
    sub     sp, sp, #GPR_SIZE
    stp     x16, x1, [sp, #0]           /* original arg0 preserved in x16 */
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
    mov     x23, sp
    mov     x0, sp
    bl      payload_stack_claim
    mov     x22, x0
    cbz     x0, 1f
    mov     sp, x0
1:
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
    ldr     x0, [x23, #64]              /* nr = saved x8 */
    mov     x1, x23                     /* saved args[0..5] */
    bl      lazy_exec_fix_efault
    mov     x19, x0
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
    mov     x0, x22
    bl      payload_stack_release
    mov     x17, x19                    /* preserve retry flag across GPR restore */
    ldr     x30, [sp, #240]
    ldp     x28, x29, [sp, #224]
    ldp     x26, x27, [sp, #208]
    ldp     x24, x25, [sp, #192]
    ldp     x22, x23, [sp, #176]
    ldp     x20, x21, [sp, #160]
    ldp     x18, x19, [sp, #144]
    ldp     x14, x15, [sp, #112]
    ldp     x12, x13, [sp, #96]
    ldp     x10, x11, [sp, #80]
    ldp     x8, x9, [sp, #64]
    ldp     x6, x7, [sp, #48]
    ldp     x4, x5, [sp, #32]
    ldp     x2, x3, [sp, #16]
    ldp     x0, x1, [sp, #0]
    add     sp, sp, #GPR_SIZE
    cbz     x17, .Lfast_efault_orig
    svc     #0
    br      x30
.Lfast_efault_orig:
    mov     x0, #-14
.Lfast_efault_ret:
    br      x30

.Lmem_fast_hit:
    adrp    x16, g_seccomp_active
    ldr     w16, [x16, :lo12:g_seccomp_active]
    cbnz    w16, .Lmem_fast_seccomp
.Lmem_fast_allowed:
    adrp    x16, g_prof_state
    ldr     x16, [x16, :lo12:g_prof_state]
    cbz     x16, fast_passthrough_call
    stp     x9, x10, [sp, #-16]!
    add     x16, x16, #16
    add     x16, x16, x17, lsl #3
1:
    ldxr    x10, [x16]
    add     x10, x10, #1
    stxr    w9, x10, [x16]
    cbnz    w9, 1b
    ldp     x9, x10, [sp], #16
    adrp    x16, g_prof_state
    ldr     x16, [x16, :lo12:g_prof_state]
    b       .Lprof_fast

.Lseccomp_fast_check:
    cmp     x8, #512
    b.hs    slow_path
    adrp    x16, g_seccomp_allow_bm
    add     x16, x16, :lo12:g_seccomp_allow_bm
    lsr     x17, x8, #6
    ldr     x16, [x16, x17, lsl #3]
    and     x17, x8, #63
    lsr     x16, x16, x17
    tbz     x16, #0, slow_path
    b       .Lfast_passthrough_allowed

.Lmem_fast_seccomp:
    stp     x17, x9, [sp, #-16]!
    cmp     x8, #512
    b.hs    .Lmem_fast_seccomp_slow
    adrp    x16, g_seccomp_allow_bm
    add     x16, x16, :lo12:g_seccomp_allow_bm
    lsr     x9, x8, #6
    ldr     x16, [x16, x9, lsl #3]
    and     x9, x8, #63
    lsr     x16, x16, x9
    tbz     x16, #0, .Lmem_fast_seccomp_slow
    ldp     x17, x9, [sp], #16
    b       .Lmem_fast_allowed
.Lmem_fast_seccomp_slow:
    ldp     x17, x9, [sp], #16
    b       slow_path

.Lseccomp_deliver_trap:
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
    add     x0, sp, #SIMD_SIZE
    mov     x1, x20
    bl      seccomp_emu_maybe_deliver_trap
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
    add     sp, sp, #SIMD_SIZE
    b       .Lseccomp_trap_done

.Lprof_fast:
    cmp     x8, #__NR_exit_group
    b.eq    .Lprof_exit_group
    stp     x9, x10, [sp, #-16]!
    mov     x17, x8
    cmp     x17, #512
    b.lo    1f
    mov     x17, #512
1:
    add     x16, x16, #48
    add     x16, x16, x17, lsl #3
2:
    ldxr    x10, [x16]
    add     x10, x10, #1
    stxr    w9, x10, [x16]
    cbnz    w9, 2b
    ldp     x9, x10, [sp], #16
    b       fast_passthrough_call

.Lprof_exit_group:
    sub     sp, sp, #80
    stp     x0, x1, [sp, #0]
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x8, x29, [sp, #48]
    str     x30, [sp, #64]
    bl      prof_flush_exit
    ldr     x30, [sp, #64]
    ldp     x8, x29, [sp, #48]
    ldp     x4, x5, [sp, #32]
    ldp     x2, x3, [sp, #16]
    ldp     x0, x1, [sp, #0]
    add     sp, sp, #80
    b       fast_passthrough_call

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
    b.eq    .Loff_direct_svc_raw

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
    adrp    x17, g_seccomp_active
    ldr     w17, [x17, :lo12:g_seccomp_active]
    cbnz    w17, .Loff_slow
.Loff_direct_svc_raw:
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

    mov     x0, x21
    bl      integrity_fixup_uc_stack

    mov     x0, sp
    add     x1, sp, #80
    bl      payload_stack_lookup_guest_ctx
    cbnz    x0, .Lsig_on_pstack
    cbz     x21, .Lsig_direct
    ldr     x0, [x21, #432]     /* ucontext->uc_mcontext.sp (e.g. SA_ONSTACK interrupting payload_stack) */
    add     x1, sp, #80
    bl      payload_stack_lookup_guest_ctx
    cbz     x0, .Lsig_direct
    ldr     x25, [sp, #80]
    cbnz    x25, .Lsig_on_pstack

.Lsig_altstack_reentry:
    /* SA_ONSTACK signal interrupted a non-interpreter payload_stack syscall:
     * preserve POSIX SA_ONSTACK (stay on the thread's sigaltstack) and only
     * suspend/resume the reentry guard across the guest handler. */
    sub     sp, sp, #32
    add     x0, sp, #8          /* &saved_tid */
    bl      reentry_suspend_current
    str     x0, [sp, #0]        /* saved reentry_slot */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    blr     x22
    ldr     x0, [sp, #0]
    ldr     x1, [sp, #8]
    bl      reentry_resume_current
    add     sp, sp, #32
    b       .Lsig_done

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
    ldr     x10, [x21, #432]
    cmp     x10, x24
    b.ne    2f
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

/* Execute a fast syscall through fast_passthrough_svc so guest-installed
 * seccomp-BPF filters observe BRK-trapped syscalls identically to stubs.
 * long brk_fast_passthrough_call(long nr, const uint64_t regs[6]); */
    .align 4
    .global brk_fast_passthrough_call
    .type brk_fast_passthrough_call, %function
brk_fast_passthrough_call:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x8, x0
    mov     x9, x1
    ldp     x0, x1, [x9, #0]
    ldp     x2, x3, [x9, #16]
    ldp     x4, x5, [x9, #32]
    bl      fast_passthrough_call
    ldp     x29, x30, [sp], #16
    ret

/* Execute clone(CLONE_THREAD) from a BRK SIGTRAP handler:
 *   x0=flags, x1=child_sp_tramp (struct brk_clone_frame *), x2=ptid, x3=tls, x4=ctid.
 * Parent returns child TID/error; child restores full GPR/SIMD/FP/sigmask state,
 * switches sp to orig_sp (leaving CLONE_CHILD_KEEP untouched), and jumps to ret_pc. */
    .align 4
    .global brk_clone_thread_svc
    .type brk_clone_thread_svc, %function
brk_clone_thread_svc:
    mov     x8, #__NR_clone
    svc     #0
    cbnz    x0, 1f
    /* Child thread: sp points to struct brk_clone_frame. */
    mov     x0, #2                  /* SIG_SETMASK */
    add     x1, sp, #264            /* &cf->sigmask */
    mov     x2, #0
    mov     x3, #8
    mov     x8, #__NR_rt_sigprocmask
    svc     #0
    ldr     w0, [sp, #272]          /* fpsr */
    ldr     w1, [sp, #276]          /* fpcr */
    msr     fpsr, x0
    msr     fpcr, x1
    add     x9, sp, #288            /* cf->vregs */
    ldp     q0, q1, [x9, #0]
    ldp     q2, q3, [x9, #32]
    ldp     q4, q5, [x9, #64]
    ldp     q6, q7, [x9, #96]
    ldp     q8, q9, [x9, #128]
    ldp     q10, q11, [x9, #160]
    ldp     q12, q13, [x9, #192]
    ldp     q14, q15, [x9, #224]
    ldp     q16, q17, [x9, #256]
    ldp     q18, q19, [x9, #288]
    ldp     q20, q21, [x9, #320]
    ldp     q22, q23, [x9, #352]
    ldp     q24, q25, [x9, #384]
    ldp     q26, q27, [x9, #416]
    ldp     q28, q29, [x9, #448]
    ldp     q30, q31, [x9, #480]
    ldp     x0, x1, [sp, #0]
    ldp     x2, x3, [sp, #16]
    ldp     x4, x5, [sp, #32]
    ldp     x6, x7, [sp, #48]
    ldp     x8, x9, [sp, #64]
    ldp     x10, x11, [sp, #80]
    ldp     x12, x13, [sp, #96]
    ldp     x14, x15, [sp, #112]
    ldp     x18, x19, [sp, #144]
    ldp     x20, x21, [sp, #160]
    ldp     x22, x23, [sp, #176]
    ldp     x24, x25, [sp, #192]
    ldp     x26, x27, [sp, #208]
    ldp     x28, x29, [sp, #224]
    ldr     x30, [sp, #240]
    ldr     x17, [sp, #248]         /* orig_sp */
    ldr     x16, [sp, #256]         /* ret_pc */
    mov     sp, x17
    br      x16
1:
    ret
