/* SPDX-License-Identifier: MIT */
/* The stacks the intercepted calls run on (entry.S). Built with
 * -mgeneral-regs-only: entry.S calls in here before it has saved the guest's
 * SIMD registers, which it then saves on the stack claimed here.
 *
 * A guest stack can be small and its program can count on what lies just
 * below its SP being its own: a Go goroutine has a few hundred bytes there
 * at a system call (the next goroutine's stack follows), musl's posix_spawn
 * gives a vfork child about 5 KiB right above the suspended parent's frame.
 * So the guest stack holds only the stub's frame and the saved general
 * registers; everything else runs here. A stack is claimed by thread id and
 * given back on return; the parent of a vfork child that exec'd gives back
 * what the child held when vfork returns (the memory is shared), and a
 * forked child starts with none claimed. None free (or already on one, a
 * nested call): the current stack. */
#include <asm/unistd.h>
#include <errno.h>
#include "payload_stack.h"

extern long raw_syscall(long, long, long, long, long, long, long);

static struct payload_stack {
    long owner;
    void *base;
    void *guest_sp;
    uint64_t *live_sp_ptr;
    const uint64_t *live_regs_ptr;
} payload_stacks[PAYLOAD_STACKS];
/* Slots ever claimed: scans stop there (most processes use a few). */
static int payload_stacks_used;

/* Per-thread saved real guest SP while a thread is running on a kernel
 * sigaltstack inside svbox's SIGSEGV handler (before/after payload_stack_claim
 * or during a nested SIGSEGV where payload_stack_claim returns 0). */
struct alt_guest_slot {
    long tid;
    uintptr_t guest_sp;
};
static struct alt_guest_slot alt_guest_slots[PAYLOAD_STACKS];
static int alt_guest_used;

/* Per-thread live guest CPU binding when executing on an external interpreter
 * stack (outside payload_stack and sigaltstack). */
struct ext_live_slot {
    long tid;
    uint64_t *live_sp_ptr;
    const uint64_t *live_regs_ptr;
};
static struct ext_live_slot ext_live_slots[PAYLOAD_STACKS];
static int ext_live_used;

/* Zero-syscall tpidr_el0-keyed fast cache for external interpreter stacks.
 * Cleared on fork() (non-CLONE_VM) in payload_stack_clone_finish(). */
#define TPIDR_LIVE_SLOTS 512
#define TPIDR_LIVE_MASK  (TPIDR_LIVE_SLOTS - 1)
struct tpidr_live_slot {
    uint64_t tpidr;
    uint64_t *live_sp_ptr;
    const uint64_t *live_regs_ptr;
};
static struct tpidr_live_slot tpidr_live_slots[TPIDR_LIVE_SLOTS];

static inline uint64_t read_tpidr_el0(void)
{
    uint64_t tp = 0;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    return tp;
}

static inline struct tpidr_live_slot *find_or_claim_tpidr_slot(uint64_t tp, int create)
{
    if (!tp)
        return (struct tpidr_live_slot *)0;
    uint32_t h = (uint32_t)((tp >> 4) ^ (tp >> 13)) & TPIDR_LIVE_MASK;
    for (uint32_t p = 0; p < 8u; p++) {
        struct tpidr_live_slot *sl = &tpidr_live_slots[(h + p) & TPIDR_LIVE_MASK];
        uint64_t cur = __atomic_load_n(&sl->tpidr, __ATOMIC_ACQUIRE);
        if (cur == tp)
            return sl;
        if (cur == 0ul) {
            if (!create)
                return (struct tpidr_live_slot *)0;
            uint64_t zero = 0ul;
            if (__atomic_compare_exchange_n(&sl->tpidr, &zero, tp, 0,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return sl;
            if (zero == tp)
                return sl;
        }
    }
    return (struct tpidr_live_slot *)0;
}

struct k_sigaltstack_rec {
    void *ss_sp;
    int ss_flags;
    int _pad;
    unsigned long ss_size;
};

static int sp_is_on_sigaltstack(uintptr_t cur_sp)
{
    struct k_sigaltstack_rec oss;
    oss.ss_sp = (void *)0;
    oss.ss_flags = 0;
    oss._pad = 0;
    oss.ss_size = 0;
    if (raw_syscall(__NR_sigaltstack, 0, (long)&oss, 0, 0, 0, 0) != 0)
        return 0;
    if (oss.ss_sp && oss.ss_size) {
        uintptr_t lo = (uintptr_t)oss.ss_sp;
        uintptr_t hi = lo + (uintptr_t)oss.ss_size;
        if (hi > lo && cur_sp >= lo && cur_sp < hi)
            return 1;
    }
    return 0;
}

static int sp_is_on_payload_stack(uintptr_t cur_sp)
{
    int used = __atomic_load_n(&payload_stacks_used, __ATOMIC_ACQUIRE);
    for (int i = 0; i < used; i++) {
        uintptr_t base = (uintptr_t)__atomic_load_n(&payload_stacks[i].base, __ATOMIC_ACQUIRE);
        if (base && cur_sp >= base && cur_sp < base + PAYLOAD_STACK_SIZE)
            return 1;
    }
    return 0;
}

uintptr_t payload_stack_enter_alt(uintptr_t guest_sp)
{
    if (guest_sp < 0x10000ul || sp_is_on_payload_stack(guest_sp) || sp_is_on_sigaltstack(guest_sp))
        return ~(uintptr_t)0;
    long tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    if (tid <= 0)
        return ~(uintptr_t)0;
    int used = __atomic_load_n(&alt_guest_used, __ATOMIC_ACQUIRE);
    for (int i = 0; i < used; i++) {
        if (__atomic_load_n(&alt_guest_slots[i].tid, __ATOMIC_RELAXED) == tid) {
            uintptr_t prev = __atomic_load_n(&alt_guest_slots[i].guest_sp, __ATOMIC_RELAXED);
            __atomic_store_n(&alt_guest_slots[i].guest_sp, guest_sp, __ATOMIC_RELEASE);
            return prev ? prev : 1ul; /* 1ul sentinel means slot was already owned with 0 */
        }
    }
    for (int i = 0; i < PAYLOAD_STACKS; i++) {
        long zero = 0;
        if (!__atomic_compare_exchange_n(&alt_guest_slots[i].tid, &zero, tid, 0,
                                         __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            continue;
        int seen = __atomic_load_n(&alt_guest_used, __ATOMIC_RELAXED);
        while (seen <= i && !__atomic_compare_exchange_n(&alt_guest_used, &seen, i + 1, 0,
                                                         __ATOMIC_RELEASE, __ATOMIC_RELAXED))
            ;
        __atomic_store_n(&alt_guest_slots[i].guest_sp, guest_sp, __ATOMIC_RELEASE);
        return 0;
    }
    return ~(uintptr_t)0;
}

void payload_stack_leave_alt(uintptr_t prev_guest_sp)
{
    if (prev_guest_sp == ~(uintptr_t)0)
        return;
    long tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    if (tid <= 0)
        return;
    int used = __atomic_load_n(&alt_guest_used, __ATOMIC_ACQUIRE);
    for (int i = 0; i < used; i++) {
        if (__atomic_load_n(&alt_guest_slots[i].tid, __ATOMIC_RELAXED) == tid) {
            if (prev_guest_sp >= 0x10000ul) {
                __atomic_store_n(&alt_guest_slots[i].guest_sp, prev_guest_sp, __ATOMIC_RELEASE);
            } else {
                __atomic_store_n(&alt_guest_slots[i].guest_sp, (uintptr_t)0, __ATOMIC_RELAXED);
                __atomic_store_n(&alt_guest_slots[i].tid, 0, __ATOMIC_RELEASE);
            }
            return;
        }
    }
}

void *payload_stack_claim(void *guest_sp)
{
    long tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    if (tid <= 0)
        return 0;
    int used = __atomic_load_n(&payload_stacks_used, __ATOMIC_ACQUIRE);
    for (int i = 0; i < used; i++)
        if (__atomic_load_n(&payload_stacks[i].owner, __ATOMIC_RELAXED) == tid)
            return 0; /* Already on it (a nested call). */
    for (int pass = 0; pass < 2; pass++)
    for (int i = 0; i < PAYLOAD_STACKS; i++) {
        /* Second pass: stacks of threads that exited holding them (a thread
         * that unmapped its own stack exits from the payload). */
        if (pass) {
            long owner = __atomic_load_n(&payload_stacks[i].owner, __ATOMIC_RELAXED);
            if (owner > 0 && raw_syscall(__NR_tgkill, raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0),
                                         owner, 0, 0, 0, 0) == -ESRCH)
                __atomic_compare_exchange_n(&payload_stacks[i].owner, &owner, 0, 0,
                                            __ATOMIC_RELAXED, __ATOMIC_RELAXED);
        }
        struct payload_stack *s = &payload_stacks[i];
        long free_owner = 0;
        if (!__atomic_compare_exchange_n(&s->owner, &free_owner, tid, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            continue;
        int seen = __atomic_load_n(&payload_stacks_used, __ATOMIC_RELAXED);
        while (seen <= i && !__atomic_compare_exchange_n(&payload_stacks_used, &seen, i + 1, 0,
                                                         __ATOMIC_RELEASE, __ATOMIC_RELAXED))
            ;
        void *base = __atomic_load_n(&s->base, __ATOMIC_ACQUIRE);
        if (!base) {
            long mem = raw_syscall(__NR_mmap, 0, PAYLOAD_STACK_SIZE, 3, 0x22, -1, 0);
            if ((unsigned long)mem >= (unsigned long)-4095) {
                __atomic_store_n(&s->owner, 0, __ATOMIC_RELEASE);
                return 0;
            }
            base = (void *)mem;
            __atomic_store_n(&s->base, base, __ATOMIC_RELEASE);
        }
        __atomic_store_n(&s->live_sp_ptr, (uint64_t *)0, __ATOMIC_RELAXED);
        __atomic_store_n(&s->live_regs_ptr, (const uint64_t *)0, __ATOMIC_RELAXED);
        __atomic_store_n(&s->guest_sp, guest_sp, __ATOMIC_RELEASE);
        return (char *)base + PAYLOAD_STACK_SIZE;
    }
    return 0;
}

void payload_stack_release(void *top)
{
    if (!top)
        return;
    int used = __atomic_load_n(&payload_stacks_used, __ATOMIC_ACQUIRE);
    for (int i = 0; i < used; i++)
        if ((char *)__atomic_load_n(&payload_stacks[i].base, __ATOMIC_ACQUIRE) + PAYLOAD_STACK_SIZE == top) {
            __atomic_store_n(&payload_stacks[i].live_sp_ptr, (uint64_t *)0, __ATOMIC_RELAXED);
            __atomic_store_n(&payload_stacks[i].live_regs_ptr, (const uint64_t *)0, __ATOMIC_RELAXED);
            __atomic_store_n(&payload_stacks[i].guest_sp, (void *)0, __ATOMIC_RELEASE);
            __atomic_store_n(&payload_stacks[i].owner, 0, __ATOMIC_RELEASE);
            return;
        }
}

void payload_stack_release_current(void)
{
    long tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    if (tid <= 0)
        return;
    int used = __atomic_load_n(&payload_stacks_used, __ATOMIC_ACQUIRE);
    for (int i = 0; i < used; i++) {
        if (__atomic_load_n(&payload_stacks[i].owner, __ATOMIC_RELAXED) == tid) {
            __atomic_store_n(&payload_stacks[i].live_sp_ptr, (uint64_t *)0, __ATOMIC_RELAXED);
            __atomic_store_n(&payload_stacks[i].live_regs_ptr, (const uint64_t *)0, __ATOMIC_RELAXED);
            __atomic_store_n(&payload_stacks[i].guest_sp, (void *)0, __ATOMIC_RELEASE);
            __atomic_store_n(&payload_stacks[i].owner, 0, __ATOMIC_RELEASE);
            return;
        }
    }
}

void *payload_stack_lookup_guest_ctx(uintptr_t cur_sp, const uint64_t **regs_out)
{
    if (regs_out)
        *regs_out = (const uint64_t *)0;
    int used = __atomic_load_n(&payload_stacks_used, __ATOMIC_ACQUIRE);
    for (int i = 0; i < used; i++) {
        uintptr_t base = (uintptr_t)__atomic_load_n(&payload_stacks[i].base, __ATOMIC_ACQUIRE);
        if (base && cur_sp >= base && cur_sp < base + PAYLOAD_STACK_SIZE) {
            uint64_t *lsp = __atomic_load_n(&payload_stacks[i].live_sp_ptr, __ATOMIC_ACQUIRE);
            const uint64_t *lrp = __atomic_load_n(&payload_stacks[i].live_regs_ptr, __ATOMIC_ACQUIRE);
            void *gsp = __atomic_load_n(&payload_stacks[i].guest_sp, __ATOMIC_ACQUIRE);
            if (lsp) {
                uint64_t cur = __atomic_load_n(lsp, __ATOMIC_RELAXED);
                if (cur >= 0x10000ul) {
                    if (regs_out)
                        *regs_out = lrp;
                    return (void *)(uintptr_t)cur;
                }
            }
            return gsp;
        }
    }
    /* Not on a payload_stack. If this thread is currently running on its kernel
     * sigaltstack inside svbox's hybrid-exec SIGSEGV handler (e.g. nested fault
     * or entry/exit window), switch async signal handlers back to the real guest
     * stack so stop-the-world GC scanners never record a sigaltstack SP. */
    int alt_used = __atomic_load_n(&alt_guest_used, __ATOMIC_ACQUIRE);
    if (used > 0 || alt_used > 0) {
        long tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
        if (tid > 0 && sp_is_on_sigaltstack(cur_sp)) {
            uintptr_t agsp = 0;
            for (int i = 0; i < alt_used; i++) {
                if (__atomic_load_n(&alt_guest_slots[i].tid, __ATOMIC_RELAXED) == tid) {
                    agsp = __atomic_load_n(&alt_guest_slots[i].guest_sp, __ATOMIC_ACQUIRE);
                    break;
                }
            }
            for (int i = 0; i < used; i++) {
                if (__atomic_load_n(&payload_stacks[i].owner, __ATOMIC_RELAXED) == tid) {
                    uint64_t *lsp = __atomic_load_n(&payload_stacks[i].live_sp_ptr, __ATOMIC_ACQUIRE);
                    const uint64_t *lrp = __atomic_load_n(&payload_stacks[i].live_regs_ptr, __ATOMIC_ACQUIRE);
                    void *gsp = __atomic_load_n(&payload_stacks[i].guest_sp, __ATOMIC_ACQUIRE);
                    if (lsp) {
                        uint64_t cur = __atomic_load_n(lsp, __ATOMIC_RELAXED);
                        if (cur >= 0x10000ul) {
                            if (agsp >= 0x10000ul && agsp < cur && (cur - agsp) < (2ul << 20))
                                return (void *)agsp;
                            if (regs_out)
                                *regs_out = lrp;
                            return (void *)(uintptr_t)cur;
                        }
                    }
                    if (agsp >= 0x10000ul)
                        return (void *)agsp;
                    /* Only switch off sigaltstack for hybrid_exec interpreter/fault
                     * frames (lsp != NULL or agsp != 0). For normal syscall frames,
                     * preserve POSIX SA_ONSTACK so handlers like FEX SignalDelegator
                     * stay on their sigaltstack and never clobber their own stack. */
                }
            }
            if (agsp >= 0x10000ul)
                return (void *)agsp;
        }
    }
    {
        uint64_t tp = read_tpidr_el0();
        struct tpidr_live_slot *tsl = find_or_claim_tpidr_slot(tp, 0);
        if (tsl) {
            uint64_t *lsp = __atomic_load_n(&tsl->live_sp_ptr, __ATOMIC_ACQUIRE);
            const uint64_t *lrp = __atomic_load_n(&tsl->live_regs_ptr, __ATOMIC_ACQUIRE);
            if (lsp) {
                uint64_t cur = __atomic_load_n(lsp, __ATOMIC_RELAXED);
                if (cur >= 0x10000ul) {
                    uintptr_t diff = (cur_sp >= (uintptr_t)cur)
                        ? (cur_sp - (uintptr_t)cur)
                        : ((uintptr_t)cur - cur_sp);
                    if (diff > (4ul << 20)) {
                        if (regs_out)
                            *regs_out = lrp;
                        return (void *)(uintptr_t)cur;
                    }
                }
            }
        }
    }
    int eused = __atomic_load_n(&ext_live_used, __ATOMIC_ACQUIRE);
    if (eused > 0) {
        long tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
        if (tid > 0) {
            for (int i = 0; i < eused; i++) {
                if (__atomic_load_n(&ext_live_slots[i].tid, __ATOMIC_RELAXED) == tid) {
                    uint64_t *lsp = __atomic_load_n(&ext_live_slots[i].live_sp_ptr, __ATOMIC_ACQUIRE);
                    const uint64_t *lrp = __atomic_load_n(&ext_live_slots[i].live_regs_ptr, __ATOMIC_ACQUIRE);
                    if (lsp) {
                        uint64_t cur = __atomic_load_n(lsp, __ATOMIC_RELAXED);
                        if (cur >= 0x10000ul) {
                            uintptr_t diff = (cur_sp >= (uintptr_t)cur)
                                ? (cur_sp - (uintptr_t)cur)
                                : ((uintptr_t)cur - cur_sp);
                            /* Only switch if cur_sp is on an external interpreter stack, not already on guest stack. */
                            if (diff > (4ul << 20)) {
                                if (regs_out)
                                    *regs_out = lrp;
                                return (void *)(uintptr_t)cur;
                            }
                        }
                    }
                    break;
                }
            }
        }
    }
    return (void *)0;
}

void *payload_stack_lookup_guest_sp(uintptr_t cur_sp)
{
    return payload_stack_lookup_guest_ctx(cur_sp, (const uint64_t **)0);
}

void payload_stack_bind_live_cpu(uint64_t *sp_ptr, const uint64_t *regs_ptr,
                                 uint64_t **prev_sp_out, const uint64_t **prev_regs_out)
{
    if (prev_sp_out)
        *prev_sp_out = (uint64_t *)0;
    if (prev_regs_out)
        *prev_regs_out = (const uint64_t *)0;
    /* Zero-syscall fast path when running on an external interpreter stack (not a payload_stack). */
    uintptr_t cur_sp = (uintptr_t)&sp_ptr;
    if (!sp_is_on_payload_stack(cur_sp)) {
        uint64_t tp = read_tpidr_el0();
        struct tpidr_live_slot *tsl = find_or_claim_tpidr_slot(tp, (sp_ptr || regs_ptr) ? 1 : 0);
        if (tsl) {
            if (prev_sp_out)
                *prev_sp_out = __atomic_load_n(&tsl->live_sp_ptr, __ATOMIC_RELAXED);
            if (prev_regs_out)
                *prev_regs_out = __atomic_load_n(&tsl->live_regs_ptr, __ATOMIC_RELAXED);
            __atomic_store_n(&tsl->live_regs_ptr, regs_ptr, __ATOMIC_RELAXED);
            __atomic_store_n(&tsl->live_sp_ptr, sp_ptr, __ATOMIC_RELEASE);
            return;
        }
    }
    long tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    if (tid <= 0)
        return;
    int used = __atomic_load_n(&payload_stacks_used, __ATOMIC_ACQUIRE);
    for (int i = 0; i < used; i++) {
        if (__atomic_load_n(&payload_stacks[i].owner, __ATOMIC_RELAXED) == tid) {
            if (prev_sp_out)
                *prev_sp_out = __atomic_load_n(&payload_stacks[i].live_sp_ptr, __ATOMIC_RELAXED);
            if (prev_regs_out)
                *prev_regs_out = __atomic_load_n(&payload_stacks[i].live_regs_ptr, __ATOMIC_RELAXED);
            __atomic_store_n(&payload_stacks[i].live_regs_ptr, regs_ptr, __ATOMIC_RELAXED);
            __atomic_store_n(&payload_stacks[i].live_sp_ptr, sp_ptr, __ATOMIC_RELEASE);
            return;
        }
    }
    /* Not currently on a payload_stack: bind in ext_live_slots (used by external trampoline stacks). */
    int eused = __atomic_load_n(&ext_live_used, __ATOMIC_ACQUIRE);
    for (int i = 0; i < eused; i++) {
        if (__atomic_load_n(&ext_live_slots[i].tid, __ATOMIC_RELAXED) == tid) {
            if (prev_sp_out)
                *prev_sp_out = __atomic_load_n(&ext_live_slots[i].live_sp_ptr, __ATOMIC_RELAXED);
            if (prev_regs_out)
                *prev_regs_out = __atomic_load_n(&ext_live_slots[i].live_regs_ptr, __ATOMIC_RELAXED);
            __atomic_store_n(&ext_live_slots[i].live_regs_ptr, regs_ptr, __ATOMIC_RELAXED);
            __atomic_store_n(&ext_live_slots[i].live_sp_ptr, sp_ptr, __ATOMIC_RELEASE);
            if (!sp_ptr && !regs_ptr)
                __atomic_store_n(&ext_live_slots[i].tid, 0, __ATOMIC_RELEASE);
            return;
        }
    }
    if (!sp_ptr && !regs_ptr)
        return;
    for (int i = 0; i < PAYLOAD_STACKS; i++) {
        long zero = 0;
        if (!__atomic_compare_exchange_n(&ext_live_slots[i].tid, &zero, tid, 0,
                                         __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            continue;
        int seen = __atomic_load_n(&ext_live_used, __ATOMIC_RELAXED);
        while (seen <= i && !__atomic_compare_exchange_n(&ext_live_used, &seen, i + 1, 0,
                                                         __ATOMIC_RELEASE, __ATOMIC_RELAXED))
            ;
        __atomic_store_n(&ext_live_slots[i].live_regs_ptr, regs_ptr, __ATOMIC_RELAXED);
        __atomic_store_n(&ext_live_slots[i].live_sp_ptr, sp_ptr, __ATOMIC_RELEASE);
        return;
    }
}

void payload_stack_clone_finish(unsigned long flags, long result)
{
    if (result < 0)
        return;
    int used = __atomic_load_n(&payload_stacks_used, __ATOMIC_ACQUIRE);
    for (int i = 0; i < used; i++) {
        if (!result && !(flags & 0x100 /* CLONE_VM */)) {
            /* A private copy: the claims are other threads' of the parent. */
            payload_stacks[i].owner = 0;
            payload_stacks[i].live_sp_ptr = (uint64_t *)0;
            payload_stacks[i].live_regs_ptr = (const uint64_t *)0;
        } else if (result && (flags & 0x4000 /* CLONE_VFORK */)) {
            long child = result;
            __atomic_compare_exchange_n(&payload_stacks[i].owner, &child, 0, 0,
                                        __ATOMIC_RELEASE, __ATOMIC_RELAXED);
        }
    }
    if (!result && !(flags & 0x100 /* CLONE_VM */)) {
        int aused = __atomic_load_n(&alt_guest_used, __ATOMIC_ACQUIRE);
        for (int i = 0; i < aused; i++) {
            alt_guest_slots[i].tid = 0;
            alt_guest_slots[i].guest_sp = 0;
        }
        int eused = __atomic_load_n(&ext_live_used, __ATOMIC_ACQUIRE);
        for (int i = 0; i < eused; i++) {
            ext_live_slots[i].tid = 0;
            ext_live_slots[i].live_sp_ptr = (uint64_t *)0;
            ext_live_slots[i].live_regs_ptr = (const uint64_t *)0;
        }
        for (int i = 0; i < TPIDR_LIVE_SLOTS; i++) {
            tpidr_live_slots[i].tpidr = 0;
            tpidr_live_slots[i].live_sp_ptr = (uint64_t *)0;
            tpidr_live_slots[i].live_regs_ptr = (const uint64_t *)0;
        }
    }
}
