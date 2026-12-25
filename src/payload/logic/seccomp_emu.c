/* SPDX-License-Identifier: MIT */
/* User-space Seccomp-BPF engine for svbox (AArch64):
 * - Full classic BPF validator & interpreter over Linux struct seccomp_data.
 * - Static abstract analyzer computing 512-bit unconditional-ALLOW bitmap
 *   (g_seccomp_allow_bm) so entry.S keeps hot allowed syscalls at ~2 ns
 *   native speed with zero slow_path / BPF evaluation overhead.
 * - Zero-context-switch SECCOMP_RET_TRAP delivery: builds authentic AArch64
 *   siginfo_t + ucontext_t (with exact guest svc_pc+4 instruction_pointer)
 *   and invokes the guest SIGSYS handler directly on the guest stack after
 *   reentry_leave_owned, so nested broker/Syscall::Call invocations inside
 *   Trap::SigSys work cleanly without EDEADLK or kernel signal roundtrips. */
#include <asm/unistd.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "seccomp_emu.h"
#include "config.h"
#include "fake_ids.h"
#include "integrity.h"
#include "stub.h"

extern long raw_syscall(long number, long a1, long a2, long a3, long a4, long a5, long a6);
extern int integrity_get_guest_sigsys(unsigned long *handler_out, unsigned long *flags_out);
extern volatile int g_guest_seccomp_installed;

/* Visible to entry.S / clone_entry.S. */
int g_seccomp_active = 0;
uint64_t g_seccomp_allow_bm[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
int g_seccomp_pending_traps = 0;

#define AUDIT_ARCH_AARCH64_          0xc00000b7u

#define SECCOMP_RET_ACTION_FULL_     0xffff0000u
#define SECCOMP_RET_DATA_            0x0000ffffu
#define SECCOMP_RET_KILL_PROCESS_    0x80000000u
#define SECCOMP_RET_KILL_THREAD_     0x00000000u
#define SECCOMP_RET_TRAP_            0x00030000u
#define SECCOMP_RET_ERRNO_           0x00050000u
#define SECCOMP_RET_USER_NOTIF_      0x7fc00000u
#define SECCOMP_RET_TRACE_           0x7ff00000u
#define SECCOMP_RET_LOG_             0x7ffc0000u
#define SECCOMP_RET_ALLOW_           0x7fff0000u

#define SECCOMP_FILTER_FLAG_TSYNC_              1ul
#define SECCOMP_FILTER_FLAG_LOG_                2ul
#define SECCOMP_FILTER_FLAG_SPEC_ALLOW_         4ul
#define SECCOMP_FILTER_FLAG_NEW_LISTENER_       8ul
#define SECCOMP_FILTER_FLAG_TSYNC_ESRCH_        16ul
#define SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV_ 32ul
#define SECCOMP_FILTER_FLAG_KNOWN_              (1ul | 2ul | 4ul | 8ul | 16ul | 32ul)

#define BPF_MAXINSNS_   4096u
#define MAX_FILTERS_    16u
#define MAX_TOTAL_INSN_ 32768u

#define SV_PROT_READ_   1
#define SV_PROT_WRITE_  2
#define SV_MAP_PRIVATE_ 0x02
#define SV_MAP_ANON_    0x20

struct cbpf_insn {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
};

struct cbpf_fprog {
    uint16_t len;
    const struct cbpf_insn *filter;
};

struct seccomp_filter_node {
    struct cbpf_insn *insns;
    uint32_t len;
    uint32_t flags;
};

static int g_install_lock = 0;
static int g_seccomp_mode = 0; /* 0=none, 1=strict, 2=filter */
static int g_seccomp_nnp = 0;
static uint32_t g_filter_count = 0;
static uint32_t g_total_insns = 0;
static struct seccomp_filter_node g_filters[MAX_FILTERS_];

static void install_lock(void)
{
    while (__atomic_exchange_n(&g_install_lock, 1, __ATOMIC_ACQUIRE)) {
        __asm__ volatile("yield" ::: "memory");
    }
}

static void install_unlock(void)
{
    __atomic_store_n(&g_install_lock, 0, __ATOMIC_RELEASE);
}

/* Lock-free per-thread pending trap slots (SECCOMP_RET_TRAP). */
#define PENDING_TRAP_SLOTS 64
struct pending_trap_slot {
    long tid;               /* 0 = free, >0 = claimed by tid */
    int ready;              /* 1 = fields published */
    long nr;
    uint32_t trap_data;
    uintptr_t guest_ret_pc;
};
static struct pending_trap_slot g_pending_traps[PENDING_TRAP_SLOTS];

void seccomp_emu_post_fork(void)
{
    for (int i = 0; i < PENDING_TRAP_SLOTS; i++) {
        __atomic_store_n(&g_pending_traps[i].ready, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&g_pending_traps[i].tid, 0, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&g_seccomp_pending_traps, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_install_lock, 0, __ATOMIC_RELEASE);
}

static void queue_pending_trap(long nr, uint32_t trap_data, uintptr_t guest_ret_pc)
{
    long tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    if (tid <= 0)
        tid = 1;
    for (;;) {
        for (int i = 0; i < PENDING_TRAP_SLOTS; i++) {
            long zero = 0;
            if (__atomic_compare_exchange_n(&g_pending_traps[i].tid, &zero, tid, 0,
                                            __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                g_pending_traps[i].nr = nr;
                g_pending_traps[i].trap_data = trap_data;
                g_pending_traps[i].guest_ret_pc = guest_ret_pc;
                __atomic_store_n(&g_pending_traps[i].ready, 1, __ATOMIC_RELEASE);
                __atomic_add_fetch(&g_seccomp_pending_traps, 1, __ATOMIC_RELEASE);
                return;
            }
        }
        __asm__ volatile("yield" ::: "memory");
    }
}

static int take_pending_trap(struct pending_trap_slot *out)
{
    long tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    if (tid <= 0)
        tid = 1;
    for (int i = 0; i < PENDING_TRAP_SLOTS; i++) {
        if (__atomic_load_n(&g_pending_traps[i].tid, __ATOMIC_ACQUIRE) == tid &&
            __atomic_load_n(&g_pending_traps[i].ready, __ATOMIC_ACQUIRE)) {
            *out = g_pending_traps[i];
            __atomic_store_n(&g_pending_traps[i].ready, 0, __ATOMIC_RELEASE);
            __atomic_store_n(&g_pending_traps[i].tid, 0, __ATOMIC_RELEASE);
            __atomic_sub_fetch(&g_seccomp_pending_traps, 1, __ATOMIC_RELEASE);
            return 1;
        }
    }
    return 0;
}

/* Validate classic BPF filter against Linux seccomp_check_filter rules. */
static int validate_cbpf(const struct cbpf_insn *insns, uint32_t len)
{
    if (len == 0 || len > BPF_MAXINSNS_)
        return -EINVAL;
    for (uint32_t i = 0; i < len; i++) {
        uint16_t code = insns[i].code;
        uint8_t jt = insns[i].jt;
        uint8_t jf = insns[i].jf;
        uint32_t k = insns[i].k;
        uint16_t cls = code & 0x07u;

        switch (cls) {
        case 0x00u: /* BPF_LD */
            if (code == 0x20u /* BPF_LD|W|ABS */) {
                if (k >= 64u || (k & 3u) != 0u)
                    return -EINVAL;
            } else if (code == 0x80u /* BPF_LD|W|LEN */ || code == 0x00u /* BPF_LD|IMM */) {
                /* ok */
            } else if (code == 0x60u /* BPF_LD|MEM */) {
                if (k >= 16u)
                    return -EINVAL;
            } else {
                return -EINVAL;
            }
            break;
        case 0x01u: /* BPF_LDX */
            if (code == 0x81u /* BPF_LDX|W|LEN */ || code == 0x01u /* BPF_LDX|IMM */) {
                /* ok */
            } else if (code == 0x61u /* BPF_LDX|MEM */) {
                if (k >= 16u)
                    return -EINVAL;
            } else {
                return -EINVAL;
            }
            break;
        case 0x02u: /* BPF_ST */
        case 0x03u: /* BPF_STX */
            if (code != cls || k >= 16u)
                return -EINVAL;
            break;
        case 0x04u: { /* BPF_ALU */
            uint16_t op = code & 0xf0u;
            uint16_t src = code & 0x08u;
            if (op == 0x80u /* BPF_NEG */) {
                if (src != 0)
                    return -EINVAL;
            } else if (op <= 0xa0u) {
                if ((op == 0x30u /* DIV */ || op == 0x90u /* MOD */) && src == 0 && k == 0)
                    return -EINVAL;
            } else {
                return -EINVAL;
            }
            break;
        }
        case 0x05u: { /* BPF_JMP */
            uint16_t op = code & 0xf0u;
            uint16_t src = code & 0x08u;
            if (op == 0x00u /* BPF_JA */) {
                if (src != 0)
                    return -EINVAL;
                if (k >= len - i - 1u)
                    return -EINVAL;
            } else if (op == 0x10u || op == 0x20u || op == 0x30u || op == 0x40u) {
                if (i + 1u + (uint32_t)jt >= len || i + 1u + (uint32_t)jf >= len)
                    return -EINVAL;
            } else {
                return -EINVAL;
            }
            break;
        }
        case 0x06u: /* BPF_RET */
            if (code != 0x06u /* K */ && code != 0x16u /* A */)
                return -EINVAL;
            break;
        case 0x07u: /* BPF_MISC */
            if (code != 0x07u /* TAX */ && code != 0x87u /* TXA */)
                return -EINVAL;
            break;
        default:
            return -EINVAL;
        }
    }
    uint16_t last = insns[len - 1u].code;
    if ((last & 0x07u) != 0x06u)
        return -EINVAL;
    return 0;
}

/* Execute one validated classic BPF filter over 16 words of seccomp_data. */
static uint32_t run_cbpf(const struct cbpf_insn *insns, uint32_t len, const uint32_t data[16])
{
    uint32_t A = 0, X = 0;
    uint32_t M[16];
    memset(M, 0, sizeof(M));

    for (uint32_t pc = 0; pc < len; pc++) {
        const struct cbpf_insn *in = &insns[pc];
        uint16_t code = in->code;
        uint32_t k = in->k;
        switch (code) {
        /* LD */
        case 0x20u: A = data[k >> 2]; break;
        case 0x80u: A = 64u; break;
        case 0x00u: A = k; break;
        case 0x60u: A = M[k]; break;
        /* LDX */
        case 0x81u: X = 64u; break;
        case 0x01u: X = k; break;
        case 0x61u: X = M[k]; break;
        /* ST / STX */
        case 0x02u: M[k] = A; break;
        case 0x03u: M[k] = X; break;
        /* MISC */
        case 0x07u: X = A; break;
        case 0x87u: A = X; break;
        /* RET */
        case 0x06u: return k;
        case 0x16u: return A;
        /* JMP */
        case 0x05u: pc += k; break;
        case 0x15u: pc += (A == k) ? in->jt : in->jf; break;
        case 0x1du: pc += (A == X) ? in->jt : in->jf; break;
        case 0x25u: pc += (A > k)  ? in->jt : in->jf; break;
        case 0x2du: pc += (A > X)  ? in->jt : in->jf; break;
        case 0x35u: pc += (A >= k) ? in->jt : in->jf; break;
        case 0x3du: pc += (A >= X) ? in->jt : in->jf; break;
        case 0x45u: pc += (A & k)  ? in->jt : in->jf; break;
        case 0x4du: pc += (A & X)  ? in->jt : in->jf; break;
        /* ALU K */
        case 0x04u: A += k; break;
        case 0x14u: A -= k; break;
        case 0x24u: A *= k; break;
        case 0x34u: if (!k) return SECCOMP_RET_KILL_THREAD_; A /= k; break;
        case 0x44u: A |= k; break;
        case 0x54u: A &= k; break;
        case 0x64u: A <<= (k & 31u); break;
        case 0x74u: A >>= (k & 31u); break;
        case 0x84u: A = (uint32_t)(-(int32_t)A); break;
        case 0x94u: if (!k) return SECCOMP_RET_KILL_THREAD_; A %= k; break;
        case 0xa4u: A ^= k; break;
        /* ALU X */
        case 0x0cu: A += X; break;
        case 0x1cu: A -= X; break;
        case 0x2cu: A *= X; break;
        case 0x3cu: if (!X) return SECCOMP_RET_KILL_THREAD_; A /= X; break;
        case 0x4cu: A |= X; break;
        case 0x5cu: A &= X; break;
        case 0x6cu: A <<= (X & 31u); break;
        case 0x7cu: A >>= (X & 31u); break;
        case 0x9cu: if (!X) return SECCOMP_RET_KILL_THREAD_; A %= X; break;
        case 0xacu: A ^= X; break;
        default:
            return SECCOMP_RET_KILL_THREAD_;
        }
    }
    return SECCOMP_RET_KILL_THREAD_;
}

/* Abstract-execute one filter with concrete (nr, arch=AUDIT_ARCH_AARCH64) and
 * symbolic (ip, args[0..5]). Returns 1 iff filter unconditionally returns
 * SECCOMP_RET_ALLOW without branching on or returning any symbolic value. */
static int filter_unconditionally_allows(const struct cbpf_insn *insns, uint32_t len, uint32_t nr)
{
    uint32_t A = 0, X = 0;
    uint32_t M[16];
    uint8_t a_sym = 0, x_sym = 0;
    uint8_t m_sym[16];
    memset(M, 0, sizeof(M));
    memset(m_sym, 0, sizeof(m_sym));

    for (uint32_t pc = 0; pc < len; pc++) {
        const struct cbpf_insn *in = &insns[pc];
        uint16_t code = in->code;
        uint32_t k = in->k;
        switch (code) {
        case 0x20u: /* LD W ABS */
            if (k == 0u) {
                A = nr; a_sym = 0;
            } else if (k == 4u) {
                A = AUDIT_ARCH_AARCH64_; a_sym = 0;
            } else {
                A = 0; a_sym = 1;
            }
            break;
        case 0x80u: A = 64u; a_sym = 0; break;
        case 0x00u: A = k; a_sym = 0; break;
        case 0x60u: A = M[k]; a_sym = m_sym[k]; break;
        case 0x81u: X = 64u; x_sym = 0; break;
        case 0x01u: X = k; x_sym = 0; break;
        case 0x61u: X = M[k]; x_sym = m_sym[k]; break;
        case 0x02u: M[k] = A; m_sym[k] = a_sym; break;
        case 0x03u: M[k] = X; m_sym[k] = x_sym; break;
        case 0x07u: X = A; x_sym = a_sym; break;
        case 0x87u: A = X; a_sym = x_sym; break;
        case 0x06u: return k == SECCOMP_RET_ALLOW_;
        case 0x16u: return !a_sym && A == SECCOMP_RET_ALLOW_;
        case 0x05u: pc += k; break;
        case 0x15u: if (a_sym) return 0; pc += (A == k) ? in->jt : in->jf; break;
        case 0x1du: if (a_sym || x_sym) return 0; pc += (A == X) ? in->jt : in->jf; break;
        case 0x25u: if (a_sym) return 0; pc += (A > k)  ? in->jt : in->jf; break;
        case 0x2du: if (a_sym || x_sym) return 0; pc += (A > X)  ? in->jt : in->jf; break;
        case 0x35u: if (a_sym) return 0; pc += (A >= k) ? in->jt : in->jf; break;
        case 0x3du: if (a_sym || x_sym) return 0; pc += (A >= X) ? in->jt : in->jf; break;
        case 0x45u: if (a_sym) return 0; pc += (A & k)  ? in->jt : in->jf; break;
        case 0x4du: if (a_sym || x_sym) return 0; pc += (A & X)  ? in->jt : in->jf; break;
        /* ALU K */
        case 0x04u: if (!a_sym) A += k; break;
        case 0x14u: if (!a_sym) A -= k; break;
        case 0x24u: if (k == 0) { A = 0; a_sym = 0; } else if (!a_sym) A *= k; break;
        case 0x34u: if (!k) return 0; if (!a_sym) A /= k; break;
        case 0x44u: if (!a_sym) A |= k; break;
        case 0x54u: if (k == 0) { A = 0; a_sym = 0; } else if (!a_sym) A &= k; break;
        case 0x64u: if (!a_sym) A <<= (k & 31u); break;
        case 0x74u: if (!a_sym) A >>= (k & 31u); break;
        case 0x84u: if (!a_sym) A = (uint32_t)(-(int32_t)A); break;
        case 0x94u: if (!k) return 0; if (!a_sym) A %= k; break;
        case 0xa4u: if (!a_sym) A ^= k; break;
        /* ALU X */
        case 0x0cu: a_sym |= x_sym; if (!a_sym) A += X; break;
        case 0x1cu: a_sym |= x_sym; if (!a_sym) A -= X; break;
        case 0x2cu: a_sym |= x_sym; if (!a_sym) A *= X; break;
        case 0x3cu: if (x_sym || !X) return 0; if (!a_sym) A /= X; break;
        case 0x4cu: a_sym |= x_sym; if (!a_sym) A |= X; break;
        case 0x5cu: a_sym |= x_sym; if (!a_sym) A &= X; break;
        case 0x6cu: a_sym |= x_sym; if (!a_sym) A <<= (X & 31u); break;
        case 0x7cu: a_sym |= x_sym; if (!a_sym) A >>= (X & 31u); break;
        case 0x9cu: if (x_sym || !X) return 0; if (!a_sym) A %= X; break;
        case 0xacu: a_sym |= x_sym; if (!a_sym) A ^= X; break;
        default:
            return 0;
        }
    }
    return 0;
}

static uint32_t strict_eval(long nr)
{
    if (nr == __NR_read || nr == __NR_write || nr == __NR_exit ||
        nr == __NR_rt_sigreturn)
        return SECCOMP_RET_ALLOW_;
    return SECCOMP_RET_KILL_THREAD_;
}

static uint32_t action_priority(uint32_t act)
{
    uint32_t full = act & SECCOMP_RET_ACTION_FULL_;
    if (full == SECCOMP_RET_KILL_PROCESS_)
        return 0u;
    if (full == SECCOMP_RET_KILL_THREAD_)
        return 1u;
    return full;
}

static uint32_t eval_all_filters(long nr, const unsigned long regs[31], uintptr_t guest_ret_pc)
{
    int mode = __atomic_load_n(&g_seccomp_mode, __ATOMIC_ACQUIRE);
    if (mode == 1)
        return strict_eval(nr);

    uint32_t count = __atomic_load_n(&g_filter_count, __ATOMIC_ACQUIRE);
    if (count == 0)
        return SECCOMP_RET_ALLOW_;

    uint32_t data[16];
    data[0] = (uint32_t)(int32_t)nr;
    data[1] = AUDIT_ARCH_AARCH64_;
    data[2] = (uint32_t)(guest_ret_pc & 0xffffffffu);
    data[3] = (uint32_t)((uint64_t)guest_ret_pc >> 32);
    for (int i = 0; i < 6; i++) {
        uint64_t v = (uint64_t)regs[i];
        data[4 + 2 * i] = (uint32_t)(v & 0xffffffffu);
        data[5 + 2 * i] = (uint32_t)(v >> 32);
    }

    uint32_t best = SECCOMP_RET_ALLOW_;
    uint32_t best_prio = action_priority(best);
    /* Linux evaluates filters from most-recently-installed to oldest; lowest
     * priority value wins (ties keep the most-recently-installed filter). */
    for (int i = (int)count - 1; i >= 0; i--) {
        uint32_t cur = run_cbpf(g_filters[i].insns, g_filters[i].len, data);
        uint32_t prio = action_priority(cur);
        if (prio < best_prio) {
            best = cur;
            best_prio = prio;
            if (best_prio == 0u)
                break;
        }
    }
    return best;
}

static void terminate_sigsys(int kill_process)
{
    struct {
        unsigned long sa_handler;
        unsigned long sa_flags;
        unsigned long sa_restorer;
        unsigned long sa_mask;
    } dfl = { 0, 0, 0, 0 };
    unsigned long sigsys_bit = 1ul << (31 - 1);
    raw_syscall(__NR_rt_sigaction, 31, (long)&dfl, 0, 8, 0, 0);
    raw_syscall(__NR_rt_sigprocmask, 1 /* SIG_UNBLOCK */, (long)&sigsys_bit, 0, 8, 0, 0);
    long pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    long tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    if (kill_process)
        raw_syscall(__NR_kill, pid, 31, 0, 0, 0, 0);
    else
        raw_syscall(__NR_tgkill, pid, tid, 31, 0, 0, 0);
    raw_syscall(__NR_exit_group, 128 + 31, 0, 0, 0, 0, 0);
    for (;;) {}
}

long seccomp_emu_set_no_new_privs(long a1, long a2, long a3, long a4)
{
    if (a1 != 1 || a2 != 0 || a3 != 0 || a4 != 0)
        return -EINVAL;
    __atomic_store_n(&g_seccomp_nnp, 1, __ATOMIC_RELEASE);
    /* Mirror to host kernel if permitted; ignore harmless host denial. */
    (void)raw_syscall(__NR_prctl, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0);
    return 0;
}

int seccomp_emu_no_new_privs(void)
{
    return __atomic_load_n(&g_seccomp_nnp, __ATOMIC_ACQUIRE);
}

int seccomp_emu_mode(void)
{
    return __atomic_load_n(&g_seccomp_mode, __ATOMIC_ACQUIRE);
}

int seccomp_emu_filter_count(void)
{
    return (int)__atomic_load_n(&g_filter_count, __ATOMIC_ACQUIRE);
}

long seccomp_emu_get_action_avail(unsigned long action_ptr)
{
    if (!action_ptr)
        return -EFAULT;
    uint32_t act = 0;
    memcpy(&act, (const void *)action_ptr, sizeof(act));
    switch (act) {
    case SECCOMP_RET_KILL_PROCESS_:
    case SECCOMP_RET_KILL_THREAD_:
    case SECCOMP_RET_TRAP_:
    case SECCOMP_RET_ERRNO_:
    case SECCOMP_RET_TRACE_:
    case SECCOMP_RET_LOG_:
    case SECCOMP_RET_ALLOW_:
        return 0;
    default:
        return -EOPNOTSUPP;
    }
}

long seccomp_emu_get_notif_sizes(unsigned long sizes_ptr)
{
    if (!sizes_ptr)
        return -EFAULT;
    /* Not supported (USER_NOTIF is unavailable). */
    return -ENOSYS;
}

long seccomp_emu_set_strict(void)
{
    install_lock();
    if (g_seccomp_mode == 2) {
        install_unlock();
        return -EINVAL;
    }
    uint64_t bm[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    static const long allowed[] = { __NR_read, __NR_write, __NR_exit, __NR_rt_sigreturn };
    for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
        unsigned long nr = (unsigned long)allowed[i];
        if (nr < 512ul)
            bm[nr >> 6] |= 1ull << (nr & 63ul);
    }
    for (int w = 0; w < 8; w++)
        __atomic_store_n(&g_seccomp_allow_bm[w], bm[w], __ATOMIC_RELEASE);
    __atomic_store_n(&g_seccomp_mode, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_seccomp_active, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_guest_seccomp_installed, 1, __ATOMIC_RELEASE);
    install_unlock();
    return 0;
}

long seccomp_emu_install_filter(unsigned long flags, unsigned long fprog_addr)
{
    /* Validate flags first (Linux checks flags before fprog_addr so Chromium's
     * TSYNC/filter probe with fprog_addr == NULL gets -EFAULT, not -EINVAL!). */
    if (flags & ~SECCOMP_FILTER_FLAG_KNOWN_)
        return -EINVAL;
    if (flags & SECCOMP_FILTER_FLAG_NEW_LISTENER_) {
        if (flags & SECCOMP_FILTER_FLAG_TSYNC_)
            return -EINVAL;
        return -EOPNOTSUPP;
    }
    if ((flags & SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV_) &&
        !(flags & SECCOMP_FILTER_FLAG_NEW_LISTENER_))
        return -EINVAL;
    if ((flags & SECCOMP_FILTER_FLAG_TSYNC_ESRCH_) &&
        !(flags & SECCOMP_FILTER_FLAG_TSYNC_))
        return -EINVAL;

    if (!fprog_addr)
        return -EFAULT;

    /* Permission check: require PR_SET_NO_NEW_PRIVS or CAP_SYS_ADMIN (21). */
    if (!__atomic_load_n(&g_seccomp_nnp, __ATOMIC_ACQUIRE) && !fake_ids_capable(21))
        return -EACCES;

    struct cbpf_fprog prog;
    memcpy(&prog, (const void *)fprog_addr, sizeof(prog));
    if (!prog.filter)
        return -EFAULT;
    if (prog.len == 0 || prog.len > BPF_MAXINSNS_)
        return -EINVAL;

    int vrc = validate_cbpf(prog.filter, prog.len);
    if (vrc < 0)
        return vrc;

    size_t bytes = (size_t)prog.len * sizeof(struct cbpf_insn);
    size_t map_len = (bytes + 4095ul) & ~4095ul;
    long mem = raw_syscall(__NR_mmap, 0, (long)map_len, SV_PROT_READ_ | SV_PROT_WRITE_,
                           SV_MAP_PRIVATE_ | SV_MAP_ANON_, -1, 0);
    if (mem < 0)
        return -ENOMEM;
    struct cbpf_insn *copy = (struct cbpf_insn *)(uintptr_t)mem;
    memcpy(copy, prog.filter, bytes);

    /* Compute per-filter unconditional-ALLOW bitmap before locking. */
    uint64_t filt_bm[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    for (uint32_t nr = 0; nr < 512u; nr++) {
        if (filter_unconditionally_allows(copy, prog.len, nr))
            filt_bm[nr >> 6] |= 1ull << (nr & 63u);
    }

    install_lock();
    if (g_seccomp_mode == 1) {
        install_unlock();
        raw_syscall(__NR_munmap, mem, (long)map_len, 0, 0, 0, 0);
        return -EINVAL;
    }
    if (g_filter_count >= MAX_FILTERS_ || g_total_insns + prog.len > MAX_TOTAL_INSN_) {
        install_unlock();
        raw_syscall(__NR_munmap, mem, (long)map_len, 0, 0, 0, 0);
        return -ENOMEM;
    }

    uint32_t idx = g_filter_count;
    g_filters[idx].insns = copy;
    g_filters[idx].len = prog.len;
    g_filters[idx].flags = (uint32_t)flags;
    g_total_insns += prog.len;

    if (idx == 0) {
        for (int w = 0; w < 8; w++)
            __atomic_store_n(&g_seccomp_allow_bm[w], filt_bm[w], __ATOMIC_RELEASE);
    } else {
        /* Stacking can only tighten the allow bitmap; clear newly-filtered bits
         * BEFORE publishing the new filter count so concurrent threads safely
         * fall into slow_path. */
        for (int w = 0; w < 8; w++)
            __atomic_fetch_and(&g_seccomp_allow_bm[w], filt_bm[w], __ATOMIC_RELEASE);
    }

    __atomic_store_n(&g_filter_count, idx + 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_seccomp_mode, 2, __ATOMIC_RELEASE);
    __atomic_store_n(&g_seccomp_active, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_guest_seccomp_installed, 1, __ATOMIC_RELEASE);
    install_unlock();
    return 0;
}

static int lr_is_stub(uintptr_t lr)
{
    if (lr < 0x10000ul || (lr & 3ul) != 0ul)
        return 0;
    const uint32_t *w = (const uint32_t *)lr;
    /* stub.c words 11..14: bti j; ldr x30, [sp, #0x10]; ldp x16, x17, [sp]; add sp, sp, #0x60 */
    return w[0] == 0xd503249fu && w[1] == 0xf9400bfeu && w[3] == 0x910183ffu;
}

uintptr_t seccomp_emu_stub_ret_pc(uintptr_t lr)
{
    if (!lr_is_stub(lr))
        return lr;
    /* stub.c: lr = slot + 44; data[1] = return_addr at slot + STUB_DATA_OFFSET (160) + 8 = lr + 124. */
    uint64_t ret_pc = 0;
    memcpy(&ret_pc, (const void *)(lr + (STUB_DATA_OFFSET + 8 - 44)), sizeof(ret_pc));
    return (uintptr_t)ret_pc;
}

int seccomp_emu_eval(long nr, const unsigned long regs[31],
                     uintptr_t guest_ret_pc, long *out_ret)
{
    if (!__atomic_load_n(&g_seccomp_active, __ATOMIC_ACQUIRE))
        return 0;

    uint32_t act = eval_all_filters(nr, regs, guest_ret_pc);
    uint32_t kind = act & SECCOMP_RET_ACTION_FULL_;
    uint32_t data = act & SECCOMP_RET_DATA_;

    switch (kind) {
    case SECCOMP_RET_ALLOW_:
    case SECCOMP_RET_LOG_:
        return 0;
    case SECCOMP_RET_ERRNO_: {
        if (data == 0)
            *out_ret = 0;
        else
            *out_ret = -(long)(data > 4095u ? 4095u : data);
        return 1;
    }
    case SECCOMP_RET_TRAP_:
        queue_pending_trap(nr, data, guest_ret_pc);
        *out_ret = -ENOSYS;
        return 1;
    case SECCOMP_RET_TRACE_:
        /* No ptrace tracer attached -> -ENOSYS per Linux seccomp(2). */
        *out_ret = -ENOSYS;
        return 1;
    case SECCOMP_RET_KILL_PROCESS_:
        terminate_sigsys(1);
        return 1;
    case SECCOMP_RET_KILL_THREAD_:
    default:
        terminate_sigsys(0);
        return 1;
    }
}

static void build_sigsys_siginfo(unsigned char si[128], long nr, uint32_t trap_data, uintptr_t call_addr)
{
    memset(si, 0, 128);
    int32_t signo = 31; /* SIGSYS */
    int32_t si_errno = (int32_t)trap_data;
    int32_t si_code = 1; /* SYS_SECCOMP */
    uint64_t addr = (uint64_t)call_addr;
    int32_t sysno = (int32_t)nr;
    uint32_t arch = AUDIT_ARCH_AARCH64_;
    memcpy(si + 0,  &signo,    4);
    memcpy(si + 4,  &si_errno, 4);
    memcpy(si + 8,  &si_code,  4);
    memcpy(si + 16, &addr,     8);
    memcpy(si + 24, &sysno,    4);
    memcpy(si + 28, &arch,     4);
}

static void invoke_guest_sigsys_handler(const struct pending_trap_slot *tr, void *uc)
{
    unsigned long handler = 0, flags = 0;
    integrity_get_guest_sigsys(&handler, &flags);
    if (handler <= 1ul) {
        /* SIG_DFL or SIG_IGN: SECCOMP_RET_TRAP forces SIGSYS termination. */
        terminate_sigsys(0);
    }
    __attribute__((aligned(16))) unsigned char si[128];
    build_sigsys_siginfo(si, tr->nr, tr->trap_data, tr->guest_ret_pc);
    void (*fn)(int, void *, void *) = (void (*)(int, void *, void *))(uintptr_t)handler;
    fn(31, si, uc);
}

long seccomp_emu_maybe_deliver_trap(unsigned long *pt_regs_ptr, long orig_ret)
{
    struct pending_trap_slot tr;
    if (!take_pending_trap(&tr))
        return orig_ret;

    /* Build authentic AArch64 ucontext_t on the guest stack. */
    __attribute__((aligned(16))) unsigned char uc[4608];
    memset(uc, 0, 480);

    uint64_t *uregs = (uint64_t *)(uc + 184);
    for (int i = 0; i < 30; i++)
        uregs[i] = (uint64_t)pt_regs_ptr[i];

    uintptr_t lr = (uintptr_t)pt_regs_ptr[30];
    uint64_t guest_sp;
    if (lr_is_stub(lr)) {
        /* stub.c saved {x16, x17, x30} at [stub_frame + 0..16] inside a 0x60 frame
         * directly above pt_regs (256 bytes). */
        uintptr_t stub_frame = (uintptr_t)pt_regs_ptr + 256u;
        memcpy(&uregs[16], (const void *)(stub_frame + 0), 8);
        memcpy(&uregs[17], (const void *)(stub_frame + 8), 8);
        memcpy(&uregs[30], (const void *)(stub_frame + 16), 8);
        guest_sp = (uint64_t)(stub_frame + 0x60u);
    } else {
        uregs[30] = (uint64_t)lr;
        guest_sp = (uint64_t)((uintptr_t)pt_regs_ptr + 256u);
    }
    uint64_t pc = (uint64_t)tr.guest_ret_pc;
    memcpy(uc + 432, &guest_sp, 8);
    memcpy(uc + 440, &pc, 8);

    invoke_guest_sigsys_handler(&tr, uc);

    /* Propagate modified syscall return register (and arg regs if touched). */
    for (int i = 1; i < 8; i++)
        pt_regs_ptr[i] = (unsigned long)uregs[i];
    return (long)uregs[0];
}

void seccomp_emu_deliver_trap_uctx(void *uctx_p)
{
    struct pending_trap_slot tr;
    if (!take_pending_trap(&tr))
        return;
    if (!uctx_p)
        terminate_sigsys(0);
    unsigned char *uc = (unsigned char *)uctx_p;
    uint64_t pc = (uint64_t)tr.guest_ret_pc;
    memcpy(uc + 440, &pc, 8);
    invoke_guest_sigsys_handler(&tr, uctx_p);
}

struct seccomp_clone_res seccomp_emu_check_clone(unsigned long *clone_regs,
                                                 uintptr_t guest_ret_pc,
                                                 long unused)
{
    (void)unused;
    struct seccomp_clone_res res = { 0, 0 };
    if (!__atomic_load_n(&g_seccomp_active, __ATOMIC_ACQUIRE))
        return res;

    uint32_t act = eval_all_filters(__NR_clone, clone_regs, guest_ret_pc);
    uint32_t kind = act & SECCOMP_RET_ACTION_FULL_;
    uint32_t data = act & SECCOMP_RET_DATA_;

    switch (kind) {
    case SECCOMP_RET_ALLOW_:
    case SECCOMP_RET_LOG_:
        return res;
    case SECCOMP_RET_ERRNO_:
        res.status = 1;
        res.val = (data == 0) ? 0 : -(long)(data > 4095u ? 4095u : data);
        return res;
    case SECCOMP_RET_TRAP_:
        queue_pending_trap(__NR_clone, data, guest_ret_pc);
        res.status = 2;
        res.val = -ENOSYS;
        return res;
    case SECCOMP_RET_TRACE_:
        res.status = 1;
        res.val = -ENOSYS;
        return res;
    case SECCOMP_RET_KILL_PROCESS_:
        terminate_sigsys(1);
        return res;
    case SECCOMP_RET_KILL_THREAD_:
    default:
        terminate_sigsys(0);
        return res;
    }
}

long seccomp_emu_deliver_clone_trap(unsigned long *clone_regs, uintptr_t guest_sp)
{
    struct pending_trap_slot tr;
    if (!take_pending_trap(&tr))
        return -ENOSYS;

    __attribute__((aligned(16))) unsigned char uc[4608];
    memset(uc, 0, 480);

    uint64_t *uregs = (uint64_t *)(uc + 184);
    for (int i = 0; i < 31; i++)
        uregs[i] = (uint64_t)clone_regs[i];
    uint64_t gsp = (uint64_t)guest_sp;
    uint64_t pc = (uint64_t)tr.guest_ret_pc;
    memcpy(uc + 432, &gsp, 8);
    memcpy(uc + 440, &pc, 8);

    invoke_guest_sigsys_handler(&tr, uc);

    for (int i = 1; i < 8; i++)
        clone_regs[i] = (unsigned long)uregs[i];
    return (long)uregs[0];
}
