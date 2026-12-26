/* SPDX-License-Identifier: MIT */
#include <asm/unistd.h>
#include <errno.h>
#include <string.h>
#include "config.h"
#include "hook_runtime.h"
#include "host_syscall.h"
#include "hybrid_exec.h"
#include "integrity.h"
#include "lazy_exec.h"
#include "payload_stack.h"

extern long raw_syscall(long number, long a1, long a2, long a3, long a4, long a5, long a6);

#define MAP_FIXED              0x10
#define MAP_FIXED_NOREPLACE    0x100000
#define MREMAP_FIXED           2
#define SIGSYS                 31

/* madvise advice that discards or replaces contents. */
static int destructive_advice(int advice)
{
    switch (advice) {
    case 4:  /* MADV_DONTNEED */
    case 8:  /* MADV_FREE */
    case 9:  /* MADV_REMOVE */
    case 10: /* MADV_DONTFORK */
    case 18: /* MADV_WIPEONFORK */
        return 1;
    default:
        return 0;
    }
}

static int touches_protected(long number, const long a[6])
{
    switch (number) {
    case __NR_munmap: case __NR_mprotect: case __NR_pkey_mprotect:
        break;
    case __NR_mremap:
        if ((a[3] & MREMAP_FIXED) && hook_protected_overlap((uintptr_t)a[4], (size_t)a[2]))
            return 1;
        break;
    case __NR_mmap:
        if (!(a[3] & MAP_FIXED) || (a[3] & MAP_FIXED_NOREPLACE))
            return 0;
        break;
    case __NR_madvise:
        if (!destructive_advice((int)a[2]))
            return 0;
        break;
    default:
        return 0;
    }
    return hook_protected_overlap((uintptr_t)a[0], (size_t)a[1]);
}

/* A guest SIGSYS action is recorded and reported back, never installed in the
 * host kernel; backstop.c queries this slot to forward non-SYS_SECCOMP SIGSYS
 * (e.g. guest raise/kill/tgkill) with POSIX semantics. */
static unsigned char guest_sigsys[32];
int integrity_guest_sigsys_state(void)
{
    unsigned long h = 0;
    memcpy(&h, guest_sigsys, sizeof(h));
    if (h == 0) return 0;
    if (h == 1) return 1;
    return 2;
}

int integrity_get_guest_sigsys(unsigned long *handler_out, unsigned long *flags_out)
{
    unsigned long h = 0, fl = 0;
    memcpy(&h, guest_sigsys, sizeof(h));
    memcpy(&fl, guest_sigsys + 8, sizeof(fl));
    if (handler_out) *handler_out = h;
    if (flags_out) *flags_out = fl;
    return h > 1ul ? 1 : 0;
}

static long sigsys_action(const long a[6])
{
    if (a[3] != 8)
        return -EINVAL;
    unsigned char previous[32];
    memcpy(previous, guest_sigsys, sizeof(previous));
    if (a[1]) memcpy(guest_sigsys, (const void *)a[1], sizeof(guest_sigsys));
    if (a[2]) memcpy((void *)a[2], previous, sizeof(previous));
    return 0;
}

/* Wrap guest async signal handlers (installed without SA_ONSTACK) with
 * payload_sig_trampoline so that if a signal arrives while a thread is running
 * an intercepted syscall on svbox's payload_stack, the handler executes on the
 * thread's real guest stack (critical for conservative stack-scanning GCs such
 * as Boehm GC and other conservative stop-the-world runtimes). */
#define SA_SIGINFO_   0x00000004ul
#define SA_ONSTACK_   0x08000000ul
#define SA_NODEFER_   0x40000000ul
#define SA_RESETHAND_ 0x80000000ul

struct k_sigaction_rec {
    unsigned long sa_handler;
    unsigned long sa_flags;
    unsigned long sa_restorer;
    unsigned long sa_mask;
};

extern void payload_sig_trampoline(int sig, void *info, void *uctx);

static struct k_sigaction_rec g_guest_sigact[65];
static unsigned char g_sig_wrapped[65];

static struct k_sigaction_rec g_fault_sigact[65];
static unsigned char g_fault_wrapped[65];
static volatile int g_fault_logging_busy;
static char g_fault_out[4096];
static char g_fault_rbuf[1024];
static char g_fault_line[384];
static struct vma_info g_fault_vi;
static struct {
    long pid;
    int sig;
    uintptr_t page;
    unsigned int count;
} g_fault_seen[32];
static unsigned int g_fault_seen_next;
static unsigned int g_fault_total_logged;
static long g_fault_last_pid;

static size_t fl_append_str(char *buf, size_t cap, size_t pos, const char *s)
{
    while (s && *s && pos + 1 < cap)
        buf[pos++] = *s++;
    return pos;
}

static size_t fl_append_mem(char *buf, size_t cap, size_t pos, const char *s, size_t n)
{
    for (size_t i = 0; i < n && pos + 1 < cap; i++)
        buf[pos++] = s[i];
    return pos;
}

static size_t fl_append_hex(char *buf, size_t cap, size_t pos, uint64_t v)
{
    static const char hx[] = "0123456789abcdef";
    char tmp[20];
    int n = 0;
    do {
        tmp[n++] = hx[v & 0xfu];
        v >>= 4;
    } while (v && n < 16);
    pos = fl_append_str(buf, cap, pos, "0x");
    while (n > 0 && pos + 1 < cap)
        buf[pos++] = tmp[--n];
    return pos;
}

static size_t fl_append_dec(char *buf, size_t cap, size_t pos, int64_t v)
{
    char tmp[24];
    int n = 0;
    uint64_t u;
    if (v < 0) {
        if (pos + 1 < cap) buf[pos++] = '-';
        u = (uint64_t)(-v);
    } else {
        u = (uint64_t)v;
    }
    do {
        tmp[n++] = (char)('0' + (u % 10u));
        u /= 10u;
    } while (u && n < 22);
    while (n > 0 && pos + 1 < cap)
        buf[pos++] = tmp[--n];
    return pos;
}

static int fl_parse_hex(const char **pp, const char *end, uintptr_t *out)
{
    const char *p = *pp;
    uintptr_t v = 0;
    int digits = 0;
    while (p < end) {
        char c = *p;
        unsigned d;
        if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A' + 10);
        else break;
        v = (v << 4) | d;
        digits++;
        p++;
    }
    if (!digits) return 0;
    *pp = p;
    *out = v;
    return 1;
}

static size_t fl_append_map_for(char *out, size_t cap, size_t pos,
                                const char *tag, uintptr_t addr, int *readable_out,
                                uintptr_t *vma_lo_out, uintptr_t *vma_hi_out)
{
    if (readable_out) *readable_out = 0;
    if (vma_lo_out) *vma_lo_out = 0;
    if (vma_hi_out) *vma_hi_out = 0;
    if (!addr) return pos;
    long mfd = raw_syscall(__NR_openat, -100 /* AT_FDCWD */, (long)"/proc/self/maps",
                           0x80000 /* O_RDONLY | O_CLOEXEC */, 0, 0, 0);
    if (mfd < 0) return pos;
    char *rbuf = g_fault_rbuf;
    char *line = g_fault_line;
    size_t llen = 0;
    int found = 0;
    for (;;) {
        long nr = raw_syscall(__NR_read, mfd, (long)rbuf, sizeof(g_fault_rbuf), 0, 0, 0);
        if (nr <= 0 && !llen) break;
        size_t ri = 0;
        while ((nr > 0 && ri < (size_t)nr) || (nr <= 0 && llen > 0)) {
            int got = 0;
            if (nr > 0) {
                while (ri < (size_t)nr) {
                    char ch = rbuf[ri++];
                    if (ch == '\n') { got = 1; break; }
                    if (llen + 1 < sizeof(g_fault_line)) line[llen++] = ch;
                }
            } else {
                got = 1;
            }
            if (!got) break;
            const char *p = line, *lend = line + llen;
            uintptr_t vlo = 0, vhi = 0;
            if (fl_parse_hex(&p, lend, &vlo) && p < lend && *p == '-' &&
                (++p, fl_parse_hex(&p, lend, &vhi)) && addr >= vlo && addr < vhi) {
                if (readable_out && p + 2 <= lend && p[1] == 'r')
                    *readable_out = 1;
                if (vma_lo_out)
                    *vma_lo_out = vlo;
                if (vma_hi_out)
                    *vma_hi_out = vhi;
                pos = fl_append_str(out, cap, pos, "  ");
                pos = fl_append_str(out, cap, pos, tag);
                pos = fl_append_str(out, cap, pos, ": ");
                pos = fl_append_mem(out, cap, pos, line, llen);
                if (vma_track_lookup(vlo, vhi, &g_fault_vi) && g_fault_vi.path[0]) {
                    uint64_t foff = g_fault_vi.file_off + (uint64_t)(addr - g_fault_vi.start);
                    pos = fl_append_str(out, cap, pos, " [vma=");
                    pos = fl_append_str(out, cap, pos, g_fault_vi.path);
                    pos = fl_append_str(out, cap, pos, "+");
                    pos = fl_append_hex(out, cap, pos, foff);
                    pos = fl_append_str(out, cap, pos, "]");
                } else {
                    pos = fl_append_str(out, cap, pos, " [rel=");
                    pos = fl_append_hex(out, cap, pos, (uint64_t)(addr - vlo));
                    pos = fl_append_str(out, cap, pos, "]");
                }
                pos = fl_append_str(out, cap, pos, "\n");
                found = 1;
                break;
            }
            llen = 0;
            if (nr <= 0) break;
        }
        if (found || nr <= 0) break;
    }
    raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
    return pos;
}

static size_t fl_append_u32_words(char *out, size_t cap, size_t pos,
                                  const char *tag, uintptr_t start, int count)
{
    pos = fl_append_str(out, cap, pos, "  ");
    pos = fl_append_str(out, cap, pos, tag);
    pos = fl_append_str(out, cap, pos, ":");
    for (int i = 0; i < count; i++) {
        uint32_t w = 0;
        memcpy(&w, (const void *)(start + (uintptr_t)i * 4u), 4);
        pos = fl_append_str(out, cap, pos, " ");
        pos = fl_append_hex(out, cap, pos, w);
    }
    pos = fl_append_str(out, cap, pos, "\n");
    return pos;
}

void integrity_fixup_uc_stack(void *uctx_p);

static __attribute__((noinline)) void svbox_fault_log_slow(int sig, void *info_p, void *uctx_p)
{
    uintptr_t si_addr = 0;
    int si_code = 0;
    if (info_p) {
        memcpy(&si_code, (const char *)info_p + 8, sizeof(si_code));
        memcpy(&si_addr, (const char *)info_p + 16, sizeof(si_addr));
    }
    /* Skip high-frequency handled low-VA (64 KiB..4 GiB) null-page faults; always
     * log fatal SIG_DFL, null-PC jumps (< 64 KiB), or high-VA (>= 4 GiB) faults. */
    unsigned long guest_fn = (sig >= 1 && sig <= 64)
        ? __atomic_load_n(&g_fault_sigact[sig].sa_handler, __ATOMIC_ACQUIRE)
        : 0ul;
    uint64_t pc_peek_early = 0;
    if (uctx_p)
        memcpy(&pc_peek_early, (const char *)uctx_p + 440, 8);
    int should_log = g_payload_config.fault_log[0] &&
                     !((sig == 7 || sig == 4) && guest_fn > 1ul) &&
                     (sig != 11 || si_addr >= 0x1000ul || guest_fn <= 1ul ||
                      pc_peek_early < 0x10000ull ||
                      (pc_peek_early >= 0x100000000ull && hybrid_exec_active() &&
                       hybrid_exec_overlaps(0x1000ul, (size_t)-0x2000ul)));
    if (should_log && !__atomic_exchange_n(&g_fault_logging_busy, 1, __ATOMIC_ACQ_REL)) {
        long pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
        if (pid != g_fault_last_pid) {
            g_fault_last_pid = pid;
            g_fault_total_logged = 0;
            g_fault_seen_next = 0;
            memset(g_fault_seen, 0, sizeof(g_fault_seen));
        }
        uint64_t pc_peek = 0;
        if (uctx_p)
            memcpy(&pc_peek, (const char *)uctx_p + 440, 8);
        uintptr_t fpage = (uintptr_t)pc_peek & ~(uintptr_t)4095ul;
        int skip_dup = (g_fault_total_logged >= 64u);
        if (!skip_dup) {
            int found_slot = -1;
            for (int si = 0; si < 32; si++) {
                if (g_fault_seen[si].pid == pid && g_fault_seen[si].sig == sig &&
                    g_fault_seen[si].page == fpage) {
                    found_slot = si;
                    break;
                }
            }
            if (found_slot >= 0) {
                if (g_fault_seen[found_slot].count >= 2u) {
                    skip_dup = 1;
                } else {
                    g_fault_seen[found_slot].count++;
                }
            } else {
                unsigned int idx = g_fault_seen_next++ & 31u;
                g_fault_seen[idx].pid = pid;
                g_fault_seen[idx].sig = sig;
                g_fault_seen[idx].page = fpage;
                g_fault_seen[idx].count = 1u;
            }
        }
        if (skip_dup) {
            __atomic_store_n(&g_fault_logging_busy, 0, __ATOMIC_RELEASE);
            goto forward_sig;
        }
        g_fault_total_logged++;
        uint64_t regs[31];
        uint64_t pc = 0, lr = 0, sp = 0;
        memset(regs, 0, sizeof(regs));
        if (uctx_p) {
            const char *uc = (const char *)uctx_p;
            memcpy(regs, uc + 184, sizeof(regs));
            lr = regs[30];
            memcpy(&sp, uc + 432, 8);
            memcpy(&pc, uc + 440, 8);
        }
        char comm[20];
        memset(comm, 0, sizeof(comm));
        long cfd = raw_syscall(__NR_openat, -100, (long)"/proc/self/comm",
                               0x80000 /* O_RDONLY | O_CLOEXEC */, 0, 0, 0);
        if (cfd >= 0) {
            long cn = raw_syscall(__NR_read, cfd, (long)comm, sizeof(comm) - 1, 0, 0, 0);
            raw_syscall(__NR_close, cfd, 0, 0, 0, 0, 0);
            if (cn > 0) {
                comm[cn] = '\0';
                while (cn > 0 && (comm[cn - 1] == '\n' || comm[cn - 1] == '\r'))
                    comm[--cn] = '\0';
            }
        }
        long tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
        uint64_t rlim_stack[2] = {0, 0};
        raw_syscall(__NR_prlimit64, 0, 3 /* RLIMIT_STACK */, 0, (long)rlim_stack, 0, 0);
        char *out = g_fault_out;
        const size_t out_cap = sizeof(g_fault_out);
        size_t pos = 0;
        pos = fl_append_str(out, out_cap, pos, "[FAULT] pid=");
        pos = fl_append_dec(out, out_cap, pos, pid);
        pos = fl_append_str(out, out_cap, pos, " tid=");
        pos = fl_append_dec(out, out_cap, pos, tid);
        pos = fl_append_str(out, out_cap, pos, " comm=");
        pos = fl_append_str(out, out_cap, pos, comm[0] ? comm : "?");
        pos = fl_append_str(out, out_cap, pos, " sig=");
        pos = fl_append_dec(out, out_cap, pos, sig);
        pos = fl_append_str(out, out_cap, pos, " code=");
        pos = fl_append_dec(out, out_cap, pos, si_code);
        pos = fl_append_str(out, out_cap, pos, " addr=");
        pos = fl_append_hex(out, out_cap, pos, (uint64_t)si_addr);
        pos = fl_append_str(out, out_cap, pos, " pc=");
        pos = fl_append_hex(out, out_cap, pos, pc);
        pos = fl_append_str(out, out_cap, pos, " lr=");
        pos = fl_append_hex(out, out_cap, pos, lr);
        pos = fl_append_str(out, out_cap, pos, " sp=");
        pos = fl_append_hex(out, out_cap, pos, sp);
        pos = fl_append_str(out, out_cap, pos, " rlim_stack=");
        pos = fl_append_hex(out, out_cap, pos, rlim_stack[0]);
        pos = fl_append_str(out, out_cap, pos, "\n");
        for (int r = 0; r < 30; r += 6) {
            pos = fl_append_str(out, out_cap, pos, "  X");
            pos = fl_append_dec(out, out_cap, pos, r);
            pos = fl_append_str(out, out_cap, pos, "..:");
            for (int k = 0; k < 6 && r + k < 30; k++) {
                pos = fl_append_str(out, out_cap, pos, " ");
                pos = fl_append_hex(out, out_cap, pos, regs[r + k]);
            }
            pos = fl_append_str(out, out_cap, pos, "\n");
        }
        int pc_readable = 0, lr_readable = 0, sp_readable = 0;
        uintptr_t pc_lo = 0, lr_lo = 0, sp_lo = 0, sp_hi = 0;
        pos = fl_append_map_for(out, out_cap, pos, "ADDR_MAP", si_addr, NULL, NULL, NULL);
        pos = fl_append_map_for(out, out_cap, pos, "SP_MAP", (uintptr_t)sp, &sp_readable, &sp_lo, &sp_hi);
        pos = fl_append_map_for(out, out_cap, pos, "PC_MAP", (uintptr_t)pc, &pc_readable, &pc_lo, NULL);
        if (pc_readable && (pc & 3u) == 0) {
            uint32_t insn = 0;
            memcpy(&insn, (const void *)(uintptr_t)pc, 4);
            pos = fl_append_str(out, out_cap, pos, "  PC_INSN: ");
            pos = fl_append_hex(out, out_cap, pos, insn);
            pos = fl_append_str(out, out_cap, pos, "\n");
        }
        pos = fl_append_map_for(out, out_cap, pos, "LR_MAP", (uintptr_t)lr, &lr_readable, &lr_lo, NULL);
        if (lr_readable && (lr & 3u) == 0 && lr >= lr_lo + 48u) {
            pos = fl_append_u32_words(out, out_cap, pos, "LR_INSNS(-48..+12)", (uintptr_t)(lr - 48u), 16);
        }
        pos = fl_append_map_for(out, out_cap, pos, "X19_MAP", (uintptr_t)regs[19], NULL, NULL, NULL);
        pos = fl_append_map_for(out, out_cap, pos, "X0_MAP", (uintptr_t)regs[0], NULL, NULL, NULL);
        if (sp_readable && sp_hi > sp_lo) {
            uint64_t fp = regs[29];
            for (int f = 0; f < 16 && fp >= sp && fp >= sp_lo && fp + 16u <= sp_hi && (fp & 7u) == 0; f++) {
                uint64_t next_fp = 0, saved_lr = 0;
                memcpy(&next_fp, (const void *)(uintptr_t)fp, 8);
                memcpy(&saved_lr, (const void *)(uintptr_t)(fp + 8u), 8);
                if (!saved_lr) break;
                pos = fl_append_map_for(out, out_cap, pos, "BT", (uintptr_t)saved_lr, NULL, NULL, NULL);
                if (next_fp <= fp) break;
                fp = next_fp;
            }
        }
        long lfd = raw_syscall(__NR_openat, -100, (long)g_payload_config.fault_log,
                               0x80441 /* O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC */,
                               0666, 0, 0);
        if (lfd >= 0) {
            long end_off = raw_syscall(__NR_lseek, lfd, 0, 2 /* SEEK_END */, 0, 0, 0);
            if (end_off >= 0 && end_off < 262144)
                raw_syscall(__NR_write, lfd, (long)out, (long)pos, 0, 0, 0);
            raw_syscall(__NR_close, lfd, 0, 0, 0, 0, 0);
        }
        __atomic_store_n(&g_fault_logging_busy, 0, __ATOMIC_RELEASE);
    }

forward_sig:
    if (sig >= 1 && sig <= 64) {
        unsigned long fn = __atomic_load_n(&g_fault_sigact[sig].sa_handler, __ATOMIC_ACQUIRE);
        unsigned long fl = __atomic_load_n(&g_fault_sigact[sig].sa_flags, __ATOMIC_RELAXED);
        if (fl & SA_RESETHAND_) {
            if (sig == 11 && hybrid_exec_active()) {
                __atomic_store_n(&g_fault_sigact[sig].sa_handler, 0ul, __ATOMIC_RELEASE);
            } else {
                struct k_sigaction_rec dfl;
                memset(&dfl, 0, sizeof(dfl));
                __atomic_store_n(&g_fault_wrapped[sig], 0, __ATOMIC_RELEASE);
                raw_syscall(__NR_rt_sigaction, sig, (long)&dfl, 0, 8, 0, 0);
            }
        }
        if (fn > 1ul) {
            if (fl & SA_SIGINFO_) {
                integrity_fixup_uc_stack(uctx_p);
                ((void (*)(int, void *, void *))fn)(sig, info_p, uctx_p);
            } else {
                ((void (*)(int))fn)(sig);
            }
            return;
        }
    }
    struct k_sigaction_rec dfl;
    memset(&dfl, 0, sizeof(dfl));
    raw_syscall(__NR_rt_sigaction, sig, (long)&dfl, 0, 8, 0, 0);
}

static unsigned long integrity_unblock_mask(void)
{
    unsigned long unblock = 0;
    if (g_payload_config.seccomp_backstop || g_payload_config.trap_sigsys)
        unblock |= (1ul << (SIGSYS - 1));
    if (hybrid_exec_active() || lazy_exec_active())
        unblock |= (1ul << (11 - 1));
    if (brk_intercept_active())
        unblock |= (1ul << (5 - 1));
    return unblock;
}

static int fault_sig_must_wrap(int sig)
{
    if (sig == 11 && (hybrid_exec_active() || lazy_exec_active()))
        return 1;
    if (sig == 5 && brk_intercept_active())
        return 1;
    return 0;
}

/* HongMeng Kernel delivers SA_ONSTACK signals onto the configured sigaltstack
 * but leaves ucontext->uc_stack zeroed. Populate uc_stack from sigaltstack(NULL)
 * so Linux guests (e.g. FEX-Emu SignalDelegator) observe Linux __save_altstack
 * semantics. */
void integrity_fixup_uc_stack(void *uctx_p)
{
    if (!uctx_p)
        return;
    unsigned char *uc = (unsigned char *)uctx_p;
    uint64_t sp = 0, sz = 0;
    memcpy(&sp, uc + 16, 8);
    memcpy(&sz, uc + 32, 8);
    if (sp == 0 && sz == 0) {
        struct {
            uint64_t ss_sp;
            int32_t ss_flags;
            int32_t _pad;
            uint64_t ss_size;
        } ss;
        memset(&ss, 0, sizeof(ss));
        if (raw_syscall(__NR_sigaltstack, 0, (long)&ss, 0, 0, 0, 0) == 0 &&
            ss.ss_sp != 0 && ss.ss_size != 0) {
            memcpy(uc + 16, &ss, sizeof(ss));
        }
    }
}

static void forward_guest_fault_fast(int sig, void *info_p, void *uctx_p)
{
    if (sig >= 1 && sig <= 64) {
        unsigned long fn = __atomic_load_n(&g_fault_sigact[sig].sa_handler, __ATOMIC_ACQUIRE);
        unsigned long fl = __atomic_load_n(&g_fault_sigact[sig].sa_flags, __ATOMIC_RELAXED);
        if (fl & SA_RESETHAND_) {
            if (fault_sig_must_wrap(sig)) {
                __atomic_store_n(&g_fault_sigact[sig].sa_handler, 0ul, __ATOMIC_RELEASE);
            } else {
                struct k_sigaction_rec dfl;
                memset(&dfl, 0, sizeof(dfl));
                __atomic_store_n(&g_fault_wrapped[sig], 0, __ATOMIC_RELEASE);
                raw_syscall(__NR_rt_sigaction, sig, (long)&dfl, 0, 8, 0, 0);
            }
        }
        if (fn == 1ul /* SIG_IGN */)
            return;
        if (fn > 1ul) {
            if (fl & SA_SIGINFO_) {
                integrity_fixup_uc_stack(uctx_p);
                ((void (*)(int, void *, void *))fn)(sig, info_p, uctx_p);
            } else {
                ((void (*)(int))fn)(sig);
            }
            return;
        }
    }
    struct k_sigaction_rec dfl;
    memset(&dfl, 0, sizeof(dfl));
    __atomic_store_n(&g_fault_wrapped[sig], 0, __ATOMIC_RELEASE);
    raw_syscall(__NR_rt_sigaction, sig, (long)&dfl, 0, 8, 0, 0);
    int si_code = 0;
    if (info_p)
        memcpy(&si_code, (const char *)info_p + 8, sizeof(si_code));
    if (si_code <= 0) {
        long pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
        long tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
        raw_syscall(__NR_tgkill, pid, tid, sig, 0, 0, 0);
    }
}

static void svbox_fault_log_handler(int sig, void *info_p, void *uctx_p)
{
    if (sig == 11) {
        if (lazy_exec_active() && lazy_exec_handle_sigsegv(sig, info_p, uctx_p))
            return;
        if (hybrid_exec_active()) {
            uintptr_t alt_prev = 0;
            int entered_alt = 0;
            if (uctx_p) {
                uint64_t gsp = 0;
                memcpy(&gsp, (const char *)uctx_p + 432, 8);
                if (gsp >= 0x10000ul) {
                    alt_prev = payload_stack_enter_alt((uintptr_t)gsp);
                    entered_alt = 1;
                }
            }
            int handled = hybrid_exec_handle_sigsegv(sig, info_p, uctx_p);
            if (entered_alt)
                payload_stack_leave_alt(alt_prev);
            if (handled)
                return;
            hybrid_exec_translate_bridge_fault(uctx_p);
        }
        if (!g_payload_config.fault_log[0]) {
            forward_guest_fault_fast(sig, info_p, uctx_p);
            return;
        }
    } else if (sig == 5) {
        if (brk_intercept_active() && brk_handle_sigtrap(sig, info_p, uctx_p))
            return;
    }
    if (!g_payload_config.fault_log[0]) {
        forward_guest_fault_fast(sig, info_p, uctx_p);
        return;
    }
    svbox_fault_log_slow(sig, info_p, uctx_p);
}

static unsigned char g_fault_sig11_masked;

static inline unsigned long sync_fault_unblock_mask(void)
{
    return (1ul << (4 - 1)) | (1ul << (5 - 1)) |
           (1ul << (6 - 1)) | (1ul << (7 - 1)) |
           (1ul << (8 - 1)) | (1ul << (11 - 1)) |
           (1ul << (31 - 1));
}

void integrity_post_fork(void)
{
    __atomic_store_n(&g_fault_logging_busy, 0, __ATOMIC_RELEASE);
}

static long wrapped_fault_sigaction(const long a[6])
{
    int sig = (int)a[0];
    if (a[3] != 8 || sig < 1 || sig > 64)
        return raw_syscall(__NR_rt_sigaction, a[0], a[1], a[2], a[3], 0, 0);

    struct k_sigaction_rec prev_guest;
    unsigned char was_wrapped = __atomic_load_n(&g_fault_wrapped[sig], __ATOMIC_ACQUIRE);
    if (was_wrapped)
        memcpy(&prev_guest, &g_fault_sigact[sig], sizeof(prev_guest));

    struct k_sigaction_rec host_old;
    memset(&host_old, 0, sizeof(host_old));
    long rc;
    if (a[1]) {
        struct k_sigaction_rec new_act;
        memcpy(&new_act, (const void *)a[1], sizeof(new_act));
        unsigned long unblock = integrity_unblock_mask();
        new_act.sa_mask &= ~unblock;
        int must_wrap = fault_sig_must_wrap(sig);
        if (new_act.sa_handler > 1ul || must_wrap) {
            memcpy(&g_fault_sigact[sig], &new_act, sizeof(new_act));
            __atomic_store_n(&g_fault_wrapped[sig], 1, __ATOMIC_RELEASE);
            struct k_sigaction_rec wrap = new_act;
            wrap.sa_handler = (unsigned long)(uintptr_t)&svbox_fault_log_handler;
            wrap.sa_flags |= SA_SIGINFO_;
            if (must_wrap) {
                wrap.sa_flags |= SA_NODEFER_;
                wrap.sa_flags &= ~SA_RESETHAND_;
            }
            if (sig == 11 && (hybrid_exec_active() || lazy_exec_active())) {
                wrap.sa_mask = ~sync_fault_unblock_mask();
            }
            rc = raw_syscall(__NR_rt_sigaction, sig, (long)&wrap, (long)&host_old, 8, 0, 0);
            if (rc < 0)
                __atomic_store_n(&g_fault_wrapped[sig], was_wrapped, __ATOMIC_RELEASE);
            else if (sig == 11)
                __atomic_store_n(&g_fault_sig11_masked,
                                 (unsigned char)(hybrid_exec_active() || lazy_exec_active()),
                                 __ATOMIC_RELEASE);
        } else {
            rc = raw_syscall(__NR_rt_sigaction, sig, (long)&new_act, (long)&host_old, 8, 0, 0);
            if (rc == 0) {
                __atomic_store_n(&g_fault_wrapped[sig], 0, __ATOMIC_RELEASE);
                if (sig == 11)
                    __atomic_store_n(&g_fault_sig11_masked, 0, __ATOMIC_RELEASE);
            }
        }
    } else {
        rc = raw_syscall(__NR_rt_sigaction, sig, 0, (long)&host_old, 8, 0, 0);
    }

    if (rc == 0 && a[2]) {
        if (was_wrapped && host_old.sa_handler == (unsigned long)(uintptr_t)&svbox_fault_log_handler)
            memcpy((void *)a[2], &prev_guest, sizeof(prev_guest));
        else
            memcpy((void *)a[2], &host_old, sizeof(host_old));
    }
    return rc;
}

void integrity_ensure_fault_signal(int sig)
{
    if (sig != 5 && sig != 11)
        return;
    unsigned long bit = 1ul << (sig - 1);
    raw_syscall(__NR_rt_sigprocmask, 1 /* SIG_UNBLOCK */, (long)&bit, 0, 8, 0, 0);
    int need_mask = (sig == 11 && (hybrid_exec_active() || lazy_exec_active()));
    if (__atomic_load_n(&g_fault_wrapped[sig], __ATOMIC_ACQUIRE) &&
        (!need_mask || __atomic_load_n(&g_fault_sig11_masked, __ATOMIC_ACQUIRE)))
        return;
    struct k_sigaction_rec cur;
    memset(&cur, 0, sizeof(cur));
    if (raw_syscall(__NR_rt_sigaction, sig, 0, (long)&cur, 8, 0, 0) != 0)
        return;
    if (cur.sa_handler != (unsigned long)(uintptr_t)&svbox_fault_log_handler) {
        if (cur.sa_handler > 1ul)
            memcpy(&g_fault_sigact[sig], &cur, sizeof(cur));
        else
            memset(&g_fault_sigact[sig], 0, sizeof(g_fault_sigact[sig]));
    }
    __atomic_store_n(&g_fault_wrapped[sig], 1, __ATOMIC_RELEASE);
    struct k_sigaction_rec wrap = cur;
    wrap.sa_handler = (unsigned long)(uintptr_t)&svbox_fault_log_handler;
    wrap.sa_flags = (cur.sa_flags & SA_ONSTACK_) | SA_SIGINFO_ | SA_NODEFER_;
    wrap.sa_restorer = 0;
    wrap.sa_mask = need_mask ? ~sync_fault_unblock_mask()
                             : (cur.sa_mask & ~integrity_unblock_mask());
    if (raw_syscall(__NR_rt_sigaction, sig, (long)&wrap, 0, 8, 0, 0) == 0 && need_mask)
        __atomic_store_n(&g_fault_sig11_masked, 1, __ATOMIC_RELEASE);
}

void hybrid_exec_ensure_sigsegv(void)
{
    if (!hybrid_exec_active())
        return;
    if (__atomic_load_n(&g_fault_wrapped[11], __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&g_fault_sig11_masked, __ATOMIC_ACQUIRE))
        return;
    struct k_sigaction_rec cur;
    memset(&cur, 0, sizeof(cur));
    if (raw_syscall(__NR_rt_sigaction, 11, 0, (long)&cur, 8, 0, 0) != 0)
        return;
    if (cur.sa_handler != (unsigned long)(uintptr_t)&svbox_fault_log_handler && cur.sa_handler > 1ul)
        memcpy(&g_fault_sigact[11], &cur, sizeof(cur));
    __atomic_store_n(&g_fault_wrapped[11], 1, __ATOMIC_RELEASE);
    struct k_sigaction_rec wrap = cur;
    wrap.sa_handler = (unsigned long)(uintptr_t)&svbox_fault_log_handler;
    wrap.sa_flags |= SA_SIGINFO_ | SA_NODEFER_;
    wrap.sa_flags &= ~SA_RESETHAND_;
    wrap.sa_mask = ~sync_fault_unblock_mask();
    if (raw_syscall(__NR_rt_sigaction, 11, (long)&wrap, 0, 8, 0, 0) == 0)
        __atomic_store_n(&g_fault_sig11_masked, 1, __ATOMIC_RELEASE);
}

static int is_sync_fault_sig(int sig)
{
    switch (sig) {
    case 4:  /* SIGILL */
    case 5:  /* SIGTRAP */
    case 6:  /* SIGABRT */
    case 7:  /* SIGBUS */
    case 8:  /* SIGFPE */
    case 9:  /* SIGKILL */
    case 11: /* SIGSEGV */
    case 19: /* SIGSTOP */
    case 31: /* SIGSYS */
        return 1;
    default:
        return 0;
    }
}

unsigned long integrity_get_sig_handler(int sig)
{
    if (sig < 1 || sig > 64)
        return 0;
    unsigned long fn = __atomic_load_n(&g_guest_sigact[sig].sa_handler, __ATOMIC_ACQUIRE);
    unsigned long fl = __atomic_load_n(&g_guest_sigact[sig].sa_flags, __ATOMIC_RELAXED);
    if (fl & SA_RESETHAND_)
        __atomic_store_n(&g_sig_wrapped[sig], 0, __ATOMIC_RELEASE);
    return fn;
}

void integrity_sanitize_sigreturn_mask(void *uctx)
{
    if (!uctx)
        return;
    unsigned long unblock = integrity_unblock_mask();
    if (!unblock)
        return;
    /* Keep SIGSYS / SIGSEGV / SIGTRAP unblocked across rt_sigreturn even if the
     * guest signal handler modified ucontext->uc_sigmask directly (offset 40). */
    unsigned long *sigmask = (unsigned long *)((char *)uctx + 40);
    *sigmask &= ~unblock;
}

static long wrapped_sigaction(const long a[6])
{
    int sig = (int)a[0];
    if (a[3] != 8 || sig < 1 || sig > 64)
        return raw_syscall(__NR_rt_sigaction, a[0], a[1], a[2], a[3], 0, 0);

    struct k_sigaction_rec prev_guest;
    unsigned char was_wrapped = __atomic_load_n(&g_sig_wrapped[sig], __ATOMIC_ACQUIRE);
    if (was_wrapped)
        memcpy(&prev_guest, &g_guest_sigact[sig], sizeof(prev_guest));

    struct k_sigaction_rec host_old;
    memset(&host_old, 0, sizeof(host_old));
    long rc;
    if (a[1]) {
        struct k_sigaction_rec new_act;
        memcpy(&new_act, (const void *)a[1], sizeof(new_act));
        new_act.sa_mask &= ~integrity_unblock_mask();
        int want_wrap = (new_act.sa_handler > 1ul &&
                         (!(new_act.sa_flags & SA_ONSTACK_) ||
                          (new_act.sa_flags & SA_SIGINFO_) ||
                          hybrid_exec_active()));
        if (want_wrap) {
            /* Publish handler before installing trampoline so a concurrent
             * signal immediately sees a valid target. */
            memcpy(&g_guest_sigact[sig], &new_act, sizeof(new_act));
            __atomic_store_n(&g_sig_wrapped[sig], 1, __ATOMIC_RELEASE);
            struct k_sigaction_rec wrap = new_act;
            wrap.sa_handler = (unsigned long)(uintptr_t)&payload_sig_trampoline;
            wrap.sa_flags |= SA_SIGINFO_;
            /* When hybrid-exec fault dispatch runs on payload_stack (after switching
             * off sigaltstack), an async signal with SA_ONSTACK would reset SP to the
             * top of sigaltstack and clobber the suspended fault frame. Clearing
             * SA_ONSTACK on wrapped async signals delivers them onto payload_stack
             * (or guest stack), where payload_sig_trampoline safely switches to guest_sp. */
            if (hybrid_exec_active())
                wrap.sa_flags &= ~SA_ONSTACK_;
            rc = raw_syscall(__NR_rt_sigaction, sig, (long)&wrap, (long)&host_old, 8, 0, 0);
            if (rc < 0)
                __atomic_store_n(&g_sig_wrapped[sig], was_wrapped, __ATOMIC_RELEASE);
        } else {
            rc = raw_syscall(__NR_rt_sigaction, sig, (long)&new_act, (long)&host_old, 8, 0, 0);
            if (rc == 0)
                __atomic_store_n(&g_sig_wrapped[sig], 0, __ATOMIC_RELEASE);
        }
    } else {
        rc = raw_syscall(__NR_rt_sigaction, sig, 0, (long)&host_old, 8, 0, 0);
    }

    if (rc == 0 && a[2]) {
        if (was_wrapped && host_old.sa_handler == (unsigned long)(uintptr_t)&payload_sig_trampoline)
            memcpy((void *)a[2], &prev_guest, sizeof(prev_guest));
        else
            memcpy((void *)a[2], &host_old, sizeof(host_old));
    }
    return rc;
}

int integrity_check(long number, const long a[6], long *result)
{
    if (touches_protected(number, a)) {
        *result = -EPERM;
        return 1;
    }
    if (broker_fd_guard(number, a, result))
        return 1;
    if (number == __NR_rt_sigaction && (int)a[0] == SIGSYS) {
        if (g_payload_config.seccomp_backstop || g_payload_config.trap_sigsys) {
            *result = sigsys_action(a);
            return 1;
        }
        /* Always mirror guest SIGSYS action for user-space seccomp_emu SECCOMP_RET_TRAP
         * delivery even when host backstop / --trap-sigsys is disabled. */
        if (a[3] == 8) {
            long rc = raw_syscall(__NR_rt_sigaction, a[0], a[1], a[2], a[3], 0, 0);
            if (rc == 0 && a[1])
                memcpy(guest_sigsys, (const void *)a[1], sizeof(guest_sigsys));
            *result = rc;
            return 1;
        }
    }
    if (number == __NR_rt_sigaction && !is_sync_fault_sig((int)a[0])) {
        *result = wrapped_sigaction(a);
        return 1;
    }
    if (number == __NR_rt_sigaction &&
        (fault_sig_must_wrap((int)a[0]) ||
         (int)a[0] == 11 /* SIGSEGV */ || (int)a[0] == 4 /* SIGILL */ ||
         (int)a[0] == 5 /* SIGTRAP */ || (int)a[0] == 6 /* SIGABRT */ ||
         (int)a[0] == 7 /* SIGBUS */ || (int)a[0] == 8 /* SIGFPE */)) {
        *result = wrapped_fault_sigaction(a);
        return 1;
    }
    unsigned long unblock = integrity_unblock_mask();
    if (unblock && number == __NR_rt_sigaction && a[1] && a[3] == 8) {
        struct k_sigaction_rec na;
        memcpy(&na, (const void *)a[1], sizeof(na));
        if (na.sa_mask & unblock) {
            na.sa_mask &= ~unblock;
            *result = raw_syscall(__NR_rt_sigaction, a[0], (long)&na, a[2], a[3], 0, 0);
            return 1;
        }
    }
    if (unblock && number == __NR_rt_sigsuspend && a[0] && a[1] == 8) {
        unsigned long set = 0;
        memcpy(&set, (const void *)a[0], sizeof(set));
        if (set & unblock) {
            set &= ~unblock;
            *result = raw_syscall(__NR_rt_sigsuspend, (long)&set, 8, 0, 0, 0, 0);
            return 1;
        }
    }
    if (unblock && number == __NR_rt_sigprocmask && a[1] && a[3] == 8 &&
        (a[0] == 0 /* SIG_BLOCK */ || a[0] == 2 /* SIG_SETMASK */)) {
        unsigned long set = 0;
        memcpy(&set, (const void *)a[1], sizeof(set));
        if (set & unblock) {
            set &= ~unblock;
            *result = raw_syscall(__NR_rt_sigprocmask, a[0], (long)&set, a[2], a[3], 0, 0);
            return 1;
        }
    }
    return 0;
}
