/* SPDX-License-Identifier: MIT */
#include <asm/unistd.h>
#include <errno.h>
#include <string.h>
#include "config.h"
#include "hook_runtime.h"
#include "host_syscall.h"
#include "integrity.h"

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
 * as Boehm GC / Mono / Unity IL2CPP). */
#define SA_SIGINFO_   0x00000004ul
#define SA_ONSTACK_   0x08000000ul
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
                                uintptr_t *vma_lo_out)
{
    if (readable_out) *readable_out = 0;
    if (vma_lo_out) *vma_lo_out = 0;
    if (!addr) return pos;
    long mfd = raw_syscall(__NR_openat, -100 /* AT_FDCWD */, (long)"/proc/self/maps",
                           0x80000 /* O_RDONLY | O_CLOEXEC */, 0, 0, 0);
    if (mfd < 0) return pos;
    char rbuf[1024], line[384];
    size_t llen = 0;
    int found = 0;
    for (;;) {
        long nr = raw_syscall(__NR_read, mfd, (long)rbuf, sizeof(rbuf), 0, 0, 0);
        if (nr <= 0 && !llen) break;
        size_t ri = 0;
        while ((nr > 0 && ri < (size_t)nr) || (nr <= 0 && llen > 0)) {
            int got = 0;
            if (nr > 0) {
                while (ri < (size_t)nr) {
                    char ch = rbuf[ri++];
                    if (ch == '\n') { got = 1; break; }
                    if (llen + 1 < sizeof(line)) line[llen++] = ch;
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
                pos = fl_append_str(out, cap, pos, "  ");
                pos = fl_append_str(out, cap, pos, tag);
                pos = fl_append_str(out, cap, pos, ": ");
                pos = fl_append_mem(out, cap, pos, line, llen);
                struct vma_info vi;
                if (vma_track_lookup(vlo, vhi, &vi) && vi.path[0]) {
                    uint64_t foff = vi.file_off + (uint64_t)(addr - vi.start);
                    pos = fl_append_str(out, cap, pos, " [vma=");
                    pos = fl_append_str(out, cap, pos, vi.path);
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

static void svbox_fault_log_handler(int sig, void *info_p, void *uctx_p)
{
    uintptr_t si_addr = 0;
    int si_code = 0;
    if (info_p) {
        memcpy(&si_code, (const char *)info_p + 8, sizeof(si_code));
        memcpy(&si_addr, (const char *)info_p + 16, sizeof(si_addr));
    }
    /* Skip ART's high-frequency implicit null-check SIGSEGVs (< 4 KiB). */
    int should_log = g_payload_config.fault_log[0] &&
                     (sig != 11 || si_addr >= 0x1000ul);
    if (should_log && !__atomic_exchange_n(&g_fault_logging_busy, 1, __ATOMIC_ACQ_REL)) {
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
        long pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
        long tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
        char out[4096];
        size_t pos = 0;
        pos = fl_append_str(out, sizeof(out), pos, "[FAULT] pid=");
        pos = fl_append_dec(out, sizeof(out), pos, pid);
        pos = fl_append_str(out, sizeof(out), pos, " tid=");
        pos = fl_append_dec(out, sizeof(out), pos, tid);
        pos = fl_append_str(out, sizeof(out), pos, " comm=");
        pos = fl_append_str(out, sizeof(out), pos, comm[0] ? comm : "?");
        pos = fl_append_str(out, sizeof(out), pos, " sig=");
        pos = fl_append_dec(out, sizeof(out), pos, sig);
        pos = fl_append_str(out, sizeof(out), pos, " code=");
        pos = fl_append_dec(out, sizeof(out), pos, si_code);
        pos = fl_append_str(out, sizeof(out), pos, " addr=");
        pos = fl_append_hex(out, sizeof(out), pos, (uint64_t)si_addr);
        pos = fl_append_str(out, sizeof(out), pos, " pc=");
        pos = fl_append_hex(out, sizeof(out), pos, pc);
        pos = fl_append_str(out, sizeof(out), pos, " lr=");
        pos = fl_append_hex(out, sizeof(out), pos, lr);
        pos = fl_append_str(out, sizeof(out), pos, " sp=");
        pos = fl_append_hex(out, sizeof(out), pos, sp);
        pos = fl_append_str(out, sizeof(out), pos, "\n");
        for (int r = 0; r < 30; r += 6) {
            pos = fl_append_str(out, sizeof(out), pos, "  X");
            pos = fl_append_dec(out, sizeof(out), pos, r);
            pos = fl_append_str(out, sizeof(out), pos, "..:");
            for (int k = 0; k < 6 && r + k < 30; k++) {
                pos = fl_append_str(out, sizeof(out), pos, " ");
                pos = fl_append_hex(out, sizeof(out), pos, regs[r + k]);
            }
            pos = fl_append_str(out, sizeof(out), pos, "\n");
        }
        int pc_readable = 0, lr_readable = 0;
        uintptr_t pc_lo = 0, lr_lo = 0;
        pos = fl_append_map_for(out, sizeof(out), pos, "PC_MAP", (uintptr_t)pc, &pc_readable, &pc_lo);
        if (pc_readable && (pc & 3u) == 0) {
            uint32_t insn = 0;
            memcpy(&insn, (const void *)(uintptr_t)pc, 4);
            pos = fl_append_str(out, sizeof(out), pos, "  PC_INSN: ");
            pos = fl_append_hex(out, sizeof(out), pos, insn);
            pos = fl_append_str(out, sizeof(out), pos, "\n");
        }
        pos = fl_append_map_for(out, sizeof(out), pos, "LR_MAP", (uintptr_t)lr, &lr_readable, &lr_lo);
        if (lr_readable && (lr & 3u) == 0 && lr >= lr_lo + 48u) {
            pos = fl_append_u32_words(out, sizeof(out), pos, "LR_INSNS(-48..+12)", (uintptr_t)(lr - 48u), 16);
        }
        long lfd = raw_syscall(__NR_openat, -100, (long)g_payload_config.fault_log,
                               0x80441 /* O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC */,
                               0666, 0, 0);
        if (lfd >= 0) {
            raw_syscall(__NR_write, lfd, (long)out, (long)pos, 0, 0, 0);
            raw_syscall(__NR_close, lfd, 0, 0, 0, 0, 0);
        }
        __atomic_store_n(&g_fault_logging_busy, 0, __ATOMIC_RELEASE);
    }

    if (sig >= 1 && sig <= 64) {
        unsigned long fn = __atomic_load_n(&g_fault_sigact[sig].sa_handler, __ATOMIC_ACQUIRE);
        unsigned long fl = __atomic_load_n(&g_fault_sigact[sig].sa_flags, __ATOMIC_RELAXED);
        if (fl & SA_RESETHAND_) {
            struct k_sigaction_rec dfl;
            memset(&dfl, 0, sizeof(dfl));
            __atomic_store_n(&g_fault_wrapped[sig], 0, __ATOMIC_RELEASE);
            raw_syscall(__NR_rt_sigaction, sig, (long)&dfl, 0, 8, 0, 0);
        }
        if (fn > 1ul) {
            if (fl & SA_SIGINFO_)
                ((void (*)(int, void *, void *))fn)(sig, info_p, uctx_p);
            else
                ((void (*)(int))fn)(sig);
            return;
        }
    }
    struct k_sigaction_rec dfl;
    memset(&dfl, 0, sizeof(dfl));
    raw_syscall(__NR_rt_sigaction, sig, (long)&dfl, 0, 8, 0, 0);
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
        if (g_payload_config.seccomp_backstop || g_payload_config.trap_sigsys)
            new_act.sa_mask &= ~(1ul << (SIGSYS - 1));
        if (new_act.sa_handler > 1ul) {
            memcpy(&g_fault_sigact[sig], &new_act, sizeof(new_act));
            __atomic_store_n(&g_fault_wrapped[sig], 1, __ATOMIC_RELEASE);
            struct k_sigaction_rec wrap = new_act;
            wrap.sa_handler = (unsigned long)(uintptr_t)&svbox_fault_log_handler;
            wrap.sa_flags |= SA_SIGINFO_;
            rc = raw_syscall(__NR_rt_sigaction, sig, (long)&wrap, (long)&host_old, 8, 0, 0);
            if (rc < 0)
                __atomic_store_n(&g_fault_wrapped[sig], was_wrapped, __ATOMIC_RELEASE);
        } else {
            rc = raw_syscall(__NR_rt_sigaction, sig, (long)&new_act, (long)&host_old, 8, 0, 0);
            if (rc == 0)
                __atomic_store_n(&g_fault_wrapped[sig], 0, __ATOMIC_RELEASE);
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
    if (!g_payload_config.seccomp_backstop && !g_payload_config.trap_sigsys)
        return;
    /* Keep SIGSYS unblocked across rt_sigreturn even if the guest signal
     * handler modified ucontext->uc_sigmask directly (offset 40 on AArch64). */
    unsigned long *sigmask = (unsigned long *)((char *)uctx + 40);
    *sigmask &= ~(1ul << (SIGSYS - 1));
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
        if (g_payload_config.seccomp_backstop || g_payload_config.trap_sigsys)
            new_act.sa_mask &= ~(1ul << (SIGSYS - 1));
        int want_wrap = (new_act.sa_handler > 1ul && !(new_act.sa_flags & SA_ONSTACK_));
        if (want_wrap) {
            /* Publish handler before installing trampoline so a concurrent
             * signal immediately sees a valid target. */
            memcpy(&g_guest_sigact[sig], &new_act, sizeof(new_act));
            __atomic_store_n(&g_sig_wrapped[sig], 1, __ATOMIC_RELEASE);
            struct k_sigaction_rec wrap = new_act;
            wrap.sa_handler = (unsigned long)(uintptr_t)&payload_sig_trampoline;
            wrap.sa_flags |= SA_SIGINFO_;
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
    if ((g_payload_config.seccomp_backstop || g_payload_config.trap_sigsys) &&
        number == __NR_rt_sigaction && (int)a[0] == SIGSYS) {
        *result = sigsys_action(a);
        return 1;
    }
    if (number == __NR_rt_sigaction && !is_sync_fault_sig((int)a[0])) {
        *result = wrapped_sigaction(a);
        return 1;
    }
    if (g_payload_config.fault_log[0] && number == __NR_rt_sigaction &&
        ((int)a[0] == 4 /* SIGILL */ || (int)a[0] == 7 /* SIGBUS */ || (int)a[0] == 11 /* SIGSEGV */)) {
        *result = wrapped_fault_sigaction(a);
        return 1;
    }
    if ((g_payload_config.seccomp_backstop || g_payload_config.trap_sigsys) &&
        number == __NR_rt_sigaction && a[1] && a[3] == 8) {
        struct k_sigaction_rec na;
        memcpy(&na, (const void *)a[1], sizeof(na));
        unsigned long sigsys_bit = 1ul << (SIGSYS - 1);
        if (na.sa_mask & sigsys_bit) {
            na.sa_mask &= ~sigsys_bit;
            *result = raw_syscall(__NR_rt_sigaction, a[0], (long)&na, a[2], a[3], 0, 0);
            return 1;
        }
    }
    if ((g_payload_config.seccomp_backstop || g_payload_config.trap_sigsys) &&
        number == __NR_rt_sigprocmask && a[1] && a[3] == 8 &&
        (a[0] == 0 /* SIG_BLOCK */ || a[0] == 2 /* SIG_SETMASK */)) {
        unsigned long set = 0;
        memcpy(&set, (const void *)a[1], sizeof(set));
        unsigned long sigsys_bit = 1ul << (SIGSYS - 1);
        if (set & sigsys_bit) {
            set &= ~sigsys_bit;
            *result = raw_syscall(__NR_rt_sigprocmask, a[0], (long)&set, a[2], a[3], 0, 0);
            return 1;
        }
    }
    return 0;
}
