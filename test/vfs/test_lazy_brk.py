#!/usr/bin/env python3
"""Stage 2 verification: unified lazy demand-paged exec loading (PROT_NONE + SIGSEGV)
and BL / out-of-range BRK #0x5B00 (SIGTRAP) hybrid zero-seccomp interception.

Covers:
  1. >4 MiB ELF lazy .text loading: code exec + literal-pool read + partial chunk
     materialization (< 50% of segment) + mprotect(RW) materialization.
  2. >256 MiB sparse file mmap(PROT_READ|PROT_EXEC, MAP_PRIVATE, fd) forcing
     BRK #0x5B00 at offset 140 MiB (outside +/-128 MiB of both stub islands):
     fast syscall (getpid), slow syscall (uname/write), fork (clone),
     CLONE_THREAD (clone with child stack), and rt_sigreturn from BRK site.
  3. Guest self-registered SIGSEGV & SIGTRAP compatibility:
     null deref (SEGV_MAPERR), guard page (SEGV_ACCERR), write to READY RX lazy
     text (must forward to guest, never infinite-loop), guest brk #1 and
     raise(SIGTRAP), and unhandled SIGSEGV termination (-11).
  4. 16-thread concurrent chunk fault + concurrent fork stress.
"""
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lib  # noqa: E402

PROBE_C = r'''
#include <stdint.h>
#include <stddef.h>
#include <asm/unistd.h>

static inline long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
{
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    register long x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}

static void die(const char *msg, int code)
{
    size_t n = 0;
    while (msg[n]) n++;
    sys6(__NR_write, 2, (long)msg, (long)n, 0, 0, 0);
    sys6(__NR_exit_group, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static void ok_msg(const char *msg)
{
    size_t n = 0;
    while (msg[n]) n++;
    sys6(__NR_write, 1, (long)msg, (long)n, 0, 0, 0);
}

/* Pad .text beyond 4 MiB so loader marks this binary's RX PT_LOAD as lazy. */
__asm__(
    ".section .text.lazy_pad, \"ax\", @progbits\n"
    ".balign 4096\n"
    ".global lazy_far_lit\n"
    ".global lazy_far_fn\n"
    ".global lazy_mprot_target\n"
    ".global lazy_stress_base\n"
    ".space 1024 * 1024\n"
    "lazy_far_lit:\n"
    "    .quad 0x1122334455667788\n"
    ".balign 4096\n"
    ".space 1024 * 1024\n"
    "lazy_mprot_target:\n"
    "    .word 0xdeadbeef\n"
    ".balign 4096\n"
    ".space 1024 * 1024\n"
    "lazy_stress_base:\n"
    /* 16 chunks (2 MiB) of trivial functions returning their index + 100. */
    ".rept 16\n"
    "    add x0, x0, #100\n"
    "    ret\n"
    "    .space 131072 - 8\n"
    ".endr\n"
    ".balign 4096\n"
    "lazy_far_fn:\n"
    "    add x0, x0, #42\n"
    "    ret\n"
    ".previous\n"
);

extern const uint64_t lazy_far_lit;
extern uint64_t lazy_far_fn(uint64_t x);
extern uint32_t lazy_mprot_target;
extern unsigned char lazy_stress_base[];

struct k_sigaction {
    void (*handler)(int, void *, void *);
    unsigned long flags;
    void (*restorer)(void);
    unsigned long mask;
};

static volatile int g_segv_hits;
static volatile uint64_t g_segv_last_addr;
static volatile int g_segv_last_code;
static volatile int g_trap_hits;
static volatile int g_usr1_hits;

static void segv_handler(int sig, void *info, void *uctx)
{
    (void)sig;
    int code = *(const int *)((const char *)info + 8);
    uint64_t addr = *(const uint64_t *)((const char *)info + 16);
    g_segv_hits++;
    g_segv_last_code = code;
    g_segv_last_addr = addr;
    /* Advance PC by 4 to skip the faulting load/store instruction. */
    uint64_t *pc = (uint64_t *)((char *)uctx + 440);
    *pc += 4;
}

static void trap_handler(int sig, void *info, void *uctx)
{
    (void)sig;
    (void)info;
    g_trap_hits++;
    uint64_t *pc = (uint64_t *)((char *)uctx + 440);
    uint32_t insn = *(const uint32_t *)(uintptr_t)(*pc);
    /* Advance past guest `brk #1` (0xd4200020). Do not advance for raise(SIGTRAP). */
    if (insn == 0xd4200020u)
        *pc += 4;
}

static void usr1_handler(int sig, void *info, void *uctx)
{
    (void)sig; (void)info; (void)uctx;
    g_usr1_hits++;
}

static void install_sig(int sig, void (*fn)(int, void *, void *), void (*restorer)(void))
{
    struct k_sigaction sa;
    sa.handler = fn;
    sa.flags = 0x00000004ul /* SA_SIGINFO */ | (restorer ? 0x04000000ul /* SA_RESTORER */ : 0);
    sa.restorer = restorer;
    sa.mask = 0;
    if (sys6(__NR_rt_sigaction, sig, (long)&sa, 0, 8, 0, 0) < 0)
        die("rt_sigaction failed\n", 10);
}

/* Stress thread helper using raw clone(CLONE_THREAD). */
struct stress_arg {
    volatile uint32_t *go;
    volatile uint32_t *done;
    uint32_t idx;
    volatile uint32_t *ok_sum;
};

static long spawn_raw_thread(void *stack_top, void (*entry)(void *), void *arg)
{
    /* Put entry and arg on child stack so child pops them immediately after svc #0. */
    uint64_t *sp = (uint64_t *)((uintptr_t)stack_top & ~(uintptr_t)15ul);
    sp -= 2;
    sp[0] = (uint64_t)(uintptr_t)entry;
    sp[1] = (uint64_t)(uintptr_t)arg;
    unsigned long flags = 0x00000100ul /* CLONE_VM */ | 0x00000200ul /* CLONE_FS */ |
                          0x00000400ul /* CLONE_FILES */ | 0x00000800ul /* CLONE_SIGHAND */ |
                          0x00010000ul /* CLONE_THREAD */;
    register long x0 __asm__("x0") = (long)flags;
    register long x1 __asm__("x1") = (long)(uintptr_t)sp;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = 0;
    register long x8 __asm__("x8") = __NR_clone;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldp x9, x0, [sp], #16\n"
        "blr x9\n"
        "mov x0, #0\n"
        "mov x8, #93\n"
        "svc #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "x9", "x30", "memory");
    return x0;
}

static void stress_worker(void *p)
{
    struct stress_arg *a = (struct stress_arg *)p;
    while (!__atomic_load_n(a->go, __ATOMIC_ACQUIRE))
        __asm__ volatile("yield" ::: "memory");
    uint32_t sum = 0;
    for (uint32_t c = 0; c < 16; c++) {
        uint64_t (*fn)(uint64_t) = (uint64_t (*)(uint64_t))(lazy_stress_base + (size_t)c * 131072u);
        uint64_t r = fn(c + a->idx);
        if (r != c + a->idx + 100u)
            sys6(__NR_exit_group, 88, 0, 0, 0, 0, 0);
        sum += (uint32_t)r;
    }
    __atomic_fetch_add(a->ok_sum, sum, __ATOMIC_RELEASE);
    __atomic_fetch_add(a->done, 1, __ATOMIC_RELEASE);
}

/* Helper executed in child thread spawned from a BRK #0x5B00 clone site. */
static volatile uint32_t g_brk_thread_ran;
static void brk_thread_entry(void)
{
    __atomic_store_n(&g_brk_thread_ran, 0xCAFEu, __ATOMIC_RELEASE);
    sys6(__NR_exit, 0, 0, 0, 0, 0, 0);
}

/* Far literal-pool message in .text.efault (never read by user code before write/writev) */
__asm__(
    ".section .text.efault_pad, \"ax\", @progbits\n"
    ".space 512*1024\n"
    ".balign 4096\n"
    ".globl lazy_efault_msg1\n"
    "lazy_efault_msg1:\n"
    ".ascii \"EFAULT_W1\"\n"
    ".space 256*1024\n"
    ".balign 4096\n"
    ".globl lazy_efault_msg2\n"
    "lazy_efault_msg2:\n"
    ".ascii \"EFAULT_W2\"\n"
    ".previous\n"
);
extern const char lazy_efault_msg1[];
extern const char lazy_efault_msg2[];

static int streq(const char *a, const char *b)
{
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}

void _start_c(long *sp)
{
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    const char *mode = (argc > 1) ? argv[1] : "all";

    if (streq(mode, "crash")) {
        /* Unhandled SIGSEGV must terminate by signal 11 even with lazy exec active. */
        volatile uint64_t *p = (volatile uint64_t *)0x1000;
        (void)*p;
        die("did not crash\n", 99);
    }

    /* 1. Lazy ELF execution + literal-pool data read + mprotect(RW) materialization */
    if (lazy_far_fn(7) != 49)
        die("lazy_far_fn mismatch\n", 11);
    if (lazy_far_lit != 0x1122334455667788ULL)
        die("lazy_far_lit mismatch\n", 12);

    uintptr_t mp_pg = (uintptr_t)&lazy_mprot_target & ~(uintptr_t)4095ul;
    if (sys6(__NR_mprotect, (long)mp_pg, 4096, 3 /* RW */, 0, 0, 0) < 0)
        die("mprotect(RW) on lazy seg failed\n", 13);
    if (lazy_mprot_target != 0xdeadbeefu)
        die("mprotect(RW) did not materialize lazy chunk\n", 14);
    lazy_mprot_target = 0xcafebabeu;
    if (sys6(__NR_mprotect, (long)mp_pg, 4096, 5 /* RX */, 0, 0, 0) < 0)
        die("mprotect(RX) restore failed\n", 15);
    if (lazy_mprot_target != 0xcafebabeu)
        die("mprotect(RX) lost value\n", 16);

    /* 1b. Direct kernel syscall (write / writev) reading unfaulted PROT_NONE
     * literal-pool pages inside RX lazy seg MUST recover from -EFAULT, while
     * genuine invalid addresses MUST still return -EFAULT without crashing. */
    {
        int pfd[2] = {-1, -1};
        if (sys6(__NR_pipe2, (long)pfd, 0, 0, 0, 0, 0) < 0)
            die("pipe2 failed\n", 17);
        long w1 = sys6(__NR_write, pfd[1], (long)lazy_efault_msg1, 9, 0, 0, 0);
        if (w1 != 9)
            die("write(unfaulted lazy literal) returned EFAULT\n", 18);
        struct { uint64_t base; uint64_t len; } iov = { (uint64_t)(uintptr_t)lazy_efault_msg2, 9 };
        long w2 = sys6(__NR_writev, pfd[1], (long)&iov, 1, 0, 0, 0);
        if (w2 != 9)
            die("writev(unfaulted lazy literal) returned EFAULT\n", 19);
        char rbuf[32];
        long rn = sys6(__NR_read, pfd[0], (long)rbuf, 18, 0, 0, 0);
        if (rn != 18 || rbuf[0] != 'E' || rbuf[8] != '1' || rbuf[17] != '2')
            die("efault recovery payload mismatch\n", 19);
        long bad1 = sys6(__NR_write, pfd[1], 0xdeadbeefL, 8, 0, 0, 0);
        long bad2 = sys6(__NR_writev, pfd[1], 0xdeadbeefL, 1, 0, 0, 0);
        sys6(__NR_close, pfd[0], 0, 0, 0, 0, 0);
        sys6(__NR_close, pfd[1], 0, 0, 0, 0, 0);
        if (bad1 != -14 || bad2 != -14)
            die("genuine invalid pointer did not return EFAULT\n", 19);
    }
    ok_msg("LAZY_ELF_OK\n");

    /* 2. Guest self-registered SIGSEGV + SIGTRAP compatibility */
    install_sig(11 /* SIGSEGV */, segv_handler, NULL);
    install_sig(5 /* SIGTRAP */, trap_handler, NULL);

    /* 2a. Null deref (SEGV_MAPERR) */
    g_segv_hits = 0;
    volatile uint32_t *nullp = (volatile uint32_t *)0x40;
    uint32_t tmp_v;
    __asm__ volatile("ldr %w0, [%1]" : "=r"(tmp_v) : "r"(nullp) : "memory");
    if (g_segv_hits != 1 || g_segv_last_addr != 0x40)
        die("null deref SIGSEGV not forwarded\n", 20);

    /* 2b. Guard page (PROT_NONE outside lazy seg, SEGV_ACCERR) */
    long gp = sys6(__NR_mmap, 0, 4096, 0 /* PROT_NONE */, 0x22 /* PRIVATE|ANON */, -1, 0);
    if (gp < 0 && gp > -4096)
        die("mmap guard page failed\n", 21);
    g_segv_hits = 0;
    __asm__ volatile("ldr %w0, [%1]" : "=r"(tmp_v) : "r"(gp) : "memory");
    if (g_segv_hits != 1 || g_segv_last_addr != (uint64_t)gp || g_segv_last_code != 2)
        die("guard page SIGSEGV not forwarded\n", 22);
    sys6(__NR_munmap, gp, 4096, 0, 0, 0, 0);

    /* 2c. Write to READY RX lazy .text page (MUST forward to guest, NOT loop!) */
    g_segv_hits = 0;
    volatile uint32_t *rx_ptr = (volatile uint32_t *)&lazy_mprot_target;
    __asm__ volatile("str wzr, [%0]" : : "r"(rx_ptr) : "memory");
    if (g_segv_hits != 1 || g_segv_last_addr != (uint64_t)(uintptr_t)rx_ptr)
        die("write-to-RX lazy SIGSEGV not forwarded\n", 23);

    /* 2d. Guest brk #1 and raise(SIGTRAP) */
    g_trap_hits = 0;
    __asm__ volatile("brk #1" ::: "memory");
    if (g_trap_hits != 1)
        die("guest brk #1 not forwarded\n", 24);
    long pid = sys6(__NR_getpid, 0, 0, 0, 0, 0, 0);
    sys6(__NR_tgkill, pid, pid, 5 /* SIGTRAP */, 0, 0, 0);
    if (g_trap_hits != 2)
        die("raise(SIGTRAP) not forwarded\n", 25);
    ok_msg("GUEST_SIGNALS_OK\n");

    /* 3. Out-of-range (>256 MiB) mmap(PROT_READ|PROT_EXEC, MAP_PRIVATE, fd) -> BRK #0x5B00 */
    if (argc > 2) {
        const char *big_path = argv[2];
        long bfd = sys6(__NR_openat, -100, (long)big_path, 0 /* O_RDONLY */, 0, 0, 0);
        if (bfd < 0)
            die("open big sparse file failed\n", 30);
        const size_t BIG_SZ = 280ul * 1024ul * 1024ul;
        const size_t MID_OFF = 140ul * 1024ul * 1024ul;
        long map = sys6(__NR_mmap, 0, (long)BIG_SZ, 5 /* PROT_READ|PROT_EXEC */,
                        2 /* MAP_PRIVATE */, bfd, 0);
        sys6(__NR_close, bfd, 0, 0, 0, 0, 0);
        if (map < 0 && map > -4096)
            die("mmap 280 MiB RX failed\n", 31);

        /* Offsets inside MID_OFF chunk:
         * +0x00: generic syscall stub: mov x8, x0; mov x0, x1; mov x1, x2; mov x2, x3; svc #0; ret
         * +0x40: rt_sigreturn restorer: mov x8, #139; svc #0
         * +0x80: clone-thread helper:
         *        svc #0 (x8=__NR_clone, x0=flags, x1=child_sp, x2..x4=0)
         *        cbnz x0, +16 (ret)
         *        ldr x9, [sp]
         *        br x9
         *        ret
         */
        typedef long (*brk_sys_fn)(long nr, long a0, long a1, long a2);
        brk_sys_fn brk_sys = (brk_sys_fn)(uintptr_t)(map + MID_OFF);
        void (*brk_restorer)(void) = (void (*)(void))(uintptr_t)(map + MID_OFF + 0x40);
        typedef long (*brk_clone_fn)(unsigned long flags, void *child_sp, long ptid, long tls, long ctid);
        brk_clone_fn brk_clone = (brk_clone_fn)(uintptr_t)(map + MID_OFF + 0x80);

        /* 3a. Fast syscall via BRK #0x5B00 (getpid) */
        int trap_before = g_trap_hits;
        long bpid = brk_sys(__NR_getpid, 0, 0, 0);
        if (bpid != pid)
            die("BRK getpid mismatch\n", 32);
        if (g_trap_hits != trap_before)
            die("BRK leaked SIGTRAP to guest handler\n", 33);

        /* 3b. Slow syscall via BRK #0x5B00 (uname) */
        char ubuf[512];
        for (int i = 0; i < 512; i++) ubuf[i] = 0;
        if (brk_sys(__NR_uname, (long)ubuf, 0, 0) != 0 || ubuf[0] == 0)
            die("BRK uname failed\n", 34);

        /* 3c. fork() via BRK #0x5B00 */
        long cpid = brk_sys(__NR_clone, 17 /* SIGCHLD */, 0, 0);
        if (cpid < 0)
            die("BRK fork failed\n", 35);
        if (cpid == 0) {
            /* Child runs through BRK getpid then exits 42. */
            long myp = brk_sys(__NR_getpid, 0, 0, 0);
            if (myp <= 0 || myp == pid)
                sys6(__NR_exit_group, 77, 0, 0, 0, 0, 0);
            brk_sys(__NR_exit_group, 42, 0, 0);
        }
        int status = 0;
        if (sys6(__NR_wait4, cpid, (long)&status, 0, 0, 0, 0) != cpid ||
            ((status >> 8) & 0xff) != 42)
            die("BRK fork wait4 failed\n", 36);

        /* 3d. CLONE_THREAD via BRK #0x5B00 */
        long tstk = sys6(__NR_mmap, 0, 65536, 3 /* RW */, 0x22, -1, 0);
        if (tstk < 0 && tstk > -4096)
            die("mmap thread stack failed\n", 37);
        uint64_t *tsp = (uint64_t *)(uintptr_t)(tstk + 65536 - 16);
        tsp[0] = (uint64_t)(uintptr_t)brk_thread_entry;
        tsp[1] = 0;
        g_brk_thread_ran = 0;
        unsigned long tflags = 0x100ul | 0x200ul | 0x400ul | 0x800ul | 0x10000ul;
        long tid = brk_clone(tflags, tsp, 0, 0, 0);
        if (tid <= 0)
            die("BRK CLONE_THREAD failed\n", 38);
        for (int spin = 0; spin < 5000000; spin++) {
            if (__atomic_load_n(&g_brk_thread_ran, __ATOMIC_ACQUIRE) == 0xCAFEu)
                break;
            sys6(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
        }
        if (__atomic_load_n(&g_brk_thread_ran, __ATOMIC_ACQUIRE) != 0xCAFEu)
            die("BRK CLONE_THREAD did not run\n", 39);
        sys6(__NR_munmap, tstk, 65536, 0, 0, 0, 0);

        /* 3e. rt_sigreturn via BRK #0x5B00 */
        g_usr1_hits = 0;
        install_sig(10 /* SIGUSR1 */, usr1_handler, brk_restorer);
        sys6(__NR_tgkill, pid, pid, 10 /* SIGUSR1 */, 0, 0, 0);
        if (g_usr1_hits != 1)
            die("BRK rt_sigreturn failed\n", 40);

        /* 3f. munmap cleans up lazy segment & BRK sites */
        if (sys6(__NR_munmap, map, (long)BIG_SZ, 0, 0, 0, 0) != 0)
            die("munmap 280 MiB failed\n", 41);
        ok_msg("BRK_HYBRID_OK\n");
    }

    /* 4. 16-thread concurrent chunk fault stress + fork */
    volatile uint32_t go = 0, done = 0, ok_sum = 0;
    struct stress_arg sargs[16];
    long stacks[16];
    for (uint32_t i = 0; i < 16; i++) {
        stacks[i] = sys6(__NR_mmap, 0, 65536, 3, 0x22, -1, 0);
        if (stacks[i] < 0 && stacks[i] > -4096)
            die("stress stack mmap failed\n", 50);
        sargs[i].go = &go;
        sargs[i].done = &done;
        sargs[i].idx = i;
        sargs[i].ok_sum = &ok_sum;
        if (spawn_raw_thread((void *)(uintptr_t)(stacks[i] + 65536), stress_worker, &sargs[i]) <= 0)
            die("stress spawn failed\n", 51);
    }
    __atomic_store_n(&go, 1, __ATOMIC_RELEASE);
    /* Concurrent fork while 16 threads are faulting 16 chunks. */
    long fpid = sys6(__NR_clone, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
    if (fpid == 0) {
        /* Child also calls into lazy_stress_base after fork (tests lazy_exec_post_fork). */
        uint64_t (*fn)(uint64_t) = (uint64_t (*)(uint64_t))(lazy_stress_base + 15 * 131072u);
        sys6(__NR_exit_group, fn(5) == 105 ? 0 : 71, 0, 0, 0, 0, 0);
    }
    int fstat = 0;
    if (fpid < 0 || sys6(__NR_wait4, fpid, (long)&fstat, 0, 0, 0, 0) != fpid || fstat != 0)
        die("concurrent fork failed\n", 52);

    while (__atomic_load_n(&done, __ATOMIC_ACQUIRE) < 16)
        sys6(__NR_sched_yield, 0, 0, 0, 0, 0, 0);

    uint32_t expected = 0;
    for (uint32_t i = 0; i < 16; i++) {
        for (uint32_t c = 0; c < 16; c++)
            expected += c + i + 100u;
        sys6(__NR_munmap, stacks[i], 65536, 0, 0, 0, 0);
    }
    if (ok_sum != expected)
        die("stress sum mismatch\n", 53);
    ok_msg("CONCURRENT_STRESS_OK\n");

    sys6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "    mov x0, sp\n"
    "    bl _start_c\n"
    "    mov x0, #0\n"
    "    mov x8, #94\n"
    "    svc #0\n"
);
'''


def make_sparse_280m_code(path: Path):
    """Create a 280 MiB sparse file with AArch64 svc #0 stubs at offset 140 MiB."""
    BIG_SZ = 280 * 1024 * 1024
    MID_OFF = 140 * 1024 * 1024
    # +0x00: generic syscall stub:
    #   mov x8, x0 (aa0003e8)
    #   mov x0, x1 (aa0103e0)
    #   mov x1, x2 (aa0203e1)
    #   mov x2, x3 (aa0303e2)
    #   mov x3, #0 (d2800003)
    #   mov x4, #0 (d2800004)
    #   mov x5, #0 (d2800005)
    #   svc #0     (d4000001)
    #   ret        (d65f03c0)
    stub_sys = [
        0xaa0003e8, 0xaa0103e0, 0xaa0203e1, 0xaa0303e2,
        0xd2800003, 0xd2800004, 0xd2800005, 0xd4000001, 0xd65f03c0,
    ]
    # +0x40: rt_sigreturn restorer:
    #   mov x8, #139 (d2801168)
    #   svc #0       (d4000001)
    stub_sigret = [0xd2801168, 0xd4000001]
    # +0x80: clone-thread helper (x0=flags, x1=child_sp, x2=ptid, x3=tls, x4=ctid):
    #   mov x8, #220 (d2801b88)
    #   svc #0       (d4000001)
    #   cbnz x0, +12 (b5000060)  -> jumps to ret (+3 insns)
    #   ldr x9, [sp] (f94003e9)
    #   br x9        (d61f0120)
    #   ret          (d65f03c0)
    stub_clone = [
        0xd2801b88, 0xd4000001, 0xb5000060, 0xf94003e9, 0xd61f0120, 0xd65f03c0,
    ]
    with open(path, 'wb') as f:
        f.truncate(BIG_SZ)
        f.seek(MID_OFF + 0x00)
        f.write(struct.pack(f'<{len(stub_sys)}I', *stub_sys))
        f.seek(MID_OFF + 0x40)
        f.write(struct.pack(f'<{len(stub_sigret)}I', *stub_sigret))
        f.seek(MID_OFF + 0x80)
        f.write(struct.pack(f'<{len(stub_clone)}I', *stub_clone))


def main():
    loader = lib.loader()
    with tempfile.TemporaryDirectory(prefix='lazy-brk-', dir=lib.BUILD) as tmp:
        tmp_p = Path(tmp)
        src = tmp_p / 'probe.c'
        exe = tmp_p / 'probe'
        big = tmp_p / 'big_280m.bin'
        prof_prefix = tmp_p / 'prof.out'
        src.write_text(PROBE_C)
        subprocess.run([*lib.PROBE, str(src), '-o', str(exe)], check=True)
        make_sparse_280m_code(big)

        # 1. Full Stage 2 run with profiler enabled (NO --seccomp-backstop!).
        env = os.environ.copy()
        env['SVBOX_PROF_PATH'] = str(prof_prefix)
        p = subprocess.run([str(loader), '--', str(exe), 'all', str(big)],
                           env=env, capture_output=True, text=True, timeout=60)
        assert p.returncode == 0, f'probe failed rc={p.returncode}\nout={p.stdout}\nerr={p.stderr}'
        for marker in ('LAZY_ELF_OK', 'GUEST_SIGNALS_OK', 'BRK_HYBRID_OK', 'CONCURRENT_STRESS_OK'):
            assert marker in p.stdout, f'missing {marker} in {p.stdout!r}'

        prof_files = list(tmp_p.glob('prof.out.*'))
        assert prof_files, 'no profiler output file created'
        # Find parent's profiler report (largest or containing brk=).
        prof_texts = [f.read_text() for f in prof_files]
        parent_prof = max(prof_texts, key=lambda t: ('brk=' in t, len(t)))
        m_brk = re.search(r'\bbrk=(\d+)', parent_prof)
        m_lazy = re.search(r'LAZY_EXEC chunks=(\d+) bytes=(\d+)', parent_prof)
        m_ss = re.search(r'\bsigsys=(\d+)', parent_prof)
        assert m_brk and int(m_brk.group(1)) >= 4, f'expected brk>=4 in:\n{parent_prof}'
        assert m_lazy and int(m_lazy.group(1)) >= 4, f'expected lazy chunks>=4 in:\n{parent_prof}'
        assert m_ss and int(m_ss.group(1)) == 0, f'expected sigsys=0 in:\n{parent_prof}'

        # 2. Unhandled SIGSEGV must still die with signal 11.
        env2 = os.environ.copy()
        env2.pop('SVBOX_PROF_PATH', None)
        p2 = subprocess.run([str(loader), '--', str(exe), 'crash'],
                            env=env2, capture_output=True, text=True, timeout=30)
        assert p2.returncode == -11, f'expected -11, got {p2.returncode} err={p2.stderr}'

        # 3. SVBOX_LAZY_EXEC=0 disables lazy exec cleanly.
        env3 = os.environ.copy()
        env3['SVBOX_LAZY_EXEC'] = '0'
        env3['SVBOX_PROF_PATH'] = str(tmp_p / 'nolazy.out')
        p3 = subprocess.run([str(loader), '--', str(exe), 'all', str(big)],
                            env=env3, capture_output=True, text=True, timeout=60)
        assert p3.returncode == 0, f'nolazy failed rc={p3.returncode}\nout={p3.stdout}\nerr={p3.stderr}'
        nl_texts = [f.read_text() for f in tmp_p.glob('nolazy.out.*')]
        assert any('LAZY_EXEC chunks=0 ' in t for t in nl_texts), f'expected 0 lazy chunks:\n{nl_texts}'

        print(f'PASS: Stage 2 lazy exec + BRK #0x5B00 hybrid + guest signals + 16-thread stress '
              f'(chunks={m_lazy.group(1)}, brk={m_brk.group(1)}, sigsys=0)')


if __name__ == '__main__':
    main()
