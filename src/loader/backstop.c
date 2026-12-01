/* SPDX-License-Identifier: MIT */
#include <asm/unistd.h>
#include <ucontext.h>
#include "loader.h"
#include "elf_abi.h"

/* --seccomp-backstop: a seccomp filter traps every syscall that does not
 * come from the loader image or the payload (both at fixed addresses, so
 * the filter, which survives exec, stays valid in every descendant). The
 * SIGSYS handler forwards the trapped call into the payload exactly as a
 * stub would, so unhooked svc (JIT code, unreachable sites, the vDSO
 * fallback) still gets guest semantics. rt_sigreturn, exit, exit_group,
 * restart_syscall and clone are allowed by number: they take no paths and
 * clone cannot run inside a signal handler. */
static unsigned long g_payload_entry;
static int g_trap_host_sigsys;
extern char __ehdr_start[], _end[];

static long backstop_call(unsigned long entry, const unsigned long *r)
{
	register long x0 __asm__("x0") = (long)r[0];
	register long x1 __asm__("x1") = (long)r[1], x2 __asm__("x2") = (long)r[2];
	register long x3 __asm__("x3") = (long)r[3], x4 __asm__("x4") = (long)r[4];
	register long x5 __asm__("x5") = (long)r[5];
	register long x8 __asm__("x8") = (long)(unsigned)r[8]; /* The kernel's int. */
	register unsigned long x17 __asm__("x17") = entry;
	/* The payload entry restores every register except x0 (and the x16,
	 * x17 and x30 a stub saves itself). */
	__asm__ volatile("blr x17"
			 : "+r"(x0), "+r"(x8), "+r"(x17)
			 : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
			 : "x16", "x30", "memory", "cc");
	return x0;
}

static void forward_guest_sigsys(int sig, siginfo_t *si, void *ucontext)
{
	struct {
		unsigned long handler;
		unsigned long flags;
		unsigned long restorer;
		unsigned long mask;
	} gact = {0, 0, 0, 0};
	unsigned long qregs[9] = {31 /* SIGSYS */, 0, (unsigned long)&gact, 8, 0, 0, 0, 0, __NR_rt_sigaction};
	if (g_payload_entry && backstop_call(g_payload_entry, qregs) == 0) {
		if (gact.handler == 1ul /* SIG_IGN */)
			return;
		if (gact.handler > 1ul) {
			if (gact.flags & 0x80000000ul /* SA_RESETHAND */) {
				struct {
					unsigned long handler, flags, restorer, mask;
				} dfl = {0, 0, 0, 0};
				unsigned long rregs[9] = {31, (unsigned long)&dfl, 0, 8, 0, 0, 0, 0, __NR_rt_sigaction};
				backstop_call(g_payload_entry, rregs);
			}
			if (gact.flags & 0x00000004ul /* SA_SIGINFO */)
				((void (*)(int, siginfo_t *, void *))gact.handler)(sig, si, ucontext);
			else
				((void (*)(int))gact.handler)(sig);
			return;
		}
	}
	die_of_signal(sig);
}

static void loader_sigsys_handler(int sig, siginfo_t *si, void *ucontext)
{
	ucontext_t *uc = (ucontext_t *)ucontext;
	/* Our TRAP action's data comes in si_errno: the host sandbox's own
	 * filter traps some calls too. Non-SYS_SECCOMP SIGSYS (e.g. raised by
	 * the guest via kill/tgkill) is forwarded to the guest's SIGSYS action. */
	if (!si || si->si_code != 1 /* SYS_SECCOMP */ || !uc) {
		forward_guest_sigsys(sig, si, ucontext);
		return;
	}
	unsigned long *regs = (unsigned long *)uc->uc_mcontext.regs;
	if (si->si_errno == BACKSTOP_TRAP_DATA) {
		unsigned long nr = (unsigned)regs[8];
		/* In userspace-exec mode, non-thread CLONE_VFORK is trapped so
		 * the child gets its own COW address space instead of sharing
		 * mm_struct with the parent across a userspace self-re-exec. */
		if (nr == __NR_clone && (regs[0] & 0x4000ul /* CLONE_VFORK */) &&
		    !(regs[0] & 0x10000ul /* CLONE_THREAD */)) {
			unsigned long orig_stack = regs[1];
			unsigned long new_flags = regs[0] & ~(0x100ul /* CLONE_VM */ | 0x4000ul /* CLONE_VFORK */);
			long ret = z_syscall(__NR_clone, (long)new_flags, 0,
					     (long)regs[2], (long)regs[3], (long)regs[4], 0);
			regs[0] = (unsigned long)ret;
			if (ret == 0 && orig_stack != 0)
				uc->uc_mcontext.sp = orig_stack;
			return;
		}
		long ret = backstop_call(g_payload_entry, regs);
		regs[0] = (unsigned long)ret;
		/* rt_sigreturn restores current->blocked from uc->uc_sigmask,
		 * which would otherwise undo any rt_sigprocmask executed here. */
		if (nr == __NR_rt_sigprocmask && ret == 0 && regs[1] != 0) {
			unsigned long cur_mask = 0;
			if (z_syscall(__NR_rt_sigprocmask, 0, 0, (long)&cur_mask, 8) == 0) {
				cur_mask &= ~(1ul << (31 - 1)); /* keep SIGSYS unblocked */
				*(unsigned long *)&uc->uc_sigmask = cur_mask;
			}
		}
		return;
	}
	/* Forward guest-installed SECCOMP_RET_TRAP to the guest's SIGSYS action:
	 * - Nonzero si_errno (!= BACKSTOP_TRAP_DATA) always comes from a guest
	 *   seccomp filter (host sandboxes use trap data 0).
	 * - Zero si_errno is forwarded only when this process installed a guest
	 *   filter returning SECCOMP_RET_TRAP | 0 (and not while reentering
	 *   svbox internals, where backstop_call returns < 0). */
	int is_guest_trap = (si->si_errno != 0);
	if (!is_guest_trap && g_payload_entry) {
		unsigned long qregs[9] = {SVBOX_PR_GET_GUEST_SECCOMP_TRAPS, 0, 0, 0, 0, 0, 0, 0, __NR_prctl};
		long tflags = backstop_call(g_payload_entry, qregs);
		if (tflags > 0 && (tflags & 1L))
			is_guest_trap = 1;
	}
	if (is_guest_trap) {
		forward_guest_sigsys(sig, si, ucontext);
		return;
	}
	if (g_trap_host_sigsys) {
		regs[0] = (unsigned long)-38L; /* -ENOSYS */
		return;
	}
	die_of_signal(sig);
}

static int backstop_filter(int fast_io, int userspace_exec)
{
	unsigned long ranges[2][2] = {{(unsigned long)__ehdr_start, (unsigned long)_end},
				      {g_payload_lo, g_payload_hi}};
	struct { unsigned short code; unsigned char jt, jf; unsigned int k; } f[220];
	int n = 0;
#define BPF(c, t, e, v) (f[n++] = (typeof(f[0])){(c), (t), (e), (v)})
	/* seccomp_data: nr at 0, arch at 4, instruction_pointer at 8.
	 * Fast-path pure passthrough syscalls directly in BPF so unpatched
	 * libraries avoid SIGSYS trap overhead on hot sync/time/poll/I/O paths,
	 * and return -ENOSYS directly for rseq/clone3 so libc falls back cleanly. */
	BPF(0x20, 0, 0, 0); /* ld nr */
	static const unsigned enosys_nrs[] = {
		293, /* rseq */
		435, /* clone3 */
	};
	int enosys_start = n;
	for (unsigned i = 0; i < sizeof(enosys_nrs) / sizeof(enosys_nrs[0]); i++)
		BPF(0x15, 0, 0, enosys_nrs[i]); /* jeq -> enosys (patched below) */
	int enosys_end = n;

	static const unsigned allowed[] = {
		139, /* rt_sigreturn */
		93,  /* exit */
		94,  /* exit_group */
		128, /* restart_syscall */
		220, /* clone */
		98,  /* futex */
		101, /* nanosleep */
		113, /* clock_gettime */
		114, /* clock_getres */
		115, /* clock_nanosleep */
		120, /* sched_getparam */
		121, /* sched_getscheduler */
		124, /* sched_yield */
		130, /* tkill */
		131, /* tgkill */
		132, /* sigaltstack */
		133, /* rt_sigsuspend */
		136, /* rt_sigpending */
		137, /* rt_sigtimedwait */
		140, /* setpriority */
		141, /* getpriority */
		165, /* getrusage */
		169, /* gettimeofday */
		172, /* getpid */
		173, /* getppid */
		178, /* gettid */
		21,  /* epoll_ctl */
		22,  /* epoll_pwait */
		72,  /* pselect6 */
		73,  /* ppoll */
		95,  /* waitid */
		214, /* brk */
		260, /* wait4 */
		278, /* getrandom */
	};
	static const unsigned io_allowed[] = {
		62,  /* lseek */
		63,  /* read */
		64,  /* write */
		65,  /* readv */
		66,  /* writev */
		67,  /* pread64 */
		68,  /* pwrite64 */
	};
	int allow_start = n;
	for (unsigned i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
		if (userspace_exec && allowed[i] == 220 /* clone */)
			continue;
		BPF(0x15, 0, 0, allowed[i]); /* jeq -> allow (patched below) */
	}
	if (fast_io) {
		for (unsigned i = 0; i < sizeof(io_allowed) / sizeof(io_allowed[0]); i++)
			BPF(0x15, 0, 0, io_allowed[i]); /* jeq -> allow (patched below) */
	}
	int allow_end = n;

	/* Stackless thread-exit teardown (e.g. Tango/compat32 re-parking a thread's
	 * own stack via mmap(addr, len, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS|
	 * MAP_FIXED|MAP_NORESERVE, -1, 0) immediately before exit(2)) cannot trap
	 * via SIGSYS onto the stack being unmapped. In non-isolated mode, allow
	 * that exact PROT_NONE anonymous teardown when strictly outside the
	 * 0x3e00000000..0x3fffffffff loader/arena/payload window. */
	int mmap_exit_allow_idx = -1;
	if (fast_io) {
		BPF(0x15, 0, 14, 222);        /* jeq __NR_mmap, +0, skip 14 */
		BPF(0x20, 0, 0, 32);          /* ld args[2].lo (prot) */
		BPF(0x15, 0, 12, 0);          /* jeq PROT_NONE */
		BPF(0x20, 0, 0, 36);          /* ld args[2].hi */
		BPF(0x15, 0, 10, 0);          /* jeq 0 */
		BPF(0x20, 0, 0, 40);          /* ld args[3].lo (flags) */
		BPF(0x15, 0, 8, 0x4032u);     /* jeq MAP_PRIV|ANON|FIXED|NORESERVE */
		BPF(0x20, 0, 0, 44);          /* ld args[3].hi */
		BPF(0x15, 0, 6, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 48);          /* ld args[4].lo (fd) */
		BPF(0x15, 0, 4, 0xffffffffu); /* jeq -1 */
		BPF(0x20, 0, 0, 28);          /* ld args[1].hi (len < 4 GiB) */
		BPF(0x15, 0, 2, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 20);          /* ld args[0].hi (addr >> 32) */
		BPF(0x15, 0, 0, 0x3eu);       /* placeholder: patched below -> skip if 0x3e */
		int skip_3e = n - 1;
		BPF(0x15, 0, 0, 0x3fu);       /* placeholder: patched below -> skip if 0x3f */
		int skip_3f = n - 1;
		mmap_exit_allow_idx = n;
		BPF(0x05, 0, 0, 0);           /* jmp allow_idx (patched below) */
		/* Fix up jump offsets now that we know exact block end = n. */
		int after = n;
		f[skip_3e - 14].jf = (unsigned char)(after - (skip_3e - 14) - 1);
		f[skip_3e - 12].jf = (unsigned char)(after - (skip_3e - 12) - 1);
		f[skip_3e - 10].jf = (unsigned char)(after - (skip_3e - 10) - 1);
		f[skip_3e - 8].jf  = (unsigned char)(after - (skip_3e - 8) - 1);
		f[skip_3e - 6].jf  = (unsigned char)(after - (skip_3e - 6) - 1);
		f[skip_3e - 4].jf  = (unsigned char)(after - (skip_3e - 4) - 1);
		f[skip_3e - 2].jf  = (unsigned char)(after - (skip_3e - 2) - 1);
		f[skip_3e].jt      = (unsigned char)(after - skip_3e - 1);
		f[skip_3f].jt      = (unsigned char)(after - skip_3f - 1);
	}

	int mmap_anon_allow_idx = -1;
	if (fast_io) {
		/* Fast-path plain non-exec anonymous mmap(NULL, len < 256 MiB, !PROT_EXEC,
		 * MAP_PRIVATE|MAP_ANONYMOUS [| MAP_NORESERVE], -1, 0): cannot overlap
		 * protected ranges, never maps a file, never adds PROT_EXEC, and does not
		 * need the >=256 MiB high-VA arena hint. Eliminates SIGSYS traps on heap
		 * and JIT-staging allocations in unpatched (/data) code and backstop mode. */
		BPF(0x20, 0, 0, 0);           /* ld nr */
		int ma_nr = n;
		BPF(0x15, 0, 0, 222);         /* jeq __NR_mmap -> next, else after */
		BPF(0x20, 0, 0, 16);          /* ld args[0].lo (addr) */
		int ma_a0l = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 20);          /* ld args[0].hi */
		int ma_a0h = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 28);          /* ld args[1].hi (len) */
		int ma_a1h = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 24);          /* ld args[1].lo (len) */
		int ma_a1l = n;
		BPF(0x35, 0, 0, 0x10000000u); /* jge 256 MiB -> after */
		BPF(0x20, 0, 0, 36);          /* ld args[2].hi (prot) */
		int ma_a2h = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 32);          /* ld args[2].lo (prot) */
		int ma_a2l = n;
		BPF(0x45, 0, 0, 4u);          /* jset PROT_EXEC -> after */
		BPF(0x20, 0, 0, 44);          /* ld args[3].hi (flags) */
		int ma_a3h = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 40);          /* ld args[3].lo (flags) */
		BPF(0x15, 1, 0, 0x22u);       /* jeq MAP_PRIVATE|MAP_ANONYMOUS -> skip next */
		int ma_a3l2 = n;
		BPF(0x15, 0, 0, 0x4022u);     /* jeq MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE */
		BPF(0x20, 0, 0, 48);          /* ld args[4].lo (fd) */
		int ma_a4l = n;
		BPF(0x15, 0, 0, 0xffffffffu); /* jeq -1 */
		mmap_anon_allow_idx = n;
		BPF(0x05, 0, 0, 0);           /* jmp allow_idx */
		int ma_after = n;
		f[ma_nr].jf   = (unsigned char)(ma_after - ma_nr - 1);
		f[ma_a0l].jf  = (unsigned char)(ma_after - ma_a0l - 1);
		f[ma_a0h].jf  = (unsigned char)(ma_after - ma_a0h - 1);
		f[ma_a1h].jf  = (unsigned char)(ma_after - ma_a1h - 1);
		f[ma_a1l].jt  = (unsigned char)(ma_after - ma_a1l - 1);
		f[ma_a2h].jf  = (unsigned char)(ma_after - ma_a2h - 1);
		f[ma_a2l].jt  = (unsigned char)(ma_after - ma_a2l - 1);
		f[ma_a3h].jf  = (unsigned char)(ma_after - ma_a3h - 1);
		f[ma_a3l2].jf = (unsigned char)(ma_after - ma_a3l2 - 1);
		f[ma_a4l].jf  = (unsigned char)(ma_after - ma_a4l - 1);
	}

	int clone_allow_idx = -1;
	if (userspace_exec) {
		BPF(0x20, 0, 0, 0);        /* ld nr */
		BPF(0x15, 0, 4, 220);      /* jeq __NR_clone, +0, skip 4 */
		BPF(0x20, 0, 0, 16);       /* ld args[0].lo (clone flags) */
		BPF(0x45, 0, 1, 0x4000u);  /* jset CLONE_VFORK -> next, else allow */
		BPF(0x45, 0, 1, 0x10000u); /* jset CLONE_THREAD -> allow, else trap */
		clone_allow_idx = n;
		BPF(0x05, 0, 0, 0);        /* jmp allow_idx (patched below) */
	}

	for (int r = 0; r < 2; r++) {
		if ((ranges[r][0] >> 32) != ((ranges[r][1] - 1) >> 32))
			return -1; /* A range across a 4 GiB boundary: unsupported. */
		BPF(0x20, 0, 0, 12);                                /* ld ip high */
		BPF(0x15, 0, 4, (unsigned)(ranges[r][0] >> 32));    /* jeq hi */
		BPF(0x20, 0, 0, 8);                                 /* ld ip low */
		BPF(0x35, 0, 2, (unsigned)ranges[r][0]);            /* jge lo */
		BPF(0x35, 1, 0, (unsigned)ranges[r][1]);            /* jge hi -> next */
		BPF(0x06, 0, 0, 0x7fff0000u);                       /* ret ALLOW */
	}
	BPF(0x06, 0, 0, 0x00030000u | BACKSTOP_TRAP_DATA);          /* ret TRAP */
	int allow_idx = n;
	BPF(0x06, 0, 0, 0x7fff0000u);                               /* ret ALLOW */
	int enosys_idx = n;
	BPF(0x06, 0, 0, 0x00050000u | 38u);                         /* ret ERRNO(ENOSYS) */
	for (int i = enosys_start; i < enosys_end; i++)
		f[i].jt = (unsigned char)(enosys_idx - i - 1);
	for (int i = allow_start; i < allow_end; i++)
		f[i].jt = (unsigned char)(allow_idx - i - 1);
	if (mmap_exit_allow_idx >= 0)
		f[mmap_exit_allow_idx].k = (unsigned)(allow_idx - mmap_exit_allow_idx - 1);
	if (mmap_anon_allow_idx >= 0)
		f[mmap_anon_allow_idx].k = (unsigned)(allow_idx - mmap_anon_allow_idx - 1);
	if (clone_allow_idx >= 0)
		f[clone_allow_idx].k = (unsigned)(allow_idx - clone_allow_idx - 1);
#undef BPF
	struct { unsigned short len; void *filter; } prog = {(unsigned short)n, f};
	if (z_syscall(__NR_prctl, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0) < 0)
		return -1;
	return z_syscall(__NR_seccomp, 1 /* SECCOMP_SET_MODE_FILTER */, 0, &prog) < 0 ? -1 : 0;
}

/* The filter survives exec, so only the initial loader installs it; every
 * loader installs the handler. */
void backstop_install(unsigned long payload_entry, int with_filter,
		      int trap_host_sigsys, int fast_io, int userspace_exec)
{
	g_payload_entry = payload_entry;
	g_trap_host_sigsys = trap_host_sigsys;
	if (with_filter && g_payload_lo != PAYLOAD_FIXED_BASE)
		z_errx(1, "seccomp backstop: payload not at its fixed address");
	/* NODEFER + explicit SA_RESTORER: a guest handler run from here may
	 * itself trap, and rt_sigreturn runs from our loader's allowed range. */
	if (sigsys_install_handler(loader_sigsys_handler) < 0)
		z_errx(1, "seccomp backstop: cannot install SIGSYS handler");
	if (with_filter && backstop_filter(fast_io, userspace_exec) < 0)
		z_errx(1, "seccomp backstop: cannot install the filter");
}

