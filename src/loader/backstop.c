/* SPDX-License-Identifier: MIT */
#include <asm/unistd.h>
#include <ucontext.h>
#include "loader.h"
#include "elf_abi.h"
#include "prof.h"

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
static struct svbox_prof_state *g_backstop_prof;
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
		/* Handle trapped non-thread clone (CLONE_VFORK downgrade in userspace-exec
		 * mode, or fork() post-clone detachment when managed low-VA arena is active). */
		if (nr == __NR_clone && !(regs[0] & 0x10000ul /* CLONE_THREAD */)) {
			unsigned long orig_stack = regs[1];
			unsigned long new_flags = regs[0];
			if (new_flags & 0x4000ul /* CLONE_VFORK */)
				new_flags &= ~(0x100ul /* CLONE_VM */ | 0x4000ul /* CLONE_VFORK */);
			int sync_fds[2] = {-1, -1};
			int need_arena_sync = 0;
			if (!(new_flags & 0x100ul /* CLONE_VM */) && g_payload_entry) {
				unsigned long qregs[9] = {
					SVBOX_PR_POST_FORK_ARENA, (unsigned long)-1L, 0, 0, 0, 0, 0, 0, __NR_prctl
				};
				if (backstop_call(g_payload_entry, qregs) > 0 &&
				    z_syscall(__NR_pipe2, (long)sync_fds, 0x80000 /* O_CLOEXEC */, 0, 0, 0) == 0) {
					need_arena_sync = 1;
				}
			}
			long ret = z_syscall(__NR_clone, (long)new_flags, 0,
					     (long)regs[2], (long)regs[3], (long)regs[4], 0);
			regs[0] = (unsigned long)ret;
			if (ret == 0) {
				if (orig_stack != 0)
					uc->uc_mcontext.sp = orig_stack;
				if (need_arena_sync) {
					z_syscall(__NR_close, sync_fds[0], 0, 0, 0, 0, 0);
					unsigned long aregs[9] = {
						SVBOX_PR_POST_FORK_ARENA, new_flags, 0, 0, 0, 0, 0, 0, __NR_prctl
					};
					backstop_call(g_payload_entry, aregs);
					char done = '1';
					z_syscall(__NR_write, sync_fds[1], (long)&done, 1, 0, 0, 0);
					z_syscall(__NR_close, sync_fds[1], 0, 0, 0, 0, 0);
				}
			} else if (need_arena_sync) {
				z_syscall(__NR_close, sync_fds[1], 0, 0, 0, 0, 0);
				if (ret > 0) {
					char done = 0;
					z_syscall(__NR_read, sync_fds[0], (long)&done, 1, 0, 0, 0);
				}
				z_syscall(__NR_close, sync_fds[0], 0, 0, 0, 0, 0);
			}
			return;
		}
		uint64_t t0 = g_backstop_prof ? prof_cntvct() : 0;
		long ret = backstop_call(g_payload_entry, regs);
		if (g_backstop_prof) {
			uint32_t b = (nr < SVBOX_PROF_MAX_NR) ? (uint32_t)nr : SVBOX_PROF_MAX_NR;
			__atomic_fetch_add(&g_backstop_prof->sigsys_count[b], 1ULL, __ATOMIC_RELAXED);
			__atomic_fetch_add(&g_backstop_prof->sigsys_ticks[b], prof_cntvct() - t0, __ATOMIC_RELAXED);
		}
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

static int backstop_filter(int fast_io, int userspace_exec, int managed_arena)
{
	unsigned long ranges[2][2] = {{(unsigned long)__ehdr_start, (unsigned long)_end},
				      {g_payload_lo, g_payload_hi}};
	struct { unsigned short code; unsigned char jt, jf; unsigned int k; } f[300];
	int n = 0;
#define BPF(c, t, e, v) (f[n++] = (typeof(f[0])){(c), (t), (e), (v)})
	/* seccomp_data: nr at 0, arch at 4, instruction_pointer at 8,
	 * args[k].lo at 16+8*k, args[k].hi at 20+8*k (little-endian aarch64).
	 * Hotspot-ordered fast-paths minimize per-syscall BPF evaluation cost
	 * and eliminate SIGSYS traps on pure passthrough hot paths. */
	BPF(0x20, 0, 0, 0); /* ld nr */

	/* Tier 1: Top-frequency unconditional ALLOW (checked first). */
	static const unsigned hot_io[] = {
		63,  /* read */
		64,  /* write */
		67,  /* pread64 */
		68,  /* pwrite64 */
		65,  /* readv */
		66,  /* writev */
		62,  /* lseek */
	};
	static const unsigned hot_allowed[] = {
		98,  /* futex */
		113, /* clock_gettime */
		22,  /* epoll_pwait */
		21,  /* epoll_ctl */
		139, /* rt_sigreturn */
		172, /* getpid */
		178, /* gettid */
		124, /* sched_yield */
		101, /* nanosleep */
		115, /* clock_nanosleep */
		86,  /* timerfd_settime */
		283, /* membarrier */
		73,  /* ppoll */
		278, /* getrandom */
		441, /* epoll_pwait2 */
		72,  /* pselect6 */
	};
	int hot_start = n;
	if (fast_io) {
		for (unsigned i = 0; i < sizeof(hot_io) / sizeof(hot_io[0]); i++)
			BPF(0x15, 0, 0, hot_io[i]);
	}
	for (unsigned i = 0; i < sizeof(hot_allowed) / sizeof(hot_allowed[0]); i++)
		BPF(0x15, 0, 0, hot_allowed[i]);
	int hot_end = n;
	BPF(0x05, 0, 0, 1); /* skip inline ret ALLOW */
	int hot_allow_idx = n;
	BPF(0x06, 0, 0, 0x7fff0000u); /* ret ALLOW */
	for (int i = hot_start; i < hot_end; i++)
		f[i].jt = (unsigned char)(hot_allow_idx - i - 1);

	/* Tier 2: Hot conditional fast-paths (non-isolated mode only). */
	if (fast_io) {
		/* P0-1: sendto(206) / recvfrom(207) with addr == NULL (connected
		 * sockets: GPU command stream pipes, audio, TCP/TLS, seqpacket). */
		int sr_nr1 = n;
		BPF(0x15, 1, 0, 206);         /* jeq __NR_sendto -> check addr */
		int sr_nr2 = n;
		BPF(0x15, 0, 0, 207);         /* jeq __NR_recvfrom -> check addr */
		BPF(0x20, 0, 0, 48);          /* ld args[4].lo (addr) */
		int sr_a4l = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 52);          /* ld args[4].hi */
		int sr_a4h = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x06, 0, 0, 0x7fff0000u); /* ret ALLOW */
		int sr_after = n;
		(void)sr_nr1;
		f[sr_nr2].jf = (unsigned char)(sr_after - sr_nr2 - 1);
		f[sr_a4l].jf = (unsigned char)(sr_after - sr_a4l - 1);
		f[sr_a4h].jf = (unsigned char)(sr_after - sr_a4h - 1);

		/* P0-2a: mprotect(226) without PROT_EXEC and outside 0x3d..0x3f
		 * loader/arena/payload window (ART GC read-barrier, Scudo, Unity). */
		BPF(0x20, 0, 0, 0);           /* ld nr */
		int mp_nr = n;
		BPF(0x15, 0, 0, 226);         /* jeq __NR_mprotect */
		BPF(0x20, 0, 0, 36);          /* ld args[2].hi (prot) */
		int mp_a2h = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 32);          /* ld args[2].lo (prot) */
		int mp_a2l = n;
		BPF(0x45, 0, 0, 4u);          /* jset PROT_EXEC -> skip */
		BPF(0x20, 0, 0, 28);          /* ld args[1].hi (len < 4 GiB) */
		int mp_a1h = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 20);          /* ld args[0].hi (addr >> 32) */
		int mp_3d = n;
		BPF(0x15, 0, 0, 0x3du);       /* jeq 0x3d -> skip */
		int mp_3e = n;
		BPF(0x15, 0, 0, 0x3eu);       /* jeq 0x3e -> skip */
		int mp_3f = n;
		BPF(0x15, 0, 0, 0x3fu);       /* jeq 0x3f -> skip */
		BPF(0x06, 0, 0, 0x7fff0000u); /* ret ALLOW */
		int mp_after = n;
		f[mp_nr].jf  = (unsigned char)(mp_after - mp_nr - 1);
		f[mp_a2h].jf = (unsigned char)(mp_after - mp_a2h - 1);
		f[mp_a2l].jt = (unsigned char)(mp_after - mp_a2l - 1);
		f[mp_a1h].jf = (unsigned char)(mp_after - mp_a1h - 1);
		f[mp_3d].jt  = (unsigned char)(mp_after - mp_3d - 1);
		f[mp_3e].jt  = (unsigned char)(mp_after - mp_3e - 1);
		f[mp_3f].jt  = (unsigned char)(mp_after - mp_3f - 1);

		/* P0-2b: plain non-exec anonymous mmap(NULL, len < 256 MiB, !PROT_EXEC,
		 * MAP_PRIVATE|MAP_ANONYMOUS [| MAP_NORESERVE], -1, 0).
		 * Disabled when managed low-VA arena is active so anonymous mappings
		 * route through dispatch.c into the shared low-VA memfd window. */
		if (!managed_arena) {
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
			BPF(0x06, 0, 0, 0x7fff0000u); /* ret ALLOW */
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

		/* Stackless thread-exit teardown: mmap(addr, len, PROT_NONE,
		 * MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED|MAP_NORESERVE, -1, 0) outside
		 * the 0x3e..0x3f loader/arena/payload window. */
		BPF(0x20, 0, 0, 0);           /* ld nr */
		int me_nr = n;
		BPF(0x15, 0, 0, 222);         /* jeq __NR_mmap */
		BPF(0x20, 0, 0, 32);          /* ld args[2].lo (prot) */
		int me_a2l = n;
		BPF(0x15, 0, 0, 0);           /* jeq PROT_NONE */
		BPF(0x20, 0, 0, 36);          /* ld args[2].hi */
		int me_a2h = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 40);          /* ld args[3].lo (flags) */
		int me_a3l = n;
		BPF(0x15, 0, 0, 0x4032u);     /* jeq MAP_PRIV|ANON|FIXED|NORESERVE */
		BPF(0x20, 0, 0, 44);          /* ld args[3].hi */
		int me_a3h = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 48);          /* ld args[4].lo (fd) */
		int me_a4l = n;
		BPF(0x15, 0, 0, 0xffffffffu); /* jeq -1 */
		BPF(0x20, 0, 0, 28);          /* ld args[1].hi (len < 4 GiB) */
		int me_a1h = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 20);          /* ld args[0].hi (addr >> 32) */
		int me_3e = n;
		BPF(0x15, 0, 0, 0x3eu);       /* jeq 0x3e -> skip */
		int me_3f = n;
		BPF(0x15, 0, 0, 0x3fu);       /* jeq 0x3f -> skip */
		BPF(0x06, 0, 0, 0x7fff0000u); /* ret ALLOW */
		int me_after = n;
		f[me_nr].jf  = (unsigned char)(me_after - me_nr - 1);
		f[me_a2l].jf = (unsigned char)(me_after - me_a2l - 1);
		f[me_a2h].jf = (unsigned char)(me_after - me_a2h - 1);
		f[me_a3l].jf = (unsigned char)(me_after - me_a3l - 1);
		f[me_a3h].jf = (unsigned char)(me_after - me_a3h - 1);
		f[me_a4l].jf = (unsigned char)(me_after - me_a4l - 1);
		f[me_a1h].jf = (unsigned char)(me_after - me_a1h - 1);
		f[me_3e].jt  = (unsigned char)(me_after - me_3e - 1);
		f[me_3f].jt  = (unsigned char)(me_after - me_3f - 1);

		/* P0-2c: madvise(233) non-destructive advice (skip DONTNEED=4, FREE=8,
		 * REMOVE=9, DONTFORK=10, WIPEONFORK=18, DONTNEED_LOCKED=24). */
		BPF(0x20, 0, 0, 0);           /* ld nr */
		int md_nr = n;
		BPF(0x15, 0, 0, 233);         /* jeq __NR_madvise */
		BPF(0x20, 0, 0, 32);          /* ld args[2].lo (advice) */
		static const unsigned destructive_adv[] = { 4, 8, 9, 10, 18, 24 };
		int md_adv_start = n;
		for (unsigned i = 0; i < sizeof(destructive_adv) / sizeof(destructive_adv[0]); i++)
			BPF(0x15, 0, 0, destructive_adv[i]); /* jeq destructive -> skip */
		int md_adv_end = n;
		BPF(0x06, 0, 0, 0x7fff0000u); /* ret ALLOW */
		int md_after = n;
		f[md_nr].jf = (unsigned char)(md_after - md_nr - 1);
		for (int i = md_adv_start; i < md_adv_end; i++)
			f[i].jt = (unsigned char)(md_after - i - 1);

		/* P0-3a: fcntl(25) for fd-flag and POSIX/OFD file lock commands (SQLite
		 * transactions & F_GETFD/F_SETFD). Excludes F_DUPFD*, F_GETFL/F_SETFL,
		 * and F_SETOWN/F_SETSIG handled by vfd/net_stack/async_io. */
		BPF(0x20, 0, 0, 0);           /* ld nr */
		int fc_nr = n;
		BPF(0x15, 0, 0, 25);          /* jeq __NR_fcntl */
		BPF(0x20, 0, 0, 28);          /* ld args[1].hi (cmd) */
		int fc_a1h = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 24);          /* ld args[1].lo (cmd) */
		static const unsigned fcntl_allow[] = {
			1,  /* F_GETFD */
			2,  /* F_SETFD */
			5,  /* F_GETLK */
			6,  /* F_SETLK */
			7,  /* F_SETLKW */
			36, /* F_OFD_GETLK */
			37, /* F_OFD_SETLK */
			38, /* F_OFD_SETLKW */
		};
		int fc_start = n;
		for (unsigned i = 0; i < sizeof(fcntl_allow) / sizeof(fcntl_allow[0]); i++)
			BPF(0x15, 0, 0, fcntl_allow[i]);
		int fc_end = n;
		BPF(0x05, 0, 0, 1);           /* none matched -> skip ret ALLOW */
		int fc_allow = n;
		BPF(0x06, 0, 0, 0x7fff0000u); /* ret ALLOW */
		int fc_after = n;
		f[fc_nr].jf  = (unsigned char)(fc_after - fc_nr - 1);
		f[fc_a1h].jf = (unsigned char)(fc_after - fc_a1h - 1);
		for (int i = fc_start; i < fc_end; i++)
			f[i].jt = (unsigned char)(fc_allow - i - 1);

		/* P0-3b: mremap(216) when neither MREMAP_FIXED(2) nor MREMAP_DONTUNMAP(4)
		 * is set and old_addr is outside 0x3d..0x3f protected window. */
		BPF(0x20, 0, 0, 0);           /* ld nr */
		int mr_nr = n;
		BPF(0x15, 0, 0, 216);         /* jeq __NR_mremap */
		BPF(0x20, 0, 0, 44);          /* ld args[3].hi (flags) */
		int mr_a3h = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 40);          /* ld args[3].lo (flags) */
		int mr_a3l = n;
		BPF(0x45, 0, 0, 6u);          /* jset MREMAP_FIXED|MREMAP_DONTUNMAP -> skip */
		BPF(0x20, 0, 0, 28);          /* ld args[1].hi (old_len < 4 GiB) */
		int mr_a1h = n;
		BPF(0x15, 0, 0, 0);           /* jeq 0 */
		BPF(0x20, 0, 0, 20);          /* ld args[0].hi (old_addr >> 32) */
		int mr_3d = n;
		BPF(0x15, 0, 0, 0x3du);       /* jeq 0x3d -> skip */
		int mr_3e = n;
		BPF(0x15, 0, 0, 0x3eu);       /* jeq 0x3e -> skip */
		int mr_3f = n;
		BPF(0x15, 0, 0, 0x3fu);       /* jeq 0x3f -> skip */
		BPF(0x06, 0, 0, 0x7fff0000u); /* ret ALLOW */
		int mr_after = n;
		f[mr_nr].jf  = (unsigned char)(mr_after - mr_nr - 1);
		f[mr_a3h].jf = (unsigned char)(mr_after - mr_a3h - 1);
		f[mr_a3l].jt = (unsigned char)(mr_after - mr_a3l - 1);
		f[mr_a1h].jf = (unsigned char)(mr_after - mr_a1h - 1);
		f[mr_3d].jt  = (unsigned char)(mr_after - mr_3d - 1);
		f[mr_3e].jt  = (unsigned char)(mr_after - mr_3e - 1);
		f[mr_3f].jt  = (unsigned char)(mr_after - mr_3f - 1);
	}

	/* Tier 3: Warm/cold unconditional ALLOW and direct -ENOSYS fallbacks. */
	BPF(0x20, 0, 0, 0); /* ld nr */
	static const unsigned enosys_nrs[] = {
		293, /* rseq */
		435, /* clone3 */
	};
	int enosys_start = n;
	for (unsigned i = 0; i < sizeof(enosys_nrs) / sizeof(enosys_nrs[0]); i++)
		BPF(0x15, 0, 0, enosys_nrs[i]); /* jeq -> enosys */
	int enosys_end = n;

	static const unsigned cold_allowed[] = {
		169, /* gettimeofday */
		114, /* clock_getres */
		173, /* getppid */
		214, /* brk */
		87,  /* timerfd_gettime */
		131, /* tgkill */
		130, /* tkill */
		132, /* sigaltstack */
		/* 133 rt_sigsuspend trapped so integrity.c keeps SIGSYS/SIGSEGV unblocked */
		136, /* rt_sigpending */
		137, /* rt_sigtimedwait */
		120, /* sched_getparam */
		121, /* sched_getscheduler */
		140, /* setpriority */
		141, /* getpriority */
		165, /* getrusage */
		95,  /* waitid */
		260, /* wait4 */
		220, /* clone */
		128, /* restart_syscall */
		93,  /* exit */
		94,  /* exit_group */
	};
	int cold_start = n;
	for (unsigned i = 0; i < sizeof(cold_allowed) / sizeof(cold_allowed[0]); i++) {
		if ((userspace_exec || managed_arena) && cold_allowed[i] == 220 /* clone */)
			continue;
		if (g_backstop_prof && cold_allowed[i] == 94 /* exit_group */)
			continue;
		BPF(0x15, 0, 0, cold_allowed[i]);
	}
	int cold_end = n;

	int clone_allow_idx = -1;
	if (userspace_exec || managed_arena) {
		BPF(0x20, 0, 0, 0);        /* ld nr */
		if (managed_arena && !userspace_exec) {
			/* Allow CLONE_VM (threads, vfork, shared-mm clone) directly so
			 * shared-address-space clones never lose their child_stack; trap
			 * only fork() (!(flags & CLONE_VM)) so child detaches from the
			 * shared low-VA arena before touching memory. */
			BPF(0x15, 0, 3, 220);      /* jeq __NR_clone, +0, skip 3 */
			BPF(0x20, 0, 0, 16);       /* ld args[0].lo (clone flags) */
			BPF(0x45, 0, 1, 0x100u);   /* jset CLONE_VM -> allow, else trap */
			clone_allow_idx = n;
			BPF(0x05, 0, 0, 0);        /* jmp allow_idx (patched below) */
		} else if (managed_arena) {
			/* userspace_exec + managed_arena: allow CLONE_THREAD directly;
			 * trap vfork and fork (non-thread clones without CLONE_VM or with CLONE_VFORK). */
			BPF(0x15, 0, 3, 220);      /* jeq __NR_clone, +0, skip 3 */
			BPF(0x20, 0, 0, 16);       /* ld args[0].lo (clone flags) */
			BPF(0x45, 0, 1, 0x10000u); /* jset CLONE_THREAD -> allow, else trap */
			clone_allow_idx = n;
			BPF(0x05, 0, 0, 0);        /* jmp allow_idx (patched below) */
		} else {
			BPF(0x15, 0, 4, 220);      /* jeq __NR_clone, +0, skip 4 */
			BPF(0x20, 0, 0, 16);       /* ld args[0].lo (clone flags) */
			BPF(0x45, 0, 1, 0x4000u);  /* jset CLONE_VFORK -> next, else allow */
			BPF(0x45, 0, 1, 0x10000u); /* jset CLONE_THREAD -> allow, else trap */
			clone_allow_idx = n;
			BPF(0x05, 0, 0, 0);        /* jmp allow_idx (patched below) */
		}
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
	for (int i = cold_start; i < cold_end; i++)
		f[i].jt = (unsigned char)(allow_idx - i - 1);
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
		      int trap_host_sigsys, int fast_io, int userspace_exec,
		      int managed_arena)
{
	g_payload_entry = payload_entry;
	g_trap_host_sigsys = trap_host_sigsys;
	g_backstop_prof = (struct svbox_prof_state *)(uintptr_t)payload_config_of(payload_entry)->prof_state_addr;
	if (with_filter && g_payload_lo != PAYLOAD_FIXED_BASE)
		z_errx(1, "seccomp backstop: payload not at its fixed address");
	/* NODEFER + explicit SA_RESTORER: a guest handler run from here may
	 * itself trap, and rt_sigreturn runs from our loader's allowed range. */
	if (sigsys_install_handler(loader_sigsys_handler) < 0)
		z_errx(1, "seccomp backstop: cannot install SIGSYS handler");
	if (with_filter && backstop_filter(fast_io, userspace_exec, managed_arena) < 0)
		z_errx(1, "seccomp backstop: cannot install the filter");
}

