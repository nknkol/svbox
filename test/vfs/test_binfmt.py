#!/usr/bin/env python3
"""Tests for generic --binfmt cross-arch exec dispatch and --fault-log."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lib  # noqa: E402

build = lib.BUILD
elf = lib.loader()

COMMON_SC = r"""
__attribute__((noinline)) static long sc(long n,long a,long b,long c,long d,long e,long f)
{
    register long x8 __asm__("x8")=n;
    register long x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c;
    register long x3 __asm__("x3")=d,x4 __asm__("x4")=e,x5 __asm__("x5")=f;
    __asm__ volatile("svc #0":"+r"(x0):"r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5):"memory","cc");
    return x0;
}
static void text(const char *s){long n=0;while(s[n])n++;sc(64,1,(long)s,n,0,0,0);}
static void num(long x){
    char b[32];int i=31;unsigned long v=x<0?(unsigned long)(-x):(unsigned long)x;
    do{b[i--]=(char)('0'+v%10);v/=10;}while(v);
    if(x<0)b[i--]='-';
    sc(64,1,(long)(b+i+1),31-i,0,0,0);
}
static void hex(unsigned long v){
    static const char h[]="0123456789abcdef";
    char b[24];int i=23;
    do{b[i--]=h[v&15];v>>=4;}while(v);
    b[i--]='x';b[i--]='0';
    sc(64,1,(long)(b+i+1),23-i,0,0,0);
}
"""

INTERP_C = COMMON_SC + r"""
void run(long *sp)
{
    long argc = sp[0];
    char **av = (char **)(sp + 1);
    text("INTERP_ARGC="); num(argc); text("\n");
    for (long i = 0; i < argc; i++) {
        text("ARG["); num(i); text("]="); text(av[i]); text("\n");
    }
    char buf[512];
    long n = sc(78, -100, (long)"/proc/self/exe", (long)buf, sizeof(buf) - 1, 0, 0);
    if (n > 0) {
        buf[n] = 0;
        text("EXE="); text(buf); text("\n");
    }
    long fd = sc(56, -100, (long)"/proc/self/comm", 0, 0, 0, 0);
    if (fd >= 0) {
        n = sc(63, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
        sc(57, fd, 0, 0, 0, 0, 0);
        if (n > 0) {
            while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) n--;
            buf[n] = 0;
            text("COMM="); text(buf); text("\n");
        }
    }
    fd = sc(56, -100, (long)"/real/file", 0, 0, 0, 0);
    if (fd >= 0) {
        n = sc(63, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
        sc(57, fd, 0, 0, 0, 0, 0);
        if (n > 0) {
            while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) n--;
            buf[n] = 0;
            text("VFS="); text(buf); text("\n");
        }
    }
    sc(94, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
__asm__(".global _start\n_start:\nmov x0, sp\nbl run\n");
"""

LAUNCHER_C = COMMON_SC + r"""
void run(long *sp)
{
    long argc = sp[0];
    char **av = (char **)(sp + 1);
    if (argc < 3) sc(94, 2, 0, 0, 0, 0, 0);
    const char *path = av[1];
    char *child_argv[16];
    long n = 0;
    for (long i = 2; i < argc && n < 15; i++)
        child_argv[n++] = av[i];
    child_argv[n] = 0;
    char *envp[] = { "TEST_ENV=ok", 0 };
    long rc = sc(221, (long)path, (long)child_argv, (long)envp, 0, 0, 0);
    text("EXEC_ERR="); num(rc); text("\n");
    sc(94, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
__asm__(".global _start\n_start:\nmov x0, sp\nbl run\n");
"""

NATIVE_C = COMMON_SC + r"""
void run(long *sp)
{
    (void)sp;
    text("NATIVE_OK\n");
    sc(94, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
__asm__(".global _start\n_start:\nmov x0, sp\nbl run\n");
"""

FAULT_C = COMMON_SC + r"""
struct k_sa {
    unsigned long handler;
    unsigned long flags;
    unsigned long restorer;
    unsigned long mask;
};

static void on_segv(int sig, void *si, void *uc)
{
    (void)uc;
    unsigned long addr = 0;
    if (si) addr = *(const unsigned long *)((const char *)si + 16);
    text("GUEST_HANDLER sig="); num(sig); text(" addr="); hex(addr); text("\n");
    sc(94, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

void run(long *sp)
{
    (void)sp;
    struct k_sa sa = { (unsigned long)&on_segv, 4ul /* SA_SIGINFO */, 0, 0 };
    sc(134, 11, (long)&sa, 0, 8, 0, 0);
    volatile int *p = (volatile int *)0x42000UL;
    (void)*p;
    sc(94, 1, 0, 0, 0, 0, 0);
    for (;;) {}
}
__asm__(".global _start\n_start:\nmov x0, sp\nbl run\n");
"""


def make_elf32(e_machine: int, e_type: int = 2) -> bytes:
    return struct.pack(
        "<4sBBBBB7sHHIIIIIHHHHHH",
        b"\x7fELF", 1, 1, 1, 0, 0, b"\x00" * 7,
        e_type, e_machine, 1, 0x10000, 52, 0, 0, 52, 32, 1, 0, 0, 0,
    ) + b"\x00" * 32


def make_elf64(e_machine: int, e_type: int = 3) -> bytes:
    return struct.pack(
        "<4sBBBBB7sHHIQQQIHHHHHH",
        b"\x7fELF", 2, 1, 1, 0, 0, b"\x00" * 7,
        e_type, e_machine, 1, 0x1000, 64, 0, 0, 64, 56, 1, 0, 0, 0,
    ) + b"\x00" * 56


with tempfile.TemporaryDirectory(prefix="binfmt-", dir=build) as tmp:
    tdir = Path(tmp)
    root = tdir / "root"
    host_bin = tdir / "host_bin"
    for p in (root / "bin", root / "usr/bin", root / "real", host_bin):
        p.mkdir(parents=True, exist_ok=True)
    (root / "real/file").write_text("ROOT_OK\n")

    for name, src in [
        ("interp.c", INTERP_C),
        ("launcher.c", LAUNCHER_C),
        ("native.c", NATIVE_C),
        ("fault.c", FAULT_C),
    ]:
        (tdir / name).write_text(src)

    host_interp = host_bin / "mock-qemu"
    guest_interp = root / "usr/bin/mock-guest-qemu"
    launcher = root / "bin/launcher"
    native_prog = root / "bin/native_prog"
    fault_prog = root / "bin/fault_prog"

    subprocess.run([*lib.PROBE, str(tdir / "interp.c"), "-o", str(host_interp)], check=True)
    guest_interp.write_bytes(host_interp.read_bytes())
    guest_interp.chmod(0o755)
    subprocess.run([*lib.PROBE, str(tdir / "launcher.c"), "-o", str(launcher)], check=True)
    subprocess.run([*lib.PROBE, str(tdir / "native.c"), "-o", str(native_prog)], check=True)
    subprocess.run([*lib.PROBE, str(tdir / "fault.c"), "-o", str(fault_prog)], check=True)

    (root / "bin/fake_arm").write_bytes(make_elf32(40))        # EM_ARM = 40
    (root / "bin/fake_arm").chmod(0o755)
    (root / "bin/fake_x86_64").write_bytes(make_elf64(62))    # EM_X86_64 = 62
    (root / "bin/fake_x86_64").chmod(0o755)
    (root / "bin/fake_mz").write_bytes(b"MZ" + b"\x90" * 62)
    (root / "bin/fake_mz").chmod(0o755)
    (root / "bin/foreign_script").write_text("#!/bin/fake_arm -x\necho hi\n")
    (root / "bin/foreign_script").chmod(0o755)
    (host_bin / "bad-interp").write_text("not an elf\n")
    (host_bin / "bad-interp").chmod(0o755)

    def run_check(name, extra_args, prog_args, expected):
        cmd = [str(elf), "--root", str(root), "-v", "/proc:/proc", *extra_args, "--", *prog_args]
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=15)
        assert p.returncode == 0, (name, p.returncode, p.stdout)
        for s in expected:
            assert s in p.stdout, (name, s, p.stdout)
        print("PASS:", name, flush=True)

    # 1. Initial-process dispatch with :H0
    run_check(
        "initial process arm H0",
        ["--binfmt", f"arm:{host_interp}:H0"],
        ["./bin/fake_arm", "foo", "bar"],
        [
            "INTERP_ARGC=6\n",
            f"ARG[0]={host_interp}\n",
            "ARG[1]=-0\n",
            "ARG[2]=./bin/fake_arm\n",
            "ARG[3]=/bin/fake_arm\n",
            "ARG[4]=foo\n",
            "ARG[5]=bar\n",
            "EXE=/bin/fake_arm\n",
            "COMM=fake_arm\n",
            "VFS=ROOT_OK\n",
        ],
    )

    # 2. Child execve default (:H)
    run_check(
        "child execve arm H default",
        ["--binfmt", f"arm:{host_interp}:H"],
        ["./bin/launcher", "/bin/fake_arm", "custom0", "arg1"],
        [
            "INTERP_ARGC=3\n",
            f"ARG[0]={host_interp}\n",
            "ARG[1]=/bin/fake_arm\n",
            "ARG[2]=arg1\n",
            "EXE=/bin/fake_arm\n",
            "COMM=fake_arm\n",
            "VFS=ROOT_OK\n",
        ],
    )

    # 3. Child execve preserve argv0 (:HP)
    run_check(
        "child execve arm HP preserve argv0",
        ["--binfmt", f"arm:{host_interp}:HP"],
        ["./bin/launcher", "/bin/fake_arm", "custom0", "arg1"],
        [
            "INTERP_ARGC=4\n",
            f"ARG[0]={host_interp}\n",
            "ARG[1]=/bin/fake_arm\n",
            "ARG[2]=custom0\n",
            "ARG[3]=arg1\n",
            "EXE=/bin/fake_arm\n",
        ],
    )

    # 4. Child execve QEMU -0 (:H0)
    run_check(
        "child execve arm H0 qemu argv0",
        ["--binfmt", f"arm:{host_interp}:H0"],
        ["./bin/launcher", "/bin/fake_arm", "custom0", "arg1"],
        [
            "INTERP_ARGC=5\n",
            f"ARG[0]={host_interp}\n",
            "ARG[1]=-0\n",
            "ARG[2]=custom0\n",
            "ARG[3]=/bin/fake_arm\n",
            "ARG[4]=arg1\n",
            "EXE=/bin/fake_arm\n",
        ],
    )

    # 5. Guest VFS interpreter (:G0)
    run_check(
        "child execve x86_64 guest interp G0",
        ["--binfmt", "x86_64:/usr/bin/mock-guest-qemu:G0"],
        ["./bin/launcher", "/bin/fake_x86_64", "x64_0", "hello"],
        [
            "INTERP_ARGC=5\n",
            "ARG[0]=/usr/bin/mock-guest-qemu\n",
            "ARG[1]=-0\n",
            "ARG[2]=x64_0\n",
            "ARG[3]=/bin/fake_x86_64\n",
            "ARG[4]=hello\n",
            "EXE=/bin/fake_x86_64\n",
            "VFS=ROOT_OK\n",
        ],
    )

    # 6. Custom magic rule (MZ)
    run_check(
        "child execve custom magic@0=4d5a/ffff",
        ["--binfmt", f"magic@0=4d5a/ffff:{host_interp}:H"],
        ["./bin/launcher", "/bin/fake_mz", "mz0", "argA"],
        [
            "INTERP_ARGC=3\n",
            f"ARG[0]={host_interp}\n",
            "ARG[1]=/bin/fake_mz\n",
            "ARG[2]=argA\n",
            "EXE=/bin/fake_mz\n",
        ],
    )

    # 7. Shebang script whose interpreter is foreign-arch
    run_check(
        "shebang script with foreign arm interpreter",
        ["--binfmt", f"arm:{host_interp}:H0"],
        ["./bin/launcher", "/bin/foreign_script", "script0", "sarg"],
        [
            "INTERP_ARGC=7\n",
            f"ARG[0]={host_interp}\n",
            "ARG[1]=-0\n",
            "ARG[2]=/bin/fake_arm\n",
            "ARG[3]=/bin/fake_arm\n",
            "ARG[4]=-x\n",
            "ARG[5]=/bin/foreign_script\n",
            "ARG[6]=sarg\n",
            "EXE=/bin/fake_arm\n",
            "COMM=foreign_script\n",
        ],
    )

    # 8. Native AArch64 ELF never intercepted even by broad magic rule
    run_check(
        "native aarch64 bypasses broad ELF magic rule",
        ["--binfmt", f"magic@0=7f454c46/ffffffff:{host_interp}:H"],
        ["./bin/launcher", "/bin/native_prog", "native0"],
        ["NATIVE_OK\n"],
    )

    # 9. Non-ELF binfmt interpreter returns -ELIBBAD (-80) cleanly
    run_check(
        "bad binfmt interpreter returns -ELIBBAD",
        ["--binfmt", f"arm:{host_bin / 'bad-interp'}:H"],
        ["./bin/launcher", "/bin/fake_arm", "arm0"],
        ["EXEC_ERR=-80\n"],
    )

    # 10. --fault-log captures PC/LR/VMA and still runs guest SIGSEGV handler
    flog = tdir / "fault.log"
    run_check(
        "fault-log logs synchronous SIGSEGV and chains guest handler",
        ["--fault-log", str(flog)],
        ["./bin/fault_prog"],
        ["GUEST_HANDLER sig=11 addr=0x42000\n"],
    )
    flog_text = flog.read_text()
    assert "[FAULT] " in flog_text and "sig=11" in flog_text and "addr=0x42000" in flog_text, flog_text
    assert "PC_MAP:" in flog_text and "PC_INSN:" in flog_text, flog_text
    print("PASS: fault-log content verified:\n" + flog_text.strip(), flush=True)

    # 10b. Async signal handler writing ~0UL into ucontext->uc_sigmask must not
    # block SIGSYS across rt_sigreturn under --seccomp-backstop --trap-sigsys.
    sigmask_c = r"""
    struct k_sigact { unsigned long fn, flags, restorer, mask; };
    static volatile int got_sig;
    static inline long sc(long nr, long a0, long a1, long a2, long a3) {
        register long x8 __asm__("x8") = nr, x0 __asm__("x0") = a0, x1 __asm__("x1") = a1, x2 __asm__("x2") = a2, x3 __asm__("x3") = a3;
        __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
        return x0;
    }
    static void handler(int sig, void *info, void *uctx) {
        (void)info;
        got_sig = sig;
        /* Mimic QEMU host_signal_handler: fill uc_sigmask with all 1s. */
        unsigned long *mask = (unsigned long *)((char *)uctx + 40);
        *mask = ~0UL;
    }
    void _start(void) {
        struct k_sigact sa = { (unsigned long)handler, 4 /* SA_SIGINFO */, 0, ~0UL };
        sc(134 /* rt_sigaction */, 10 /* SIGUSR1 */, (long)&sa, 0, 8);
        long pid = sc(172 /* getpid */, 0, 0, 0, 0);
        sc(129 /* kill */, pid, 10, 0, 0);
        /* Trigger intercepted syscall after rt_sigreturn; must survive! */
        long fd = sc(56 /* openat */, -100, (long)"/real/file", 0, 0);
        if (got_sig == 10 && fd >= 0) {
            sc(57 /* close */, fd, 0, 0, 0);
            const char ok[] = "SIGRETURN_SIGSYS_OK\n";
            sc(64 /* write */, 1, (long)ok, sizeof(ok) - 1, 0);
            sc(94 /* exit_group */, 0, 0, 0, 0);
        }
        sc(94 /* exit_group */, 1, 0, 0, 0);
    }
    """
    (tdir / "sigmask_test.c").write_text(sigmask_c)
    subprocess.run(
        ["clang", "-O2", "-nostdlib", "-static", "-ffreestanding", "-fno-builtin",
         "-fno-stack-protector", "-Wl,-e,_start", str(tdir / "sigmask_test.c"),
         "-o", str(root / "bin/sigmask_test")],
        check=True,
    )
    run_check(
        "async handler filling uc_sigmask keeps SIGSYS unblocked across rt_sigreturn",
        ["--seccomp-backstop", "--trap-sigsys", "--no-inline-patch"],
        ["./bin/sigmask_test"],
        ["SIGRETURN_SIGSYS_OK\n"],
    )

    # 11. Optional live QEMU user-mode multi-arch chain (runs when qemu-arm/qemu-x86_64 are present)
    import shutil
    q_arm = shutil.which("qemu-arm")
    q_x64 = shutil.which("qemu-x86_64")
    if q_arm and q_x64:
        hop_a64_c = r"""
        static inline long sc(long nr, long a0, long a1, long a2) {
            register long x8 __asm__("x8") = nr, x0 __asm__("x0") = a0, x1 __asm__("x1") = a1, x2 __asm__("x2") = a2;
            __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
            return x0;
        }
        void _start(void) {
            const char m[] = "QEMU_HOP1_AARCH64\n";
            sc(64, 1, (long)m, sizeof(m) - 1);
            char *av[] = { "arm_zero", "arg_from_a64", 0 };
            char *ev[] = { 0 };
            sc(221, (long)"/bin/q_hop_arm", (long)av, (long)ev);
            sc(94, 11, 0, 0);
        }
        """
        hop_arm_c = r"""
        static inline long sc32(long nr, long a0, long a1, long a2, long a3) {
            register long r7 __asm__("r7") = nr;
            register long r0 __asm__("r0") = a0, r1 __asm__("r1") = a1, r2 __asm__("r2") = a2, r3 __asm__("r3") = a3;
            __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3) : "memory");
            return r0;
        }
        static void out(const char *s) { long n = 0; while (s[n]) n++; sc32(4, 1, (long)s, n, 0); }
        void run(long *sp) {
            long argc = sp[0]; char **av = (char **)(sp + 1);
            out("QEMU_HOP2_ARM32 argv0="); out(argc > 0 ? av[0] : "?");
            out(" arg1="); out(argc > 1 ? av[1] : "?"); out("\n");
            long fd = sc32(322, -100, (long)"/real/file", 0, 0);
            if (fd >= 0) {
                char b[32]; long n = sc32(3, fd, (long)b, 31, 0); sc32(6, fd, 0, 0, 0);
                if (n > 0) { b[n] = 0; out("ARM32_VFS="); out(b); }
            }
            /* Regression: under :ro bind mounts (fd_runtime active), opening
             * multiple FDs reusing slots once held by /proc/self/maps must
             * still report the real regular-file st_size > 0 in fstat64. */
            long fds[8]; int all_ok = 1;
            for (int i = 0; i < 8; i++) {
                fds[i] = sc32(322, -100, (long)"/real/file", 0, 0);
                unsigned char st[128];
                for (int k = 0; k < 128; k++) st[k] = 0;
                long sr = fds[i] >= 0 ? sc32(197, fds[i], (long)st, 0, 0) : -1;
                unsigned long long sz = 0;
                for (int k = 0; k < 8; k++) sz |= ((unsigned long long)st[48 + k]) << (k * 8);
                if (sr != 0 || sz == 0) all_ok = 0;
            }
            for (int i = 0; i < 8; i++) if (fds[i] >= 0) sc32(6, fds[i], 0, 0, 0);
            if (all_ok) out("ARM32_FSTAT_REUSE_OK\n");
            long pid = sc32(2, 0, 0, 0, 0);
            if (pid == 0) { sc32(248, 37, 0, 0, 0); }
            else if (pid > 0) {
                int st = 0; sc32(114, pid, (long)&st, 0, 0);
                if (((st >> 8) & 0xff) == 37) out("ARM32_FORK_OK\n");
            }
            char *nav[] = { "x64_zero", "arg_from_arm", 0 }; char *nev[] = { 0 };
            sc32(11, (long)"/bin/q_hop_x64", (long)nav, (long)nev, 0);
            sc32(248, 22, 0, 0, 0);
        }
        __asm__(".global _start\n_start:\nmov r0, sp\nbl run\n");
        """
        hop_x64_c = r"""
        static inline long sc64(long nr, long a0, long a1, long a2) {
            long ret;
            __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
            return ret;
        }
        static void out(const char *s) { long n = 0; while (s[n]) n++; sc64(1, 1, (long)s, n); }
        void run(long *sp) {
            long argc = sp[0]; char **av = (char **)(sp + 1);
            out("QEMU_HOP3_X86_64 argv0="); out(argc > 0 ? av[0] : "?");
            out(" arg1="); out(argc > 1 ? av[1] : "?"); out("\n");
            sc64(231, 0, 0, 0);
        }
        __asm__(".global _start\n_start:\nmov %rsp, %rdi\nand $-16, %rsp\ncall run\n");
        """
        (tdir / "qa.c").write_text(hop_a64_c)
        (tdir / "qarm.c").write_text(hop_arm_c)
        (tdir / "qx64.c").write_text(hop_x64_c)
        bf = ["-O2", "-nostdlib", "-static", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-Wl,-e,_start"]
        subprocess.run(["clang", *bf, str(tdir / "qa.c"), "-o", str(root / "bin/q_hop_a64")], check=True)
        subprocess.run(["clang", "--target=armv7a-linux-gnueabihf", *bf, str(tdir / "qarm.c"), "-o", str(root / "bin/q_hop_arm")], check=True)
        subprocess.run(["clang", "--target=x86_64-linux-gnu", *bf, str(tdir / "qx64.c"), "-o", str(root / "bin/q_hop_x64")], check=True)
        extra_binds = []
        hb = Path("/storage/Users/currentUser/.harmonybrew")
        if hb.exists():
            extra_binds += ["-v", f"{hb}:{hb}:ro,nomnt"]
        if Path("/lib").exists():
            extra_binds += ["-v", "/lib:/lib:ro,nomnt"]
        run_check(
            "live qemu-arm + qemu-x86_64 3-arch execve+fork+VFS chain",
            [
                *extra_binds,
                "--seccomp-backstop", "--trap-sigsys",
                "--binfmt", f"arm:{Path(q_arm).resolve()}:H0",
                "--binfmt", f"x86_64:{Path(q_x64).resolve()}:H0",
            ],
            ["./bin/q_hop_a64"],
            [
                "QEMU_HOP1_AARCH64\n",
                "QEMU_HOP2_ARM32 argv0=arm_zero arg1=arg_from_a64\n",
                "ARM32_VFS=ROOT_OK\n",
                "ARM32_FSTAT_REUSE_OK\n",
                "ARM32_FORK_OK\n",
                "QEMU_HOP3_X86_64 argv0=x64_zero arg1=arg_from_arm\n",
            ],
        )

print("All binfmt + fault-log checks passed!")
