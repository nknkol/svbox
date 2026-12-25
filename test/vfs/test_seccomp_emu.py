#!/usr/bin/env python3
"""User-space Seccomp-BPF engine & CLONE_NEWPID thread-TID consistency tests."""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SVBOX = os.path.join(ROOT, "build", "svbox")
CC = os.environ.get("CC", "clang")

TEST_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1
#endif
#ifndef SECCOMP_GET_ACTION_AVAIL
#define SECCOMP_GET_ACTION_AVAIL 2
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC 1
#endif

static volatile int g_trap_hits = 0;
static volatile int g_trap_syscall = 0;
static volatile int g_trap_errno = 0;
static volatile int g_trap_code = 0;
static volatile uint32_t g_trap_arch = 0;
static volatile uintptr_t g_trap_ip = 0;
static volatile long g_nested_getpid = 0;

static void sigsys_handler(int sig, siginfo_t *info, void *uctx)
{
    (void)sig;
    g_trap_hits++;
    g_trap_syscall = info->si_syscall;
    g_trap_errno = info->si_errno;
    g_trap_code = info->si_code;
    g_trap_arch = info->si_arch;
    g_trap_ip = (uintptr_t)info->si_call_addr;

    /* Nested syscall inside SIGSYS handler (like Chrome Broker/Syscall::Call):
     * must NOT fail with -EDEADLK! */
    g_nested_getpid = syscall(__NR_getpid);

    /* Rewrite syscall return value in ucontext->uc_mcontext.regs[0] (+184). */
    uint64_t *uregs = (uint64_t *)((unsigned char *)uctx + 184);
    uregs[0] = (uint64_t)424242L;
}

static void check(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s (errno=%d)\n", msg, errno);
        _exit(1);
    }
}

static int read_proc_status_int(const char *key)
{
    int fd = open("/proc/self/status", O_RDONLY);
    if (fd < 0) return -1;
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    size_t klen = strlen(key);
    char *p = buf;
    while (*p) {
        if (!strncmp(p, key, klen)) {
            return atoi(p + klen);
        }
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    return -1;
}

static void *thread_check_tid(void *arg)
{
    (void)arg;
    long tid = syscall(__NR_gettid);
    cpu_set_t set;
    CPU_ZERO(&set);
    long rc = syscall(__NR_sched_getaffinity, tid, sizeof(set), &set);
    return (void *)(uintptr_t)(rc >= 0 ? tid : -1L);
}

static void test_pidns_thread_tid(void)
{
    pid_t p = (pid_t)syscall(__NR_clone,
                             CLONE_NEWUSER | CLONE_NEWPID | SIGCHLD,
                             NULL, NULL, NULL, NULL);
    check(p >= 0, "clone(CLONE_NEWUSER|CLONE_NEWPID)");
    if (p == 0) {
        check(syscall(__NR_getpid) == 1, "pidns init syscall(__NR_getpid) == 1");
        pthread_t th;
        check(pthread_create(&th, NULL, thread_check_tid, NULL) == 0, "pthread_create in pidns");
        void *res = NULL;
        check(pthread_join(th, &res) == 0, "pthread_join in pidns");
        long tid = (long)(uintptr_t)res;
        check(tid > 1 && tid < 1000, "virtual tid > 1 and sched_getaffinity(vtid) succeeded");
        _exit(0);
    }
    int st = 0;
    check(waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "pidns child exited 0");
}

int main(void)
{
    /* 1. Action availability & TSYNC NULL-probe (Chrome SandboxBPF probes). */
    uint32_t act = SECCOMP_RET_TRAP;
    check(syscall(__NR_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, &act) == 0,
          "SECCOMP_GET_ACTION_AVAIL(TRAP)");
    act = SECCOMP_RET_ERRNO;
    check(syscall(__NR_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, &act) == 0,
          "SECCOMP_GET_ACTION_AVAIL(ERRNO)");
    errno = 0;
    check(syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, NULL) == -1
          && errno == EFAULT,
          "seccomp(TSYNC, NULL) returns EFAULT");

    /* 2. PIDNS + CLONE_THREAD virtual TID consistency before installing seccomp. */
    test_pidns_thread_tid();

    /* 3. Install SIGSYS handler & NoNewPrivs. */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigsys_handler;
    sa.sa_flags = SA_SIGINFO;
    check(sigaction(SIGSYS, &sa, NULL) == 0, "sigaction(SIGSYS)");

    check(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 0, "PR_GET_NO_NEW_PRIVS == 0");
    check(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "PR_SET_NO_NEW_PRIVS");
    check(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1, "PR_GET_NO_NEW_PRIVS == 1");
    check(prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == 0, "PR_GET_SECCOMP == 0 before install");

    /* 4. Install Filter 1:
     *    - fchmod -> SECCOMP_RET_ERRNO | EPERM (Chrome GPU self-test!)
     *    - umask  -> SECCOMP_RET_TRAP | 77     (zero-context-switch Trap::SigSys!)
     *    - others -> SECCOMP_RET_ALLOW
     */
    struct sock_filter f1[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fchmod, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_umask, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | 77),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p1 = { (unsigned short)(sizeof(f1) / sizeof(f1[0])), f1 };
    check(syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &p1) == 0,
          "install filter 1 with TSYNC");
    check(prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == 2, "PR_GET_SECCOMP == 2");
    int check_proc = getenv("CHECK_PROC_STATUS") != NULL;
    if (check_proc) {
        check(read_proc_status_int("NoNewPrivs:") == 1, "/proc/self/status NoNewPrivs == 1");
        check(read_proc_status_int("Seccomp:") == 2, "/proc/self/status Seccomp == 2");
        check(read_proc_status_int("Seccomp_filters:") == 1, "/proc/self/status Seccomp_filters == 1");
    }

    /* 5. Chrome GPU self-test: fchmod(-1, 07777) must return -1 with errno=EPERM (not EBADF!). */
    errno = 0;
    long frc = syscall(__NR_fchmod, -1, 07777);
    check(frc == -1 && errno == EPERM, "fchmod(-1, 07777) -> EPERM");

    /* 6. SECCOMP_RET_TRAP | 77: verify siginfo + nested getpid + custom return value 424242. */
    long urc = syscall(__NR_umask, 022);
    check(urc == 424242L, "umask trapped and returned 424242 from SIGSYS handler");
    check(g_trap_hits == 1, "SIGSYS handler invoked once");
    check(g_trap_syscall == __NR_umask, "si_syscall == __NR_umask");
    check(g_trap_errno == 77, "si_errno == 77");
    check(g_trap_code == 1 /* SYS_SECCOMP */, "si_code == SYS_SECCOMP");
    check(g_trap_arch == AUDIT_ARCH_AARCH64, "si_arch == AUDIT_ARCH_AARCH64");
    check(g_trap_ip > 0x10000ul, "si_call_addr is valid guest return PC");
    check(g_nested_getpid == getpid(), "nested getpid inside SIGSYS succeeded");

    /* 7. Stack Filter 2: also deny fchdir with EACCES and tighten fchmod to TRAP | 99
     *    (TRAP has higher priority than ERRNO!). */
    struct sock_filter f2[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fchdir, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fchmod, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | 99),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p2 = { (unsigned short)(sizeof(f2) / sizeof(f2[0])), f2 };
    check(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p2) == 0, "stack filter 2");
    if (check_proc)
        check(read_proc_status_int("Seccomp_filters:") == 2, "/proc/self/status Seccomp_filters == 2");

    errno = 0;
    check(syscall(__NR_fchdir, -1) == -1 && errno == EACCES, "filter 2 fchdir -> EACCES");
    long f2rc = syscall(__NR_fchmod, -1, 07777);
    check(f2rc == 424242L && g_trap_hits == 2 && g_trap_errno == 99,
          "stacked TRAP overrides ERRNO");

    /* 8. Fast-path unconditionally allowed syscalls (getpid / write) stay fast & working. */
    for (int i = 0; i < 1000; i++) {
        check(syscall(__NR_getpid) > 0, "getpid loop");
    }

    printf("ALL_SECCOMP_EMU_TESTS_PASSED\n");
    return 0;
}
"""

def main():
    tmp = tempfile.mkdtemp(prefix="svbox_seccomp_test_")
    try:
        src = os.path.join(tmp, "test.c")
        exe = os.path.join(tmp, "test_bin")
        scratch = os.path.join(tmp, "scratch")
        os.makedirs(scratch, exist_ok=True)
        with open(src, "w") as f:
            f.write(TEST_C)
        subprocess.check_call([CC, "-O2", "-pthread", "-o", exe, src])

        root = os.path.join(tmp, "root")
        os.makedirs(os.path.join(root, "proc"), exist_ok=True)
        os.makedirs(os.path.join(root, "bin"), exist_ok=True)
        os.makedirs(os.path.join(root, "lib"), exist_ok=True)
        shutil.copy2(exe, os.path.join(root, "bin", "test_bin"))

        modes = [
            ("compat", ["--user", "1000:1000", "--emulate-mounts", "--mount-scratch", scratch, "--", exe], {}),
            ("container_guarded_paths", [
                "--root", root,
                "--guard", "paths",
                "--trap-sigsys",
                "--user", "1000:1000",
                "--emulate-mounts",
                "--mount-scratch", scratch,
                "-v", "/proc:/proc:ro",
                "-v", "/lib:/lib:ro",
                "-v", "/system:/system:ro",
                "-v", "/etc:/etc:ro",
                "-e", "CHECK_PROC_STATUS=1",
                "--", "bin/test_bin",
            ], {}),
        ]
        for mode_name, extra, env_extra in modes:
            cmd = [SVBOX] + extra
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if p.returncode != 0 or "ALL_SECCOMP_EMU_TESTS_PASSED" not in p.stdout:
                print(f"FAIL [{mode_name}] rc={p.returncode}")
                print("STDOUT:", p.stdout)
                print("STDERR:", p.stderr)
                return 1
            print(f"PASS [{mode_name}]: {p.stdout.strip()}")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    sys.exit(main())
