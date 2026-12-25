#!/usr/bin/env python3
"""Stage 4A verification: user-space Linux Namespace ABI -> parallel svbox domains.

Tests:
  1. CLONE_NEWUSER: unshare, /proc/self/setgroups ("deny"), /proc/self/uid_map,
     /proc/self/gid_map (single-write EPERM guard), uid/gid remap (1000 -> 0),
     and persistence across execve.
  2. CLONE_NEWNS (both unshare and clone(CLONE_NEWNS|SIGCHLD)): bidirectional COW
     mount table isolation (child mounts hidden from parent, parent post-fork
     mounts hidden from child), MS_REC|MS_PRIVATE, and persistence across execve.
  3. CLONE_NEWUTS: private sethostname/setdomainname + uname() isolation + execve.
  4. CLONE_NEWIPC: abstract AF_UNIX socket namespace isolation (parent socket
     unreachable in child; child can bind identical abstract name).
  5. Pure-VFS chroot(2), pivot_root(new_root, put_old), and bwrap-style
     pivot_root(".", ".") + umount2(".", MNT_DETACH).
  6. /proc/self/ns/{mnt,user,uts,ipc} distinct synthetic inodes.
  7. Ordinary CLONE_THREAD fast path sanity (32 threads).
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lib  # noqa: E402

PROBE_C = r'''
#include <asm/unistd.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>

static inline long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
{
    register long x0 __asm__("x0") = a0, x1 __asm__("x1") = a1, x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3, x4 __asm__("x4") = a4, x5 __asm__("x5") = a5;
    register long x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static int streq(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}
static void out(const char *s) { sys6(__NR_write, 1, (long)s, (long)slen(s), 0, 0, 0); }
static void die(const char *s, int code) {
    sys6(__NR_write, 2, (long)s, (long)slen(s), 0, 0, 0);
    sys6(__NR_exit_group, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static long write_file(const char *path, const char *data)
{
    long fd = sys6(__NR_openat, -100, (long)path, 1 /* O_WRONLY */, 0, 0, 0);
    if (fd < 0) return fd;
    long w = sys6(__NR_write, fd, (long)data, (long)slen(data), 0, 0, 0);
    sys6(__NR_close, fd, 0, 0, 0, 0, 0);
    return w;
}

static long read_file(const char *path, char *buf, size_t cap)
{
    long fd = sys6(__NR_openat, -100, (long)path, 0 /* O_RDONLY */, 0, 0, 0);
    if (fd < 0) return fd;
    long r = sys6(__NR_read, fd, (long)buf, (long)(cap - 1), 0, 0, 0);
    sys6(__NR_close, fd, 0, 0, 0, 0, 0);
    if (r >= 0) buf[r] = 0;
    return r;
}

static long do_fork(unsigned long flags)
{
    return sys6(__NR_clone, (long)flags, 0, 0, 0, 0, 0);
}

static int wait_child(long pid)
{
    int st = 0;
    if (sys6(__NR_wait4, pid, (long)&st, 0, 0, 0, 0) != pid)
        die("wait4 failed\n", 90);
    return (st & 0x7f) == 0 ? ((st >> 8) & 0xff) : -(st & 0x7f);
}

struct sockaddr_un_t {
    uint16_t sun_family;
    char sun_path[108];
};

static volatile uint32_t g_thr_count;
static void thr_fn(void)
{
    __atomic_fetch_add(&g_thr_count, 1u, __ATOMIC_RELEASE);
    sys6(__NR_exit, 0, 0, 0, 0, 0, 0);
}

static long spawn_thr(void *stack_top)
{
    uint64_t *sp = (uint64_t *)((uintptr_t)stack_top & ~(uintptr_t)15ul);
    sp -= 2;
    sp[0] = (uint64_t)(uintptr_t)thr_fn;
    sp[1] = 0;
    unsigned long flags = 0x100ul | 0x200ul | 0x400ul | 0x800ul | 0x10000ul;
    register long x0 __asm__("x0") = (long)flags;
    register long x1 __asm__("x1") = (long)(uintptr_t)sp;
    register long x2 __asm__("x2") = 0, x3 __asm__("x3") = 0, x4 __asm__("x4") = 0;
    register long x8 __asm__("x8") = __NR_clone;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldr x9, [sp]\n"
        "br x9\n"
        "1:\n"
        : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8) : "x9", "memory");
    return x0;
}

void _start_c(long *sp)
{
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    const char *mode = (argc > 1) ? argv[1] : "main";

    if (streq(mode, "verify_exec")) {
        /* Invoked via execve from inside user+uts+mnt namespace! */
        if (sys6(__NR_getuid, 0, 0, 0, 0, 0, 0) != 0 ||
            sys6(__NR_getgid, 0, 0, 0, 0, 0, 0) != 0)
            die("exec lost userns uid/gid 0\n", 61);
        char uts[6][65];
        if (sys6(__NR_uname, (long)uts, 0, 0, 0, 0, 0) != 0 ||
            !streq(uts[1], "ns-box-4a") || !streq(uts[5], "svbox.local"))
            die("exec lost UTS hostname/domainname\n", 62);
        char buf[64];
        if (read_file("/mnt/sub/only_child", buf, sizeof(buf)) <= 0 || !streq(buf, "child-ok"))
            die("exec lost child mount\n", 63);
        sys6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "verify_chroot_exec")) {
        char buf[64];
        if (read_file("/marker", buf, sizeof(buf)) <= 0 || !streq(buf, "newroot-marker"))
            die("chroot exec cannot read /marker\n", 64);
        if (read_file("/old_marker", buf, sizeof(buf)) >= 0)
            die("chroot exec escaped to /old_marker\n", 65);
        sys6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "verify_pidns_exec")) {
        if (sys6(__NR_getpid, 0, 0, 0, 0, 0, 0) != 2 ||
            sys6(__NR_getppid, 0, 0, 0, 0, 0, 0) != 1)
            die("exec inside PIDNS lost vpid=2/vppid=1\n", 66);
        sys6(__NR_exit_group, 42, 0, 0, 0, 0, 0);
    }

    /* ---- 1. CLONE_NEWUSER + CLONE_NEWUTS + CLONE_NEWNS (COW) + execve ---- */
    if (sys6(__NR_getuid, 0, 0, 0, 0, 0, 0) != 1000)
        die("expected initial uid 1000\n", 10);

    long p1 = do_fork(0x10000000ul /* NEWUSER */ | 0x04000000ul /* NEWUTS */ |
                      0x00020000ul /* NEWNS */ | 17 /* SIGCHLD */);
    if (p1 < 0) die("clone(NEWUSER|NEWUTS|NEWNS) failed\n", 11);
    if (p1 == 0) {
        char buf[128];
        /* uid_map empty before write */
        if (read_file("/proc/self/uid_map", buf, sizeof(buf)) != 0)
            die("uid_map not empty initially\n", 12);
        if (write_file("/proc/self/setgroups", "deny\n") < 0)
            die("setgroups write failed\n", 13);
        if (read_file("/proc/self/setgroups", buf, sizeof(buf)) <= 0 || !streq(buf, "deny\n"))
            die("setgroups readback mismatch\n", 14);
        if (write_file("/proc/self/uid_map", "0 1000 1\n") < 0)
            die("uid_map write failed\n", 15);
        if (write_file("/proc/self/gid_map", "0 1000 1\n") < 0)
            die("gid_map write failed\n", 16);
        /* Second write must fail with -EPERM */
        if (write_file("/proc/self/uid_map", "0 1000 1\n") != -EPERM)
            die("second uid_map write did not return EPERM\n", 17);
        if (sys6(__NR_getuid, 0, 0, 0, 0, 0, 0) != 0 ||
            sys6(__NR_getgid, 0, 0, 0, 0, 0, 0) != 0)
            die("uid/gid not remapped to 0\n", 18);
        if (read_file("/proc/self/uid_map", buf, sizeof(buf)) <= 0 || !streq(buf, "0 1000 1\n"))
            die("uid_map readback mismatch\n", 19);

        /* UTS isolation */
        if (sys6(__NR_sethostname, (long)"ns-box-4a", 9, 0, 0, 0, 0) != 0)
            die("sethostname failed\n", 20);
        if (sys6(__NR_setdomainname, (long)"svbox.local", 11, 0, 0, 0, 0) != 0)
            die("setdomainname failed\n", 21);

        /* Mount propagation + bind mount inside child NEWNS */
        if (sys6(__NR_mount, 0, (long)"/", 0, 0x40000 | 0x4000 /* MS_PRIVATE|MS_REC */, 0, 0) != 0)
            die("MS_PRIVATE|MS_REC failed\n", 22);
        if (sys6(__NR_mount, (long)"/mnt/src_child", (long)"/mnt/sub", 0, 0x1000 /* MS_BIND */, 0, 0) != 0)
            die("child bind mount failed\n", 23);

        /* Check /proc/self/ns/mnt synthetic inode */
        char lnk[64];
        long lr = sys6(__NR_readlinkat, -100, (long)"/proc/self/ns/mnt", (long)lnk, sizeof(lnk) - 1, 0, 0);
        if (lr <= 5) die("readlink /proc/self/ns/mnt failed\n", 24);
        lnk[lr] = 0;
        if (lnk[0] != 'm' || lnk[1] != 'n' || lnk[2] != 't' || lnk[3] != ':')
            die("bad /proc/self/ns/mnt format\n", 25);

        /* Verify all namespace state persists across execve! */
        const char *eargv[] = {"/probe", "verify_exec", 0};
        const char *eenvp[] = {0};
        sys6(__NR_execve, (long)"/probe", (long)eargv, (long)eenvp, 0, 0, 0);
        die("execve verify_exec failed\n", 26);
    }
    if (wait_child(p1) != 0)
        die("child 1 (NEWUSER|NEWUTS|NEWNS+exec) failed\n", 27);

    /* Parent MUST still be uid 1000, NOT have child's mount or hostname! */
    if (sys6(__NR_getuid, 0, 0, 0, 0, 0, 0) != 1000)
        die("parent uid leaked\n", 28);
    char uts[6][65];
    if (sys6(__NR_uname, (long)uts, 0, 0, 0, 0, 0) != 0 || streq(uts[1], "ns-box-4a"))
        die("parent hostname leaked\n", 29);
    char checkbuf[64];
    if (read_file("/mnt/sub/only_child", checkbuf, sizeof(checkbuf)) >= 0)
        die("child mount leaked to parent\n", 30);
    out("USER_UTS_MNT_EXEC_OK\n");

    /* ---- 2. Bidirectional COW mount isolation (parent mutates after child NEWNS) ---- */
    int pfd[2];
    if (sys6(__NR_pipe2, (long)pfd, 0, 0, 0, 0, 0) != 0)
        die("pipe2 failed\n", 31);
    long p2 = do_fork(0x00020000ul /* NEWNS */ | 17);
    if (p2 < 0) die("clone(NEWNS) failed\n", 32);
    if (p2 == 0) {
        char b = 0;
        sys6(__NR_read, pfd[0], (long)&b, 1, 0, 0, 0);
        /* Parent mounted /mnt/src_child onto /mnt/sub2 AFTER we forked.
         * COW child MUST NOT see /mnt/sub2/only_child! */
        if (read_file("/mnt/sub2/only_child", checkbuf, sizeof(checkbuf)) >= 0)
            die("parent post-fork mount leaked into COW child\n", 33);
        sys6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
    }
    if (sys6(__NR_mount, (long)"/mnt/src_child", (long)"/mnt/sub2", 0, 0x1000 /* MS_BIND */, 0, 0) != 0)
        die("parent bind mount failed\n", 34);
    sys6(__NR_write, pfd[1], (long)"g", 1, 0, 0, 0);
    if (wait_child(p2) != 0)
        die("COW child check failed\n", 35);
    sys6(__NR_close, pfd[0], 0, 0, 0, 0, 0);
    sys6(__NR_close, pfd[1], 0, 0, 0, 0, 0);
    out("MNT_COW_BIDIR_OK\n");

    /* ---- 3. CLONE_NEWIPC abstract AF_UNIX isolation ---- */
    long srv = sys6(__NR_socket, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0, 0, 0, 0);
    if (srv < 0) die("socket failed\n", 40);
    struct sockaddr_un_t sa;
    for (size_t i = 0; i < sizeof(sa); i++) ((char *)&sa)[i] = 0;
    sa.sun_family = 1;
    const char *aname = "svbox-ipc-4a-test";
    for (size_t i = 0; aname[i]; i++) sa.sun_path[1 + i] = aname[i];
    long salen = (long)(2 + 1 + slen(aname));
    if (sys6(__NR_bind, srv, (long)&sa, salen, 0, 0, 0) != 0 ||
        sys6(__NR_listen, srv, 4, 0, 0, 0, 0) != 0)
        die("parent abstract bind/listen failed\n", 41);

    long p3 = do_fork(0x08000000ul /* NEWIPC */ | 17);
    if (p3 < 0) die("clone(NEWIPC) failed\n", 42);
    if (p3 == 0) {
        long cli = sys6(__NR_socket, 1, 1, 0, 0, 0, 0);
        if (cli < 0) die("child socket failed\n", 43);
        /* Must NOT connect to parent's abstract socket! */
        if (sys6(__NR_connect, cli, (long)&sa, salen, 0, 0, 0) == 0)
            die("NEWIPC child connected to parent abstract socket!\n", 44);
        /* Child CAN bind the exact same abstract name in its own IPC domain! */
        if (sys6(__NR_bind, cli, (long)&sa, salen, 0, 0, 0) != 0)
            die("NEWIPC child failed to bind same abstract name\n", 45);
        sys6(__NR_close, cli, 0, 0, 0, 0, 0);
        sys6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
    }
    if (wait_child(p3) != 0) die("NEWIPC child failed\n", 46);
    sys6(__NR_close, srv, 0, 0, 0, 0, 0);
    out("IPC_ABSTRACT_OK\n");

    /* ---- 4. Pure-VFS chroot, pivot_root(new, old), pivot_root(".", ".") ---- */
    long p4 = do_fork(0x10000000ul | 0x00020000ul | 17);
    if (p4 == 0) {
        if (sys6(__NR_chroot, (long)"/newroot", 0, 0, 0, 0, 0) != 0)
            die("chroot failed\n", 50);
        if (sys6(__NR_chdir, (long)"/", 0, 0, 0, 0, 0) != 0)
            die("chdir(/) after chroot failed\n", 51);
        const char *eargv[] = {"/probe", "verify_chroot_exec", 0};
        const char *eenvp[] = {0};
        sys6(__NR_execve, (long)"/probe", (long)eargv, (long)eenvp, 0, 0, 0);
        die("execve inside chroot failed\n", 52);
    }
    if (wait_child(p4) != 0) die("chroot child failed\n", 53);

    long p5 = do_fork(0x10000000ul | 0x00020000ul | 17);
    if (p5 == 0) {
        if (sys6(__NR_pivot_root, (long)"/newroot", (long)"/newroot/oldroot", 0, 0, 0, 0) != 0)
            die("pivot_root(new, old) failed\n", 54);
        if (read_file("/marker", checkbuf, sizeof(checkbuf)) <= 0 || !streq(checkbuf, "newroot-marker"))
            die("pivot_root missing /marker\n", 55);
        if (read_file("/oldroot/old_marker", checkbuf, sizeof(checkbuf)) <= 0 || !streq(checkbuf, "old-root"))
            die("pivot_root missing /oldroot/old_marker\n", 56);
        if (sys6(__NR_umount2, (long)"/oldroot", 2 /* MNT_DETACH */, 0, 0, 0, 0) != 0)
            die("umount2(/oldroot, MNT_DETACH) failed\n", 57);
        if (read_file("/oldroot/old_marker", checkbuf, sizeof(checkbuf)) >= 0)
            die("oldroot still visible after detach\n", 58);
        sys6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
    }
    if (wait_child(p5) != 0) die("pivot_root(new, old) child failed\n", 59);

    /* bwrap idiom: chdir(newroot); pivot_root(".", "."); umount2(".", MNT_DETACH); */
    long p6 = do_fork(0x10000000ul | 0x00020000ul | 17);
    if (p6 == 0) {
        if (sys6(__NR_chdir, (long)"/newroot", 0, 0, 0, 0, 0) != 0)
            die("chdir(/newroot) failed\n", 60);
        if (sys6(__NR_pivot_root, (long)".", (long)".", 0, 0, 0, 0) != 0)
            die("pivot_root(\".\", \".\") failed\n", 61);
        if (sys6(__NR_umount2, (long)".", 2 /* MNT_DETACH */, 0, 0, 0, 0) != 0)
            die("umount2(\".\", MNT_DETACH) failed\n", 62);
        if (read_file("/marker", checkbuf, sizeof(checkbuf)) <= 0 || !streq(checkbuf, "newroot-marker"))
            die("pivot_root(.,.) missing /marker\n", 63);
        if (read_file("/old_marker", checkbuf, sizeof(checkbuf)) >= 0)
            die("pivot_root(.,.) leaked /old_marker\n", 64);
        sys6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
    }
    if (wait_child(p6) != 0) die("pivot_root(.,.) child failed\n", 65);
    out("CHROOT_PIVOT_OK\n");

    /* ---- 5. Ordinary CLONE_THREAD fast path (32 threads) ---- */
    g_thr_count = 0;
    long stacks[32];
    for (int i = 0; i < 32; i++) {
        stacks[i] = sys6(__NR_mmap, 0, 32768, 3, 0x22, -1, 0);
        if (stacks[i] < 0 && stacks[i] > -4096) die("thr mmap failed\n", 70);
        if (spawn_thr((void *)(uintptr_t)(stacks[i] + 32768)) <= 0)
            die("CLONE_THREAD spawn failed\n", 71);
    }
    while (__atomic_load_n(&g_thr_count, __ATOMIC_ACQUIRE) < 32u)
        sys6(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
    for (int i = 0; i < 32; i++)
        sys6(__NR_munmap, stacks[i], 32768, 0, 0, 0, 0);
    out("CLONE_THREAD_FAST_OK\n");

    /* ---- 6. Stage 4B: Asymmetric CLONE_NEWPID (clone + unshare + /proc) ---- */
    long parent_real_pid = sys6(__NR_getpid, 0, 0, 0, 0, 0, 0);
    if (parent_real_pid <= 1) die("unexpected parent real pid\n", 72);

    long p7 = do_fork(0x20000000ul /* CLONE_NEWPID */ | 17);
    if (p7 <= 0 && p7 != 0) die("clone(NEWPID) failed\n", 73);
    if (p7 == 0) {
        if (sys6(__NR_getpid, 0, 0, 0, 0, 0, 0) != 1 ||
            sys6(__NR_getppid, 0, 0, 0, 0, 0, 0) != 0 ||
            sys6(__NR_gettid, 0, 0, 0, 0, 0, 0) != 1)
            die("PIDNS init did not get pid=1/ppid=0/tid=1\n", 74);
        /* Asymmetric isolation: cannot signal parent's real PID outside PIDNS! */
        if (sys6(__NR_kill, parent_real_pid, 0, 0, 0, 0, 0) != -ESRCH)
            die("PIDNS init could signal parent real pid!\n", 75);
        /* Fork grandchild inside PIDNS -> vpid 2 */
        long gc = do_fork(17);
        if (gc < 0) die("PIDNS grandchild fork failed\n", 76);
        if (gc == 0) {
            if (sys6(__NR_getpid, 0, 0, 0, 0, 0, 0) != 2 ||
                sys6(__NR_getppid, 0, 0, 0, 0, 0, 0) != 1)
                die("PIDNS grandchild did not get pid=2/ppid=1\n", 77);
            if (sys6(__NR_kill, 1, 0, 0, 0, 0, 0) != 0)
                die("PIDNS grandchild could not signal vpid 1\n", 78);
            if (sys6(__NR_kill, parent_real_pid, 0, 0, 0, 0, 0) != -ESRCH)
                die("PIDNS grandchild could signal host parent!\n", 79);
            const char *eargv[] = {"/probe", "verify_pidns_exec", 0};
            const char *eenvp[] = {0};
            sys6(__NR_execve, (long)"/probe", (long)eargv, (long)eenvp, 0, 0, 0);
            die("PIDNS execve failed\n", 80);
        }
        if (gc != 2) die("PIDNS init fork did not return vpid 2\n", 81);
        int gst = 0;
        long wrc = sys6(__NR_wait4, 2, (long)&gst, 0, 0, 0, 0);
        if (wrc != 2 || ((gst >> 8) & 0xff) != 42)
            die("PIDNS init wait4(2) failed\n", 82);
        /* Check /proc/1/stat works and /proc/<parent_real_pid>/stat fails -ENOENT */
        char pbuf[64];
        if (read_file("/proc/1/stat", pbuf, sizeof(pbuf)) <= 0)
            die("PIDNS /proc/1/stat failed\n", 83);
        char hpath[64];
        const char *pfx = "/proc/";
        size_t hp = 0;
        while (pfx[hp]) { hpath[hp] = pfx[hp]; hp++; }
        char digs[16]; int dc = 0;
        unsigned long pv = (unsigned long)parent_real_pid;
        do { digs[dc++] = (char)('0' + (pv % 10)); pv /= 10; } while (pv);
        while (dc > 0) hpath[hp++] = digs[--dc];
        const char *sfx = "/stat";
        for (size_t i = 0; sfx[i]; i++) hpath[hp++] = sfx[i];
        hpath[hp] = 0;
        if (read_file(hpath, pbuf, sizeof(pbuf)) != -ENOENT)
            die("PIDNS leaked host parent /proc/<pid>/stat!\n", 84);
        sys6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
    }
    /* Parent outside PIDNS got child's real host PID (>1) and waits natively! */
    if (p7 <= 1) die("parent outside PIDNS got bad child pid\n", 85);
    if (wait_child(p7) != 0) die("CLONE_NEWPID child failed\n", 86);

    /* unshare(CLONE_NEWPID) + fork(): parent keeps real PID, child becomes PID 1 */
    long p8 = do_fork(17);
    if (p8 == 0) {
        long pre = sys6(__NR_getpid, 0, 0, 0, 0, 0, 0);
        if (sys6(__NR_unshare, 0x20000000ul /* CLONE_NEWPID */, 0, 0, 0, 0, 0) != 0)
            die("unshare(CLONE_NEWPID) failed\n", 87);
        if (sys6(__NR_getpid, 0, 0, 0, 0, 0, 0) != pre)
            die("unshare(CLONE_NEWPID) changed caller pid prematurely\n", 88);
        long c = do_fork(17);
        if (c == 0) {
            if (sys6(__NR_getpid, 0, 0, 0, 0, 0, 0) != 1 ||
                sys6(__NR_getppid, 0, 0, 0, 0, 0, 0) != 0)
                die("unshare(NEWPID)+fork child not pid=1/ppid=0\n", 89);
            sys6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
        }
        if (c <= 1 || wait_child(c) != 0)
            die("unshare(NEWPID)+fork wait failed\n", 90);
        sys6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
    }
    if (wait_child(p8) != 0) die("unshare(CLONE_NEWPID) test failed\n", 91);
    out("PIDNS_ASYMMETRIC_OK\n");

    /* ---- 7. Stage 4B: CLONE_NEWNET loopback-only + guest seccomp-BPF synergy ---- */
    long p9 = do_fork(0x40000000ul /* CLONE_NEWNET */ | 0x20000000ul /* CLONE_NEWPID */ |
                      0x10000000ul /* CLONE_NEWUSER */ | 17);
    if (p9 == 0) {
        /* 7a. Loopback IPv4 TCP bind + listen + connect works */
        long ls = sys6(__NR_socket, 2 /* AF_INET */, 1 /* SOCK_STREAM */, 0, 0, 0, 0);
        if (ls < 0) die("NEWNET socket(AF_INET) failed\n", 92);
        unsigned char sin_lo[16] = {0};
        sin_lo[0] = 2; sin_lo[1] = 0; /* AF_INET */
        sin_lo[4] = 127; sin_lo[5] = 0; sin_lo[6] = 0; sin_lo[7] = 1;
        if (sys6(__NR_bind, ls, (long)sin_lo, 16, 0, 0, 0) != 0 ||
            sys6(__NR_listen, ls, 2, 0, 0, 0, 0) != 0)
            die("NEWNET loopback bind/listen failed\n", 93);
        uint32_t slen_lo = 16;
        if (sys6(__NR_getsockname, ls, (long)sin_lo, (long)&slen_lo, 0, 0, 0) != 0)
            die("NEWNET getsockname failed\n", 94);
        long cs = sys6(__NR_socket, 2, 1, 0, 0, 0, 0);
        if (cs < 0 || sys6(__NR_connect, cs, (long)sin_lo, 16, 0, 0, 0) != 0)
            die("NEWNET loopback connect failed\n", 95);
        sys6(__NR_close, cs, 0, 0, 0, 0, 0);
        sys6(__NR_close, ls, 0, 0, 0, 0, 0);

        /* 7b. External IPv4 connect (8.8.8.8:53) MUST fail with -ENETUNREACH */
        long es = sys6(__NR_socket, 2, 2 /* SOCK_DGRAM */, 0, 0, 0, 0);
        unsigned char sin_ext[16] = {0};
        sin_ext[0] = 2; sin_ext[2] = 0; sin_ext[3] = 53;
        sin_ext[4] = 8; sin_ext[5] = 8; sin_ext[6] = 8; sin_ext[7] = 8;
        if (sys6(__NR_connect, es, (long)sin_ext, 16, 0, 0, 0) != -ENETUNREACH)
            die("NEWNET external IPv4 connect did not return ENETUNREACH\n", 96);
        sys6(__NR_close, es, 0, 0, 0, 0, 0);

        /* 7c. External IPv6 connect (2001:4860::8888:53) MUST fail with -ENETUNREACH */
        long es6 = sys6(__NR_socket, 10 /* AF_INET6 */, 2, 0, 0, 0, 0);
        if (es6 >= 0) {
            unsigned char sin6_ext[28] = {0};
            sin6_ext[0] = 10; sin6_ext[2] = 0; sin6_ext[3] = 53;
            sin6_ext[8] = 0x20; sin6_ext[9] = 0x01; sin6_ext[23] = 0x88;
            if (sys6(__NR_connect, es6, (long)sin6_ext, 28, 0, 0, 0) != -ENETUNREACH)
                die("NEWNET external IPv6 connect did not return ENETUNREACH\n", 97);
            sys6(__NR_close, es6, 0, 0, 0, 0, 0);
        }

        /* 7d. Virtual NETLINK_ROUTE loopback setup (bwrap --unshare-net):
         * socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) + bind + RTM_NEWADDR/RTM_NEWLINK + NLM_F_ACK. */
        {
            long nl = sys6(__NR_socket, 16 /* AF_NETLINK */, 3 /* SOCK_RAW */ | 02000000 /* SOCK_CLOEXEC */, 0, 0, 0, 0);
            if (nl < 0) die("NEWNET socket(NETLINK_ROUTE) failed\n", 102);
            struct { uint16_t fam, pad; uint32_t pid, groups; } nla = { 16, 0, 1, 0 };
            if (sys6(__NR_bind, nl, (long)&nla, sizeof(nla), 0, 0, 0) != 0)
                die("NEWNET bind(NETLINK_ROUTE) failed\n", 103);
            struct { uint32_t len; uint16_t type, flags; uint32_t seq, pid; } req = { 16, 20 /* RTM_NEWADDR */, 5 /* REQUEST|ACK */, 7, 1 };
            struct { uint16_t fam, pad; uint32_t pid, groups; } dst = { 16, 0, 0, 0 };
            if (sys6(__NR_sendto, nl, (long)&req, sizeof(req), 0, (long)&dst, sizeof(dst)) != (long)sizeof(req))
                die("NEWNET sendto(RTM_NEWADDR) failed\n", 104);
            unsigned char rep[64];
            long rn = sys6(__NR_recvfrom, nl, (long)rep, sizeof(rep), 0, 0, 0);
            if (rn < 20) die("NEWNET recvfrom(NLMSG_ERROR) short\n", 105);
            uint16_t rtype = *(uint16_t *)(rep + 4);
            uint32_t rseq = *(uint32_t *)(rep + 8);
            uint32_t rpid = *(uint32_t *)(rep + 12);
            int32_t rerr = *(int32_t *)(rep + 16);
            if (rtype != 2 || rseq != 7 || rpid != 1 || rerr != 0)
                die("NEWNET RTNL ACK mismatch\n", 106);
            sys6(__NR_close, nl, 0, 0, 0, 0, 0);
        }

        /* 7e. Guest seccomp-BPF synergy inside parallel namespace domain:
         * reject __NR_setpriority (140) with EPERM while keeping fast mmap & PIDNS working. */
        struct { uint16_t code; uint8_t jt, jf; uint32_t k; } filt[] = {
            { 0x20, 0, 0, 0 },              /* LD nr */
            { 0x15, 0, 1, __NR_setpriority },
            { 0x06, 0, 0, 0x00050000u | 1u }, /* SECCOMP_RET_ERRNO | EPERM */
            { 0x06, 0, 0, 0x7fff0000u },      /* SECCOMP_RET_ALLOW */
        };
        struct { uint16_t len; uint16_t pad[3]; void *filter; } prog = { 4, {0,0,0}, filt };
        sys6(__NR_prctl, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0);
        long src = sys6(__NR_seccomp, 1 /* SECCOMP_SET_MODE_FILTER */, 0, (long)&prog, 0, 0, 0);
        if (src == 0) {
            if (sys6(__NR_setpriority, 0, 0, 0, 0, 0, 0) != -EPERM)
                die("guest seccomp-BPF did not block setpriority\n", 98);
            long m = sys6(__NR_mmap, 0, 4096, 3, 0x22, -1, 0);
            if (m < 0 && m > -4096)
                die("Stage 1 fast mmap failed under guest seccomp\n", 99);
            sys6(__NR_munmap, m, 4096, 0, 0, 0, 0);
            if (sys6(__NR_getpid, 0, 0, 0, 0, 0, 0) != 1)
                die("PIDNS getpid failed under guest seccomp\n", 100);
        }
        sys6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
    }
    if (wait_child(p9) != 0) die("CLONE_NEWNET + seccomp child failed\n", 101);
    out("NETNS_SECCOMP_OK\n");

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


def main():
    loader = lib.loader()
    with tempfile.TemporaryDirectory(prefix='nsdom-', dir=lib.BUILD) as tmp:
        t = Path(tmp)
        root = t / 'root'
        scratch = t / 'scratch'
        (root / 'mnt/src_child').mkdir(parents=True)
        (root / 'mnt/sub').mkdir(parents=True)
        (root / 'mnt/sub2').mkdir(parents=True)
        (root / 'newroot/oldroot').mkdir(parents=True)
        (root / 'proc').mkdir(parents=True)
        scratch.mkdir()

        (root / 'old_marker').write_text('old-root')
        (root / 'mnt/src_child/only_child').write_text('child-ok')
        (root / 'newroot/marker').write_text('newroot-marker')

        src = t / 'probe.c'
        probe = root / 'probe'
        src.write_text(PROBE_C)
        subprocess.run([*lib.PROBE, str(src), '-o', str(probe)], check=True)
        # Copy probe inside /newroot too so execve works after chroot!
        (root / 'newroot/probe').write_bytes(probe.read_bytes())
        (root / 'newroot/probe').chmod(0o755)

        p = subprocess.run([
            str(loader),
            '--root', str(root),
            '--bind', '/proc:/proc',
            '--user', '1000:1000',
            '--emulate-mounts',
            '--mount-scratch', str(scratch),
            '--', 'probe', 'main',
        ], capture_output=True, text=True, timeout=60)
        assert p.returncode == 0, f'ns_domain failed rc={p.returncode}\nout={p.stdout}\nerr={p.stderr}'
        for m in ('USER_UTS_MNT_EXEC_OK', 'MNT_COW_BIDIR_OK', 'IPC_ABSTRACT_OK',
                  'CHROOT_PIVOT_OK', 'CLONE_THREAD_FAST_OK',
                  'PIDNS_ASYMMETRIC_OK', 'NETNS_SECCOMP_OK'):
            assert m in p.stdout, f'missing {m} in {p.stdout!r}'
        print('PASS: Stage 4A+4B namespace domains (USER/UTS/MNT-COW/IPC/chroot/pivot_root/PIDNS/NETNS/seccomp/CLONE_THREAD-fast)')

        # Guarded /proc:ro + --root-mode ro bwrap ABI checks (uid_map write under /proc:ro,
        # pivot_root root-access adoption, fchdir(oldrootfd), 300-child PIDNS slot recycling).
        pybin = str(Path(sys.executable).resolve())
        bwrap_abi_py = r'''
import os, ctypes, errno, struct
libc = ctypes.CDLL(None, use_errno=True)
SYS_clone, SYS_mount, SYS_umount2, SYS_pivot_root, SYS_unshare = 220, 40, 39, 41, 97
SYS_capget, SYS_capset, SYS_prctl, SYS_seccomp = 90, 91, 167, 277
MS_BIND, MS_REC, MS_REMOUNT, MS_RDONLY = 4096, 16384, 32, 1

# 0. Verify /proc/self/fdinfo/<fd> mnt_id matches /proc/self/mountinfo for /tmp
mi = {}
for line in open("/proc/self/mountinfo"):
    parts = line.split()
    mi[parts[4]] = int(parts[0])
tfd = os.open("/tmp", os.O_RDONLY | os.O_DIRECTORY)
fdinfo = open(f"/proc/self/fdinfo/{tfd}").read()
os.close(tfd)
mnt_lines = [l.split()[1] for l in fdinfo.splitlines() if l.startswith("mnt_id:")]
assert mnt_lines and int(mnt_lines[0]) == mi["/tmp"], (mnt_lines, mi)

# Create marker in configured /tmp bind to verify pivot_root("/tmp", ...) uncovers it at /oldroot/tmp
with open("/tmp/pivot_marker", "w") as mf:
    mf.write("UNDERLYING_TMP_OK")

# 1. Generic clone(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID|SIGCHLD, NULL) under --guard paths
pid = libc.syscall(SYS_clone, 0x30020000 | 17, 0, 0, 0, 0)
assert pid >= 0, ctypes.get_errno()
if pid == 0:
    # Raw syscall(SYS_clone) bypasses libc fork() TLS cache; verify kernel-level SYS_getpid (172) == 1
    assert libc.syscall(172) == 1, libc.syscall(172)
    proc_fd = os.open("/proc", os.O_PATH)
    # Write uid_map/setgroups/gid_map under /proc:ro
    for name, val in [("setgroups", b"deny\n"), ("uid_map", b"0 1000 1\n"), ("gid_map", b"0 1000 1\n")]:
        fd = os.open(f"/proc/self/{name}", os.O_WRONLY)
        assert os.write(fd, val) == len(val)
        os.close(fd)
    # Mount writable tmpfs over /tmp and pivot_root into it from --root-mode ro
    assert libc.syscall(SYS_mount, b"tmpfs", b"/tmp", b"tmpfs", 0, None) == 0
    os.chdir("/tmp")
    os.mkdir("newroot", 0o755)
    assert libc.syscall(SYS_mount, b"newroot", b"newroot", None, MS_BIND | MS_REC, None) == 0
    os.mkdir("oldroot", 0o755)
    assert libc.syscall(SYS_pivot_root, b"/tmp", b"oldroot") == 0
    os.chdir("/")
    # Verify underlying /tmp bind was uncovered at /oldroot/tmp after detaching staging tmpfs
    assert open("/oldroot/tmp/pivot_marker").read() == "UNDERLYING_TMP_OK"
    os.mkdir("proc", 0o755)
    assert libc.syscall(SYS_mount, b"oldroot/proc", b"proc", None, MS_BIND | MS_REC, None) == 0
    # Verify /oldroot stays read-only (monotonic)
    try:
        os.mkdir("/oldroot/should_fail", 0o755)
        raise AssertionError("oldroot should be EROFS")
    except OSError as e:
        assert e.errno == errno.EROFS, e
    # Second pivot_root(".", ".") + fchdir(oldrootfd) + umount2(".", MNT_DETACH)
    oldrootfd = os.open("/", os.O_DIRECTORY | os.O_RDONLY)
    assert libc.syscall(SYS_umount2, b"oldroot", 2) == 0
    os.chdir("/newroot")
    assert libc.syscall(SYS_pivot_root, b".", b".") == 0
    os.fchdir(oldrootfd)
    assert libc.syscall(SYS_umount2, b".", 2) == 0
    os.chdir("/")
    os.close(oldrootfd)
    # 300-child CLONE_NEWPID slot recycling (> PIDNS_MAX_SLOTS=256)
    for i in range(300):
        c = os.fork()
        if c == 0:
            assert os.getpid() == i + 2, (os.getpid(), i + 2)
            os._exit(0)
        wp, st = os.waitpid(c, 0)
        assert wp == c and st == 0, (wp, c, st)
    # Verify seccomp(SECCOMP_SET_MODE_FILTER, 0) works under --guard paths while NEW_LISTENER stays ENOSYS
    assert libc.syscall(SYS_prctl, 38, 1, 0, 0, 0) == 0
    flt = ctypes.create_string_buffer(struct.pack("<HBBI", 0x06, 0, 0, 0x7fff0000))
    prog = struct.pack("<H6xQ", 1, ctypes.addressof(flt))
    assert libc.syscall(SYS_seccomp, 1, 8, prog) == -1 and ctypes.get_errno() == errno.ENOSYS
    assert libc.syscall(SYS_seccomp, 1, 0, prog) == 0, ctypes.get_errno()
    # Verify PR_CAPBSET_DROP + capset(0) clears caps cleanly
    for cap in range(41):
        libc.syscall(SYS_prctl, 24, cap, 0, 0, 0)
    hdr = struct.pack("<Ii", 0x20080522, 0)
    zeros = bytes(24)
    assert libc.syscall(SYS_capset, hdr, zeros) == 0
    out_buf = ctypes.create_string_buffer(24)
    assert libc.syscall(SYS_capget, hdr, out_buf) == 0 and out_buf.raw == zeros
    os._exit(0)
_, st = os.waitpid(pid, 0)
assert st == 0, st
print("BWRAP_GUARDED_ABI_OK")
'''
        p2 = subprocess.run([
            str(loader),
            '--mode', 'container',
            '--root', '/',
            '--root-mode', 'ro',
            '--emulate-mounts',
            '--mount-scratch', str(scratch),
            '--guard', 'paths',
            '-v', '/proc:/proc:ro',
            '-v', f'{t}:/tmp:rw',
            '--', pybin.lstrip('/'), '-c', bwrap_abi_py,
        ], capture_output=True, text=True, timeout=60)
        assert p2.returncode == 0 and 'BWRAP_GUARDED_ABI_OK' in p2.stdout, \
            f'bwrap guarded ABI failed rc={p2.returncode}\nout={p2.stdout}\nerr={p2.stderr}'
        print('PASS: Stage 4B guarded bwrap ABI (clone(CLONE_NEW*), /proc:ro uid_map, pivot_root RO/RW, fchdir(oldrootfd), 300-child PIDNS recycling)')


if __name__ == '__main__':
    main()
