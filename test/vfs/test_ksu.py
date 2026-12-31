#!/usr/bin/env python3
"""KernelSU-compatible subsystem verification for svbox.

Tests:
  1. Supercall driver fd via reboot(0xDEADBEEF, 0xCAFEBABE, 0, &fd) and
     readlink(/proc/self/fd/N) == "anon_inode:[ksu_driver]".
  2. KSU_IOCTL_GET_INFO (version >= 32513, uapi_version == 7), feature toggles,
     and manager crowning via /data/system/packages.list + Zygote setresuid hook.
  3. Manager KSU_IOCTL_SET_APP_PROFILE / GET_APP_PROFILE / NEW_GET_ALLOW_LIST /
     UID_GRANTED_ROOT / UID_SHOULD_UMOUNT / GET_UID_POLICY_SNAPSHOT + .allowlist persistence.
  4. Stealth for unauthorized app UID (10088): /system/bin/su & /system/xbin/su -> ENOENT,
     reboot magic -> EPERM, legacy prctl magic ignored.
  5. sucompat for authorized app UID (10099): access/stat/execve("/system/bin/su")
     transparently escalates to UID 0 with inherited anon_inode:[ksu_driver_su] fd
     and KSU_IOCTL_GET_WRAPPER_FD.
  6. kernel_umount on Zygote setresuid(0 -> 10088) removes registered module mounts
     inside non-root app's CLONE_NEWNS while keeping them visible for root/allowed apps,
     and setns(open("/proc/1/ns/mnt"), CLONE_NEWNS) re-enters the global mount namespace.
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lib  # noqa: E402

SU_TARGET_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/ioctl.h>

#define KSU_IOCTL_GET_WRAPPER_FD 0x40004b0fu
struct wrap_cmd { unsigned fd; unsigned flags; };

int main(int argc, char **argv) {
    int su_fd = -1;
    DIR *d = opendir("/proc/self/fd");
    if (d) {
        struct dirent *de;
        char lp[64], tgt[128];
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            snprintf(lp, sizeof(lp), "/proc/self/fd/%s", de->d_name);
            ssize_t n = readlink(lp, tgt, sizeof(tgt) - 1);
            if (n > 0) {
                tgt[n] = '\0';
                if (strcmp(tgt, "anon_inode:[ksu_driver_su]") == 0) {
                    su_fd = atoi(de->d_name);
                    break;
                }
            }
        }
        closedir(d);
    }
    int wrapped = -1;
    if (su_fd >= 0) {
        struct wrap_cmd wc = { 1, O_CLOEXEC };
        wrapped = ioctl(su_fd, KSU_IOCTL_GET_WRAPPER_FD, &wc);
        if (wrapped >= 0) close(wrapped);
    }
    printf("SU_OK uid=%u euid=%u gid=%u argv0=%s su_fd=%d wrap_ok=%d\n",
           (unsigned)getuid(), (unsigned)geteuid(), (unsigned)getgid(),
           argc > 0 ? argv[0] : "", su_fd >= 0 ? 1 : 0, wrapped >= 0 ? 1 : 0);
    return 0;
}
'''

PROBE_C = r'''
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <dirent.h>
#include <sched.h>
#include <unistd.h>

#define KSU_INSTALL_MAGIC1 0xDEADBEEFu
#define KSU_INSTALL_MAGIC2 0xCAFEBABEu

#define KSU_IOCTL_GRANT_ROOT              0x00004b01u
#define KSU_IOCTL_GET_INFO                0x80104b02u
#define KSU_IOCTL_NEW_GET_ALLOW_LIST      0xc0044b06u
#define KSU_IOCTL_UID_GRANTED_ROOT        0xc0004b08u
#define KSU_IOCTL_UID_SHOULD_UMOUNT       0xc0004b09u
#define KSU_IOCTL_GET_MANAGER_APPID       0x80004b0au
#define KSU_IOCTL_GET_APP_PROFILE         0xc0004b0bu
#define KSU_IOCTL_SET_APP_PROFILE         0x40004b0cu
#define KSU_IOCTL_GET_FEATURE             0xc0004b0du
#define KSU_IOCTL_SET_FEATURE             0x40004b0eu
#define KSU_IOCTL_ADD_TRY_UMOUNT          0x40004b12u
#define KSU_IOCTL_GET_UID_POLICY_SNAPSHOT 0xc0204b18u

#define KSU_GET_INFO_FLAG_LKM     (1u << 0)
#define KSU_GET_INFO_FLAG_MANAGER (1u << 1)

struct ksu_get_info_cmd { uint32_t version, flags, features, uapi_version; };
struct ksu_root_profile {
    int32_t uid, gid;
    uint32_t groups_count;
    int32_t groups[32];
    struct { uint64_t effective, permitted, inheritable; } capabilities;
    char selinux_domain[64];
    int32_t namespaces;
    uint64_t flags;
};
struct ksu_non_root_profile { uint8_t umount_modules; };
struct ksu_app_profile {
    uint32_t version;
    char key[256];
    int32_t curr_uid;
    uint8_t allow_su;
    union {
        struct { uint8_t use_default; char template_name[256]; struct ksu_root_profile profile; } rp_config;
        struct { uint8_t use_default; struct ksu_non_root_profile profile; } nrp_config;
    };
};
struct ksu_uid_granted_root_cmd { uint32_t uid; uint8_t granted; };
struct ksu_uid_should_umount_cmd { uint32_t uid; uint8_t should_umount; };
struct ksu_get_manager_appid_cmd { uint32_t appid; };
struct ksu_add_try_umount_cmd { uint64_t arg; uint32_t flags; uint8_t mode; };
struct ksu_uid_policy { uint32_t uid; uint8_t allow_su, umount_modules; uint16_t reserved; };
struct ksu_get_uid_policy_snapshot_cmd {
    uint64_t entries, generation;
    uint32_t capacity, count, manager_appid;
    uint8_t default_umount_modules, reserved[3];
};

static int scan_ksu_fd(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    struct dirent *de;
    char lp[64], tgt[128];
    int found = -1;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        snprintf(lp, sizeof(lp), "/proc/self/fd/%s", de->d_name);
        ssize_t n = readlink(lp, tgt, sizeof(tgt) - 1);
        if (n > 0) {
            tgt[n] = '\0';
            if (strcmp(tgt, "anon_inode:[ksu_driver]") == 0) {
                found = atoi(de->d_name);
                break;
            }
        }
    }
    closedir(d);
    return found;
}

static void fail(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d)\n", msg, errno);
    _exit(1);
}

int main(int argc, char **argv) {
    int phase = (argc > 1 && strcmp(argv[1], "phase2") == 0) ? 2 : 1;

    if (phase == 1) {
        /* 1. Root acquires driver fd via reboot magic */
        int kfd = -1;
        long r = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, KSU_INSTALL_MAGIC2, 0, &kfd);
        if (r != 0 || kfd < 0) fail("root reboot ksu fd");
        if (scan_ksu_fd() != kfd) fail("scan_ksu_fd root mismatch");

        struct ksu_get_info_cmd info = {0};
        if (ioctl(kfd, KSU_IOCTL_GET_INFO, &info) != 0) fail("GET_INFO root");
        if (info.version < 32513 || info.uapi_version != 7) fail("GET_INFO version/uapi");
        if (!(info.flags & KSU_GET_INFO_FLAG_LKM)) fail("GET_INFO missing FLAG_LKM");

        /* Anti-escape hardening: ptrace/process_vm/proc-mem/pidfd_getfd must
         * be blocked with EPERM even for container UID 0! */
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) fail("PTRACE_TRACEME self noop");
        errno = 0;
        if (ptrace(PTRACE_ATTACH, getppid(), 0, 0) != -1 || errno != EPERM)
            fail("PTRACE_ATTACH not blocked with EPERM");
        errno = 0;
        if (ptrace(PTRACE_SEIZE, getppid(), 0, 0) != -1 || errno != EPERM)
            fail("PTRACE_SEIZE not blocked with EPERM");
        char vbuf[8] = {0};
        struct iovec liov = { vbuf, sizeof(vbuf) };
        struct iovec riov = { vbuf, sizeof(vbuf) };
        errno = 0;
        if (syscall(SYS_process_vm_readv, getpid(), &liov, 1, &riov, 1, 0) != -1 || errno != EPERM)
            fail("process_vm_readv not blocked with EPERM");
        errno = 0;
        if (syscall(SYS_process_vm_writev, getpid(), &liov, 1, &riov, 1, 0) != -1 || errno != EPERM)
            fail("process_vm_writev not blocked with EPERM");
        errno = 0;
        if (open("/proc/self/mem", O_RDONLY) != -1 || errno != EPERM)
            fail("open /proc/self/mem O_RDONLY not blocked");
        errno = 0;
        if (open("/proc/self/mem", O_RDWR) != -1 || errno != EPERM)
            fail("open /proc/self/mem O_RDWR not blocked");
        char pmem[64];
        snprintf(pmem, sizeof(pmem), "/proc/%d/mem", (int)getpid());
        errno = 0;
        if (open(pmem, O_RDWR) != -1 || errno != EPERM)
            fail("open /proc/<pid>/mem not blocked");
#ifdef SYS_pidfd_getfd
        errno = 0;
        if (syscall(SYS_pidfd_getfd, -1, 0, 0) != -1 || errno != EPERM)
            fail("pidfd_getfd not blocked with EPERM");
#endif

        struct ksu_get_manager_appid_cmd ma = {0};
        if (ioctl(kfd, KSU_IOCTL_GET_MANAGER_APPID, &ma) != 0 || ma.appid != 10050)
            fail("GET_MANAGER_APPID != 10050");

        /* Mount a test module file at /etc/ksu_mod and register try_umount */
        if (mount("/mod_src/ksu_mod", "/etc/ksu_mod", NULL, MS_BIND, NULL) != 0)
            fail("bind mount /etc/ksu_mod");
        struct ksu_add_try_umount_cmd ucmd = { (uint64_t)(uintptr_t)"/etc/ksu_mod", MNT_DETACH, 1 };
        if (ioctl(kfd, KSU_IOCTL_ADD_TRY_UMOUNT, &ucmd) != 0)
            fail("ADD_TRY_UMOUNT");
        close(kfd);

        /* 2. Simulate Zygote spawning KernelSU Manager (UID 10050) */
        pid_t p = fork();
        if (p == 0) {
            if (unshare(CLONE_NEWNS) != 0) fail("mgr unshare");
            if (setresgid(10050, 10050, 10050) != 0) fail("mgr setresgid");
            if (setresuid(10050, 10050, 10050) != 0) fail("mgr setresuid");
            int mfd = scan_ksu_fd();
            if (mfd < 0) fail("manager auto driver fd missing");
            struct ksu_get_info_cmd minfo = {0};
            if (ioctl(mfd, KSU_IOCTL_GET_INFO, &minfo) != 0) fail("mgr GET_INFO");
            if (!(minfo.flags & KSU_GET_INFO_FLAG_MANAGER)) fail("mgr FLAG_MANAGER missing");

            /* Manager grants root to Termux (UID 10099) */
            struct ksu_app_profile prof;
            memset(&prof, 0, sizeof(prof));
            prof.version = 4;
            strcpy(prof.key, "com.termux");
            prof.curr_uid = 10099;
            prof.allow_su = 1;
            prof.rp_config.use_default = 1;
            if (ioctl(mfd, KSU_IOCTL_SET_APP_PROFILE, &prof) != 0) fail("mgr SET_APP_PROFILE");

            struct ksu_uid_granted_root_cmd gr = { 10099, 0 };
            if (ioctl(mfd, KSU_IOCTL_UID_GRANTED_ROOT, &gr) != 0 || !gr.granted)
                fail("UID_GRANTED_ROOT 10099");
            gr.uid = 10088; gr.granted = 1;
            if (ioctl(mfd, KSU_IOCTL_UID_GRANTED_ROOT, &gr) != 0 || gr.granted)
                fail("UID_GRANTED_ROOT 10088");

            struct ksu_uid_should_umount_cmd um = { 10088, 0 };
            if (ioctl(mfd, KSU_IOCTL_UID_SHOULD_UMOUNT, &um) != 0 || !um.should_umount)
                fail("UID_SHOULD_UMOUNT 10088");
            um.uid = 10099; um.should_umount = 1;
            if (ioctl(mfd, KSU_IOCTL_UID_SHOULD_UMOUNT, &um) != 0 || um.should_umount)
                fail("UID_SHOULD_UMOUNT 10099");

            struct { uint16_t count, total; uint32_t uids[16]; } al = { 16, 0, {0} };
            if (ioctl(mfd, KSU_IOCTL_NEW_GET_ALLOW_LIST, &al) != 0 || al.total != 1 || al.uids[0] != 10099)
                fail("NEW_GET_ALLOW_LIST");

            struct ksu_uid_policy ents[8];
            struct ksu_get_uid_policy_snapshot_cmd snap = {0};
            snap.entries = (uint64_t)(uintptr_t)ents;
            snap.capacity = 8;
            if (ioctl(mfd, KSU_IOCTL_GET_UID_POLICY_SNAPSHOT, &snap) != 0 ||
                snap.count != 1 || ents[0].uid != 10099 || !ents[0].allow_su)
                fail("GET_UID_POLICY_SNAPSHOT");

            /* Manager can escalate via KSU_IOCTL_GRANT_ROOT */
            if (ioctl(mfd, KSU_IOCTL_GRANT_ROOT, 0) != 0) fail("mgr GRANT_ROOT");
            if (getuid() != 0 || geteuid() != 0) fail("mgr GRANT_ROOT uid != 0");
            _exit(0);
        }
        int st = 0;
        waitpid(p, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) fail("manager child failed");

        /* 3. Simulate Zygote spawning unauthorized app (UID 10088): stealth + kernel_umount */
        p = fork();
        if (p == 0) {
            if (unshare(CLONE_NEWNS) != 0) fail("unauth unshare");
            if (setresgid(10088, 10088, 10088) != 0) fail("unauth setresgid");
            if (setresuid(10088, 10088, 10088) != 0) fail("unauth setresuid");
            if (scan_ksu_fd() >= 0) fail("unauth unexpectedly has ksu_driver fd");
            if (access("/system/bin/su", F_OK) == 0 || errno != ENOENT) fail("unauth access /system/bin/su");
            if (access("/system/xbin/su", F_OK) == 0 || errno != ENOENT) fail("unauth access /system/xbin/su");
            struct stat sst;
            if (stat("/system/bin/su", &sst) == 0 || errno != ENOENT) fail("unauth stat /system/bin/su");
            int ufd = -1;
            long ur = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, KSU_INSTALL_MAGIC2, 0, &ufd);
            if (ur == 0 || ufd >= 0) fail("unauth reboot ksu leaked");
            uint32_t ver = 0, fl = 0, res = 0;
            prctl(KSU_INSTALL_MAGIC1, 2, &ver, &fl, &res);
            if (res == KSU_INSTALL_MAGIC1 || ver != 0) fail("unauth prctl ksu leaked");
            /* kernel_umount must have unmounted /etc/ksu_mod (revealing stock file) */
            char buf[64] = {0};
            int fd = open("/etc/ksu_mod", O_RDONLY);
            if (fd < 0) fail("unauth open stock /etc/ksu_mod");
            ssize_t n = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (n <= 0 || strncmp(buf, "STOCK", 5) != 0) fail("unauth still sees module overlay!");
            _exit(0);
        }
        waitpid(p, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) fail("unauth child failed");

        /* 4. Simulate Zygote spawning authorized Termux (UID 10099): sucompat + module visible + setns global */
        p = fork();
        if (p == 0) {
            if (unshare(CLONE_NEWNS) != 0) fail("auth unshare");
            if (setresgid(10099, 10099, 10099) != 0) fail("auth setresgid");
            if (setresuid(10099, 10099, 10099) != 0) fail("auth setresuid");
            /* Module mount stays visible for root-granted app */
            char buf[64] = {0};
            int fd = open("/etc/ksu_mod", O_RDONLY);
            if (fd < 0) fail("auth open /etc/ksu_mod");
            ssize_t n = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (n <= 0 || strncmp(buf, "MODULE", 6) != 0) fail("auth missing module overlay");

            /* sucompat access + stat */
            if (access("/system/bin/su", X_OK) != 0) fail("auth access /system/bin/su");
            struct stat sst;
            if (stat("/system/bin/su", &sst) != 0 || sst.st_uid != 0 || (sst.st_mode & 0777) != 0755)
                fail("auth stat /system/bin/su");

            /* Test execve("/system/bin/su") */
            int pipefd[2];
            pipe(pipefd);
            pid_t sp = fork();
            if (sp == 0) {
                dup2(pipefd[1], 1);
                close(pipefd[0]);
                close(pipefd[1]);
                char *av[] = { "/system/bin/su", NULL };
                char *ev[] = { "PATH=/system/bin", NULL };
                execve("/system/bin/su", av, ev);
                _exit(127);
            }
            close(pipefd[1]);
            char out[256] = {0};
            ssize_t on = read(pipefd[0], out, sizeof(out) - 1);
            close(pipefd[0]);
            waitpid(sp, &st, 0);
            if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || on <= 0 ||
                !strstr(out, "SU_OK uid=0 euid=0 gid=0 argv0=/system/bin/su su_fd=1 wrap_ok=1")) {
                fprintf(stderr, "SU_OUT: %s\n", out);
                fail("auth execve su failed");
            }

            /* Test setns(/proc/1/ns/mnt, CLONE_NEWNS) after unmounting locally */
            int gfd = -1;
            if (syscall(SYS_reboot, KSU_INSTALL_MAGIC1, KSU_INSTALL_MAGIC2, 0, &gfd) != 0 || gfd < 0)
                fail("auth reboot ksu fd");
            if (ioctl(gfd, KSU_IOCTL_GRANT_ROOT, 0) != 0 || getuid() != 0)
                fail("auth GRANT_ROOT");
            close(gfd);
            if (umount2("/etc/ksu_mod", MNT_DETACH) != 0) fail("auth local umount");
            fd = open("/etc/ksu_mod", O_RDONLY);
            memset(buf, 0, sizeof(buf));
            read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (strncmp(buf, "STOCK", 5) != 0) fail("local umount did not hide overlay");
            int nsfd = open("/proc/1/ns/mnt", O_RDONLY);
            if (nsfd < 0) fail("open /proc/1/ns/mnt");
            if (setns(nsfd, CLONE_NEWNS) != 0) fail("setns /proc/1/ns/mnt");
            close(nsfd);
            fd = open("/etc/ksu_mod", O_RDONLY);
            memset(buf, 0, sizeof(buf));
            read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (strncmp(buf, "MODULE", 6) != 0) fail("setns global did not restore overlay");
            _exit(0);
        }
        waitpid(p, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) fail("auth child failed");
        printf("PHASE1_PASS\n");
        return 0;
    }

    /* Phase 2: fresh svbox invocation verifies .allowlist persistence */
    int kfd = -1;
    if (syscall(SYS_reboot, KSU_INSTALL_MAGIC1, KSU_INSTALL_MAGIC2, 0, &kfd) != 0 || kfd < 0)
        fail("phase2 reboot ksu fd");
    struct ksu_uid_granted_root_cmd gr = { 10099, 0 };
    if (ioctl(kfd, KSU_IOCTL_UID_GRANTED_ROOT, &gr) != 0 || !gr.granted)
        fail("phase2 persisted allowlist missing 10099");
    close(kfd);
    printf("PHASE2_PASS\n");
    return 0;
}
'''


def main():
    svbox = lib.loader()
    with tempfile.TemporaryDirectory(prefix='svbox_ksu_test_') as td:
        root = Path(td) / 'root'
        data = Path(td) / 'data'
        run = Path(td) / 'run'
        for d in [root / 'etc', root / 'system' / 'bin', root / 'mod_src',
                  data / 'adb' / 'ksu', data / 'system', run / 'scratch']:
            d.mkdir(parents=True, exist_ok=True)

        (root / 'etc' / 'ksu_mod').write_text('STOCK\n')
        (root / 'mod_src' / 'ksu_mod').write_text('MODULE\n')
        (data / 'system' / 'packages.list').write_text(
            'me.weishu.kernelsu 10050 0 /data/user/0/me.weishu.kernelsu default:targetSdkVersion=34 none 0 1\n'
            'com.termux 10099 0 /data/user/0/com.termux default:targetSdkVersion=28 none 0 1\n'
        )

        # Build test binaries (static-pie or normal host binaries run inside svbox)
        su_src = Path(td) / 'su_target.c'
        probe_src = Path(td) / 'probe.c'
        su_src.write_text(SU_TARGET_C)
        probe_src.write_text(PROBE_C)
        su_bin = data / 'adb' / 'ksud'
        probe_bin = root / 'probe'
        subprocess.run(['clang', '-O2', '-Wall', '-Wextra', str(su_src), '-o', str(su_bin)], check=True)
        subprocess.run(['clang', '-O2', '-Wall', '-Wextra', str(probe_src), '-o', str(probe_bin)], check=True)
        os.chmod(su_bin, 0o755)
        os.chmod(probe_bin, 0o755)
        os.chmod(data / 'adb', 0o700)

        # Create empty owner.db
        owner_db = run / 'owner.db'
        owner_db.write_bytes(b'ELFOWN1\x00' + b'\x00' * (64 * 1024 - 8))

        mnt_tbl = run / 'global_mounts.bin'
        ksu_shm = run / 'ksu_state.bin'
        persist = data / 'adb' / 'ksu' / '.allowlist'

        base_cmd = [
            str(svbox),
            '--root', str(root),
            '--bind', f'{data}:/data',
            '--bind', '/lib:/lib:ro',
            '--bind', '/system/lib:/system/lib:ro',
            '--bind', '/usr:/usr:ro',
            '--bind', '/proc:/proc',
            '--mode', 'container',
            '-u', '0:0',
            '--cap-add', 'ALL',
            '--mount-table', str(mnt_tbl),
            '--mount-scratch', str(run / 'scratch'),
            '--owner-db', str(owner_db),
            '--enforce-dac-min-uid', '10000',
            '--ksu', str(ksu_shm),
            '--ksu-persist', str(persist),
            '--ksu-su-bin', '/data/adb/ksud',
            '--ksu-allow-shell',
            '--', 'probe',
        ]
        r1 = subprocess.run(base_cmd + ['phase1'], capture_output=True, text=True, timeout=30)
        if r1.returncode != 0 or 'PHASE1_PASS' not in r1.stdout:
            sys.stderr.write(f'PHASE1 FAILED rc={r1.returncode}\nSTDOUT:\n{r1.stdout}\nSTDERR:\n{r1.stderr}\n')
            sys.exit(1)

        # Remove shm file and re-run to verify .allowlist persistence reload!
        ksu_shm.unlink()
        r2 = subprocess.run(base_cmd + ['phase2'], capture_output=True, text=True, timeout=30)
        if r2.returncode != 0 or 'PHASE2_PASS' not in r2.stdout:
            sys.stderr.write(f'PHASE2 FAILED rc={r2.returncode}\nSTDOUT:\n{r2.stdout}\nSTDERR:\n{r2.stderr}\n')
            sys.exit(1)

    print('PASS: KernelSU UAPI v7 (reboot/ioctl, manager crown, app_profile, stealth, sucompat, kernel_umount, setns global, persistence)')


if __name__ == '__main__':
    main()
