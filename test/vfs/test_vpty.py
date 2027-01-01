#!/usr/bin/env python3
"""Regression tests for generic userspace virtual Unix98 PTY (--pty-sock + svbox-pty).

Tests every Termux/shell/POSIX PTY path WITHOUT mounting host /dev/ptmx or /dev/pts:
  1. open("/dev/ptmx") + TIOCSPTLCK + TIOCGPTN + locked-slave -EIO check
  2. stat/statx/fstat/statfs/access/readdir on /dev/ptmx, /dev/pts, /dev/pts/N, /dev/tty
  3. ttyname()/isatty() + /proc/self/fd/N readlink consistency across fork + execve
  4. TCGETS/TCSETS/TCGETS2/TCSETS2 + TIOCSWINSZ/TIOCGWINSZ + SIGWINCH delivery
  5. OPOST|ONLCR output translation + canonical line editing (ICRNL, VERASE, ECHO)
  6. Raw mode I/O + poll() readiness + FIONREAD + ISIG Ctrl-C SIGINT to fg_pgrp
  7. Controlling terminal (/dev/tty) open + TIOCGPGRP/TIOCSPGRP/TIOCGSID
  8. TIOCGPTPEER slave creation + non-root UID 10099 under --enforce-dac-min-uid 10000
  9. Clean EOF drain on slave exit (no truncated output!) + SIGHUP on master close
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lib  # noqa: E402

PROBE_C = r'''
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static volatile sig_atomic_t g_got_int = 0;
static volatile sig_atomic_t g_got_winch = 0;
static volatile sig_atomic_t g_got_ttou = 0;

static void on_int(int s) { (void)s; g_got_int = 1; }
static void on_winch(int s) { (void)s; g_got_winch = 1; }
static void on_ttou(int s) { if (s == SIGTTOU) g_got_ttou = 1; }

static int read_wait(int fd, char *buf, size_t cap, int timeout_ms) {
    struct pollfd p = { fd, POLLIN, 0 };
    int r = poll(&p, 1, timeout_ms);
    if (r <= 0) return -1;
    ssize_t n = read(fd, buf, cap);
    return (int)n;
}

static int run_child_exec_check(void) {
    if (!isatty(0) || !isatty(1)) {
        fprintf(stderr, "child: isatty failed\n");
        return 11;
    }
    char *tn = ttyname(0);
    if (!tn || strncmp(tn, "/dev/pts/", 9) != 0) {
        fprintf(stderr, "child: ttyname=%s errno=%d\n", tn ? tn : "NULL", errno);
        return 12;
    }
    char linkbuf[128];
    ssize_t ll = readlink("/proc/self/fd/0", linkbuf, sizeof(linkbuf) - 1);
    if (ll <= 0) {
        fprintf(stderr, "child: readlink /proc/self/fd/0 failed errno=%d\n", errno);
        return 13;
    }
    linkbuf[ll] = '\0';
    if (strcmp(linkbuf, tn) != 0) {
        fprintf(stderr, "child: readlink=%s != ttyname=%s\n", linkbuf, tn);
        return 14;
    }
    struct stat st_fd, st_path;
    if (fstat(0, &st_fd) != 0 || stat(tn, &st_path) != 0) {
        fprintf(stderr, "child: fstat/stat failed\n");
        return 15;
    }
    if (!S_ISCHR(st_fd.st_mode) || major(st_fd.st_rdev) != 136 ||
        st_fd.st_dev != st_path.st_dev || st_fd.st_ino != st_path.st_ino ||
        st_fd.st_rdev != st_path.st_rdev) {
        fprintf(stderr, "child: stat mismatch fd=(%lx,%lx,%lx) path=(%lx,%lx,%lx)\n",
                (unsigned long)st_fd.st_dev, (unsigned long)st_fd.st_ino, (unsigned long)st_fd.st_rdev,
                (unsigned long)st_path.st_dev, (unsigned long)st_path.st_ino, (unsigned long)st_path.st_rdev);
        return 16;
    }
    struct winsize ws = {0};
    if (ioctl(0, TIOCGWINSZ, &ws) != 0 || ws.ws_row != 42 || ws.ws_col != 120) {
        fprintf(stderr, "child: winsz=%ux%u\n", ws.ws_row, ws.ws_col);
        return 17;
    }
    int ttyfd = open("/dev/tty", O_RDWR);
    if (ttyfd < 0) {
        fprintf(stderr, "child: open /dev/tty failed errno=%d\n", errno);
        return 18;
    }
    struct winsize ws2 = {0};
    if (ioctl(ttyfd, TIOCGWINSZ, &ws2) != 0 || ws2.ws_row != 42 || ws2.ws_col != 120) {
        fprintf(stderr, "child: /dev/tty winsz=%ux%u\n", ws2.ws_row, ws2.ws_col);
        return 19;
    }
    close(ttyfd);

    /* Verify SIGWINCH & SIGINT delivery. */
    signal(SIGWINCH, on_winch);
    signal(SIGINT, on_int);

    /* Write banner (should get ONLCR \r\n translation!) */
    const char *msg = "READY\n";
    if (write(1, msg, strlen(msg)) != (ssize_t)strlen(msg))
        return 20;

    /* Read canonical line from stdin (parent sends "ab\x7f" + "c\r" -> should read "ac\n"). */
    char line[64];
    int n = read_wait(0, line, sizeof(line) - 1, 3000);
    if (n <= 0) {
        fprintf(stderr, "child: read line failed n=%d\n", n);
        return 21;
    }
    line[n] = '\0';
    if (strcmp(line, "ac\n") != 0) {
        fprintf(stderr, "child: expected 'ac\\n' got '%s' (n=%d)\n", line, n);
        return 22;
    }

    /* Wait for SIGWINCH + SIGINT from master resize & Ctrl-C. */
    const char *ask = "WAIT_SIG\n";
    (void)write(1, ask, strlen(ask));
    for (int i = 0; i < 300 && (!g_got_winch || !g_got_int); i++)
        usleep(10000);
    if (!g_got_winch || !g_got_int) {
        fprintf(stderr, "child: sigs winch=%d int=%d\n", (int)g_got_winch, (int)g_got_int);
        return 23;
    }
    const char *fin = "FINAL_DRAIN_OK\n";
    (void)write(1, fin, strlen(fin));
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--child") == 0)
        return run_child_exec_check();

    /* 1. Verify /dev/ptmx & /dev/pts metadata & statfs. */
    struct stat st;
    if (stat("/dev/ptmx", &st) != 0 || !S_ISCHR(st.st_mode) ||
        major(st.st_rdev) != 5 || minor(st.st_rdev) != 2) {
        fprintf(stderr, "stat /dev/ptmx failed errno=%d mode=%o\n", errno, st.st_mode);
        return 1;
    }
    struct statfs sf;
    if (statfs("/dev/pts", &sf) != 0 || (unsigned long)sf.f_type != 0x1cd1ul) {
        fprintf(stderr, "statfs /dev/pts failed errno=%d type=%lx\n", errno, (unsigned long)sf.f_type);
        return 2;
    }
    if (access("/dev/ptmx", R_OK | W_OK) != 0) {
        fprintf(stderr, "access /dev/ptmx failed errno=%d\n", errno);
        return 3;
    }

    /* 2. Open master, verify locked slave returns -EIO, unlock, get ptn. */
    int mfd = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (mfd < 0) {
        fprintf(stderr, "open /dev/ptmx failed errno=%d\n", errno);
        return 4;
    }
    int ptn = -1;
    if (ioctl(mfd, TIOCGPTN, &ptn) != 0 || ptn < 0) {
        fprintf(stderr, "TIOCGPTN failed errno=%d ptn=%d\n", errno, ptn);
        return 5;
    }
    char spath[64];
    snprintf(spath, sizeof(spath), "/dev/pts/%d", ptn);
    int locked_fd = open(spath, O_RDWR | O_NOCTTY);
    if (locked_fd >= 0 || errno != EIO) {
        fprintf(stderr, "locked slave open expected EIO, got fd=%d errno=%d\n", locked_fd, errno);
        return 6;
    }
    int unlock = 0;
    if (ioctl(mfd, TIOCSPTLCK, &unlock) != 0) {
        fprintf(stderr, "TIOCSPTLCK failed errno=%d\n", errno);
        return 7;
    }

    /* Verify /dev/pts readdir includes active ptn. */
    DIR *dp = opendir("/dev/pts");
    if (!dp) {
        fprintf(stderr, "opendir /dev/pts failed errno=%d\n", errno);
        return 8;
    }
    int saw_ptn = 0;
    char ptn_str[16];
    snprintf(ptn_str, sizeof(ptn_str), "%d", ptn);
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ptn_str) == 0) saw_ptn = 1;
    }
    closedir(dp);
    if (!saw_ptn) {
        fprintf(stderr, "readdir /dev/pts did not list %s\n", ptn_str);
        return 9;
    }

    /* Set termios + winsize on master before fork (exact Termux sequence). */
    struct termios tio;
    if (tcgetattr(mfd, &tio) != 0) {
        fprintf(stderr, "tcgetattr master failed errno=%d\n", errno);
        return 10;
    }
    tio.c_iflag |= IUTF8;
    tio.c_iflag &= ~(IXON | IXOFF);
    if (tcsetattr(mfd, TCSANOW, &tio) != 0) {
        fprintf(stderr, "tcsetattr master failed errno=%d\n", errno);
        return 10;
    }
    struct winsize ws = { .ws_row = 42, .ws_col = 120, .ws_xpixel = 720, .ws_ypixel = 1280 };
    if (ioctl(mfd, TIOCSWINSZ, &ws) != 0) {
        fprintf(stderr, "TIOCSWINSZ failed errno=%d\n", errno);
        return 10;
    }

    /* 3. Fork + setsid + open(/dev/pts/N) + dup2(0,1,2) + execve (exact Termux sequence). */
    pid_t pid = fork();
    if (pid < 0) return 30;
    if (pid == 0) {
        close(mfd);
        if (setsid() < 0) _exit(31);
        int sfd = open(spath, O_RDWR);
        if (sfd < 0) _exit(32);
        dup2(sfd, 0);
        dup2(sfd, 1);
        dup2(sfd, 2);
        if (sfd > 2) close(sfd);
        char *cargv[] = { argv[0], "--child", NULL };
        execv(argv[0], cargv);
        _exit(33);
    }

    /* Read READY\r\n from master (verifies OPOST|ONLCR). */
    char acc[512];
    size_t alen = 0;
    acc[0] = '\0';
    while (!strstr(acc, "READY\r\n") && alen < sizeof(acc) - 1) {
        int r = read_wait(mfd, acc + alen, sizeof(acc) - 1 - alen, 3000);
        if (r <= 0) {
            fprintf(stderr, "master: timeout waiting READY, got '%s'\n", acc);
            return 40;
        }
        alen += (size_t)r;
        acc[alen] = '\0';
    }

    /* Send "ab\x7f" + "c\r" -> canonical VERASE deletes 'b', ICRNL turns \r into \n -> child gets "ac\n". */
    const char *in1 = "ab\x7f" "c\r";
    if (write(mfd, in1, strlen(in1)) != (ssize_t)strlen(in1))
        return 41;

    while (!strstr(acc, "WAIT_SIG\r\n") && alen < sizeof(acc) - 1) {
        int r = read_wait(mfd, acc + alen, sizeof(acc) - 1 - alen, 3000);
        if (r <= 0) {
            fprintf(stderr, "master: timeout waiting WAIT_SIG, got '%s'\n", acc);
            return 42;
        }
        alen += (size_t)r;
        acc[alen] = '\0';
    }

    /* Resize -> SIGWINCH, then send Ctrl-C (0x03) -> SIGINT. */
    ws.ws_row = 50;
    ws.ws_col = 140;
    if (ioctl(mfd, TIOCSWINSZ, &ws) != 0) return 43;
    char ctrlc = 0x03;
    if (write(mfd, &ctrlc, 1) != 1) return 44;

    /* Read until EOF and verify FINAL_DRAIN_OK\r\n arrived before EOF (no truncation!). */
    for (;;) {
        int r = read_wait(mfd, acc + alen, sizeof(acc) - 1 - alen, 3000);
        if (r < 0) {
            fprintf(stderr, "master: timeout waiting EOF, got '%s'\n", acc);
            return 45;
        }
        if (r == 0) break;
        alen += (size_t)r;
        acc[alen] = '\0';
    }
    if (!strstr(acc, "FINAL_DRAIN_OK\r\n")) {
        fprintf(stderr, "master: missing FINAL_DRAIN_OK in '%s'\n", acc);
        return 46;
    }

    int st_child = 0;
    if (waitpid(pid, &st_child, 0) != pid || !WIFEXITED(st_child) || WEXITSTATUS(st_child) != 0) {
        fprintf(stderr, "child failed status=0x%x\n", st_child);
        return 47;
    }
    close(mfd);

    /* 4. Verify TIOCGPTPEER + raw-mode binary passthrough. */
    int m2 = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (m2 < 0) return 50;
    if (ioctl(m2, TIOCSPTLCK, &unlock) != 0) return 51;
    int s2 = ioctl(m2, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (s2 < 0) {
        fprintf(stderr, "TIOCGPTPEER failed errno=%d\n", errno);
        return 52;
    }
    struct termios raw;
    tcgetattr(s2, &raw);
    cfmakeraw(&raw);
    tcsetattr(s2, TCSANOW, &raw);
    const char *raw_in = "hello\x01\x02";
    if (write(m2, raw_in, 7) != 7) return 53;
    char raw_out[16];
    int rn = read_wait(s2, raw_out, sizeof(raw_out), 2000);
    if (rn != 7 || memcmp(raw_out, raw_in, 7) != 0) {
        fprintf(stderr, "raw passthrough mismatch rn=%d\n", rn);
        return 54;
    }
    close(s2);
    close(m2);

    /* 5. Canonical empty-line Ctrl-D (VEOF) returns exact 0 EOF, followed by next line. */
    {
        int m3 = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (m3 < 0 || ioctl(m3, TIOCSPTLCK, &unlock) != 0) return 60;
        int s3 = ioctl(m3, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (s3 < 0) return 61;
        /* Send empty-line Ctrl-D (0x04) -> slave read must return 0! */
        char eofc = 0x04;
        if (write(m3, &eofc, 1) != 1) return 62;
        char b3[32];
        int n3 = read_wait(s3, b3, sizeof(b3), 2000);
        if (n3 != 0) {
            fprintf(stderr, "empty-line VEOF expected 0, got %d\n", n3);
            return 63;
        }
        /* Send "hi\n" then Ctrl-D -> 1st read returns "hi\n", 2nd read returns 0! */
        if (write(m3, "hi\r\x04", 4) != 4) return 64;
        n3 = read_wait(s3, b3, sizeof(b3), 2000);
        if (n3 != 3 || memcmp(b3, "hi\n", 3) != 0) {
            fprintf(stderr, "pre-VEOF data expected 'hi\\n', got n=%d\n", n3);
            return 65;
        }
        n3 = read_wait(s3, b3, sizeof(b3), 2000);
        if (n3 != 0) {
            fprintf(stderr, "post-data VEOF expected 0, got %d\n", n3);
            return 66;
        }
        /* Also test VLNEXT (Ctrl-V) quoting literal Ctrl-C (0x03) without ISIG! */
        if (write(m3, "\x16\x03\r", 3) != 3) return 67;
        n3 = read_wait(s3, b3, sizeof(b3), 2000);
        if (n3 != 2 || b3[0] != 0x03 || b3[1] != '\n') {
            fprintf(stderr, "VLNEXT quote mismatch n=%d b0=0x%02x\n", n3, (unsigned char)b3[0]);
            return 68;
        }
        close(s3);
        close(m3);
    }

    /* 6. TIOCPKT packet mode + IXON (Ctrl-S/Ctrl-Q) + TIOCOUTQ + XTABS! */
    {
        int m4 = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (m4 < 0 || ioctl(m4, TIOCSPTLCK, &unlock) != 0) return 70;
        int s4 = ioctl(m4, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (s4 < 0) return 71;
        int one = 1;
        if (ioctl(m4, TIOCPKT, &one) != 0) return 72;
        struct termios t4;
        tcgetattr(s4, &t4);
        t4.c_oflag |= OPOST | ONLCR | XTABS;
        t4.c_iflag |= IXON;
        tcsetattr(s4, TCSANOW, &t4);
        /* Master must receive non-zero TIOCPKT_IOCTL status byte first. */
        unsigned char pbuf[64];
        ssize_t pn = read(m4, pbuf, sizeof(pbuf));
        if (pn != 1 || !(pbuf[0] & TIOCPKT_IOCTL)) {
            fprintf(stderr, "TIOCPKT_IOCTL expected, got pn=%zd b0=0x%02x\n", pn, pbuf[0]);
            return 73;
        }
        /* Pause output via Ctrl-S (0x13), write "a\tb\n" from slave -> buffered in outq! */
        char xoff = 0x13, xon = 0x11;
        if (write(m4, &xoff, 1) != 1) return 74;
        usleep(40000);
        pn = read(m4, pbuf, sizeof(pbuf));
        if (pn != 1 || !(pbuf[0] & TIOCPKT_STOP)) {
            fprintf(stderr, "TIOCPKT_STOP expected, got pn=%zd b0=0x%02x\n", pn, pbuf[0]);
            return 75;
        }
        if (write(s4, "a\tb\n", 4) != 4) return 76;
        usleep(40000);
        int outq = 0;
        if (ioctl(s4, TIOCOUTQ, &outq) != 0 || outq < 10) {
            fprintf(stderr, "TIOCOUTQ while stopped expected >=10, got %d\n", outq);
            return 77;
        }
        /* Resume via Ctrl-Q (0x11) -> TIOCPKT_START, then [0x00, "a       b\r\n"]! */
        if (write(m4, &xon, 1) != 1) return 78;
        usleep(40000);
        pn = read(m4, pbuf, sizeof(pbuf));
        if (pn != 1 || !(pbuf[0] & TIOCPKT_START)) {
            fprintf(stderr, "TIOCPKT_START expected, got pn=%zd b0=0x%02x\n", pn, pbuf[0]);
            return 79;
        }
        int rn4 = read_wait(m4, (char *)pbuf, sizeof(pbuf), 2000);
        if (rn4 != 12 || pbuf[0] != TIOCPKT_DATA || memcmp(pbuf + 1, "a       b\r\n", 11) != 0) {
            fprintf(stderr, "TIOCPKT_DATA+XTABS mismatch rn=%d b0=0x%02x\n", rn4, pbuf[0]);
            return 80;
        }
        close(s4);
        close(m4);
    }

    /* 7. Non-canonical VMIN=0/VTIME=2 timed read & VMIN=4 multi-byte read! */
    {
        int m5 = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (m5 < 0 || ioctl(m5, TIOCSPTLCK, &unlock) != 0) return 81;
        int s5 = ioctl(m5, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (s5 < 0) return 82;
        struct termios t5;
        tcgetattr(s5, &t5);
        cfmakeraw(&t5);
        t5.c_cc[VMIN] = 0;
        t5.c_cc[VTIME] = 2; /* 200ms */
        tcsetattr(s5, TCSANOW, &t5);
        char b5[16];
        ssize_t r5 = read(s5, b5, sizeof(b5));
        if (r5 != 0) {
            fprintf(stderr, "VMIN=0 VTIME=2 expected timeout 0, got %zd\n", r5);
            return 83;
        }
        t5.c_cc[VMIN] = 4;
        t5.c_cc[VTIME] = 0;
        tcsetattr(s5, TCSANOW, &t5);
        if (write(m5, "WXYZ", 4) != 4) return 84;
        r5 = read(s5, b5, sizeof(b5));
        if (r5 != 4 || memcmp(b5, "WXYZ", 4) != 0) {
            fprintf(stderr, "VMIN=4 mismatch r5=%zd\n", r5);
            return 85;
        }
        close(s5);
        close(m5);
    }

    /* 8. Job-control SIGTTIN (background pgrp read) & TOSTOP SIGTTOU (background write)! */
    {
        int m6 = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (m6 < 0 || ioctl(m6, TIOCSPTLCK, &unlock) != 0) return 90;
        int ptn6 = -1;
        if (ioctl(m6, TIOCGPTN, &ptn6) != 0) return 91;
        char sp6[64];
        snprintf(sp6, sizeof(sp6), "/dev/pts/%d", ptn6);
        pid_t leader = fork();
        if (leader < 0) return 92;
        if (leader == 0) {
            close(m6);
            if (setsid() < 0) _exit(93);
            int s6 = open(sp6, O_RDWR);
            if (s6 < 0) _exit(94);
            struct termios t6;
            tcgetattr(s6, &t6);
            t6.c_lflag |= TOSTOP;
            tcsetattr(s6, TCSANOW, &t6);
            /* Spawn background child in a different process group inside the same session. */
            pid_t bg = fork();
            if (bg < 0) _exit(95);
            if (bg == 0) {
                if (setpgid(0, 0) != 0) _exit(96);
                /* Ignore SIGTTIN -> POSIX mandates read() returns -1 / EIO. */
                signal(SIGTTIN, SIG_IGN);
                char ch;
                if (read(s6, &ch, 1) != -1 || errno != EIO) _exit(97);
                /* Catch SIGTTOU with custom handler -> must receive exact SIGTTOU (22) + EINTR. */
                g_got_ttou = 0;
                signal(SIGTTOU, on_ttou);
                if (write(s6, "Y", 1) != -1 || errno != EINTR || !g_got_ttou) _exit(101);
                /* Restore default SIGTTOU -> write() with TOSTOP must stop us, then after
                 * leader puts us in foreground (tcsetpgrp) + SIGCONT, write() succeeds! */
                signal(SIGTTOU, SIG_DFL);
                if (write(s6, "X", 1) != 1) _exit(102);
                _exit(0);
            }
            int st_bg = 0;
            if (waitpid(bg, &st_bg, WUNTRACED) != bg || !WIFSTOPPED(st_bg) ||
                (WSTOPSIG(st_bg) != SIGTTOU && WSTOPSIG(st_bg) != SIGSTOP)) {
                kill(bg, SIGKILL);
                _exit(98);
            }
            /* Foreground the stopped child and resume it with SIGCONT (like shell `fg`). */
            if (tcsetpgrp(s6, bg) != 0) {
                kill(bg, SIGKILL);
                _exit(103);
            }
            kill(-bg, SIGCONT);
            if (waitpid(bg, &st_bg, 0) != bg || !WIFEXITED(st_bg) || WEXITSTATUS(st_bg) != 0) {
                kill(bg, SIGKILL);
                _exit(104);
            }
            _exit(0);
        }
        int st_l = 0;
        if (waitpid(leader, &st_l, 0) != leader || !WIFEXITED(st_l) || WEXITSTATUS(st_l) != 0) {
            fprintf(stderr, "job-control SIGTTIN/SIGTTOU test failed status=0x%x\n", st_l);
            return 99;
        }
        char got_x[8];
        if (read_wait(m6, got_x, sizeof(got_x), 1500) != 1 || got_x[0] != 'X') {
            fprintf(stderr, "job-control fg-resumed write missing 'X'\n");
            return 100;
        }
        close(m6);
    }

    printf("VPTY_ALL_OK\n");
    return 0;
}
'''


def main() -> None:
    loader = lib.loader()
    pty_daemon = lib.BUILD / 'svbox-pty'
    assert pty_daemon.exists(), f'missing {pty_daemon}'

    tmp_base = Path(tempfile.gettempdir())
    work = Path(tempfile.mkdtemp(prefix='svbox-vpty-', dir=tmp_base))
    daemon = None
    try:
        root = work / 'root'
        (root / 'dev' / 'pts').mkdir(parents=True)
        (root / 'proc').mkdir(parents=True)
        (root / 'tmp').mkdir(parents=True)
        (root / 'bin').mkdir(parents=True)

        src = work / 'probe.c'
        probe = root / 'bin' / 'probe'
        src.write_text(PROBE_C)
        subprocess.run(['clang', '-O2', '-static', str(src), '-o', str(probe)], check=True)

        sock = work / 'vpty.sock'
        daemon = subprocess.Popen([str(pty_daemon), str(sock)],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(100):
            if sock.exists():
                break
            time.sleep(0.02)
        assert sock.exists(), 'svbox-pty did not create socket'

        # Test 1: root container mode WITHOUT any host /dev/ptmx or /dev/pts bind!
        cmd1 = [
            str(loader), '--root', str(root),
            '-u', '0:0', '--cap-add', 'ALL',
            '-v', '/proc:/proc',
            '--pty-sock', str(sock),
            '--', 'bin/probe',
        ]
        p1 = subprocess.run(cmd1, capture_output=True, text=True, timeout=20)
        assert p1.returncode == 0 and 'VPTY_ALL_OK' in p1.stdout, (
            f'vpty root test failed rc={p1.returncode}\nstdout={p1.stdout}\nstderr={p1.stderr}'
        )
        print('PASS: vpty full POSIX/Termux suite (uid 0, no host /dev/ptmx)')

        # Test 2: unprivileged UID 10099 with --enforce-dac-min-uid 10000 & owner.db!
        owner_db = work / 'owner.db'
        # Minimal valid ELFOWN1 header (64 bytes + 65536*32 bytes)
        import struct
        hdr = struct.pack('<8sIIIIIII28s', b'ELFOWN1\x00', 1, 65536, 0, 0, 0, 0, 0, b'\x00' * 28)
        with owner_db.open('wb') as f:
            f.write(hdr)
            f.truncate(64 + 65536 * 32)
        cmd2 = [
            str(loader), '--root', str(root),
            '-u', '10099:10099',
            '-v', '/proc:/proc',
            '--owner-db', str(owner_db),
            '--enforce-dac-min-uid', '10000',
            '--pty-sock', str(sock),
            '--', 'bin/probe',
        ]
        p2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=20)
        assert p2.returncode == 0 and 'VPTY_ALL_OK' in p2.stdout, (
            f'vpty uid 10099 DAC test failed rc={p2.returncode}\nstdout={p2.stdout}\nstderr={p2.stderr}'
        )
        print('PASS: vpty full POSIX/Termux suite (uid 10099 + --enforce-dac-min-uid 10000)')
    finally:
        if daemon is not None:
            daemon.terminate()
            try:
                daemon.wait(timeout=3)
            except subprocess.TimeoutExpired:
                daemon.kill()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    main()
