#!/usr/bin/env python3
"""Unit tests for Phase 2 unified naturally-aligned 4 GiB low-VA shared arena.

Verifies (100% generic POSIX):
  1. --hybrid-arena-min-uid gating: uid 0 does NOT allocate inside arena;
     after setresuid(10001, 10001, 10001), subsequent anonymous mmaps land
     inside a naturally 4 GiB-aligned window ((base & 0xffffffff) == 0).
  2. Page-exact munmap + partial munmap + madvise(MADV_DONTNEED) release
     physical RSS via FALLOC_FL_PUNCH_HOLE and zero-fill reused pages.
  3. Bidirectional fork() isolation: parent and child do not share mutations
     to previously mapped arena pages after non-CLONE_VM fork().
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lib  # noqa: E402

PROBE_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static long read_rss_kb(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256];
    long kb = -1;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            sscanf(line + 6, "%ld", &kb);
            break;
        }
    }
    fclose(f);
    return kb;
}

int main(void) {
    /* 1. Before setresuid(10001): uid is 0 -> arena MUST NOT activate yet. */
    void *pre = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pre == MAP_FAILED) { perror("pre mmap"); return 1; }
    uintptr_t pre_u = (uintptr_t)pre;
    munmap(pre, 65536);

    /* 2. Switch UID to 10001 -> arena activates on next allocation. */
    if (setresuid(10001, 10001, 10001) != 0) { perror("setresuid"); return 2; }

    const size_t kTouch = 16u * 1024u * 1024u;
    void *p1 = mmap(NULL, kTouch, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p1 == MAP_FAILED) { perror("p1 mmap"); return 3; }
    uintptr_t p1_u = (uintptr_t)p1;
    uintptr_t arena_base = p1_u & ~0xffffffffull;
    if (arena_base == 0 || (arena_base & 0xffffffffull) != 0) {
        fprintf(stderr, "FAIL: p1=0x%lx not in 4GiB-aligned window\n", (unsigned long)p1_u);
        return 4;
    }
    if ((p1_u - arena_base) < (4u << 20)) {
        fprintf(stderr, "FAIL: p1=0x%lx overlaps 4MiB control area\n", (unsigned long)p1_u);
        return 5;
    }
    /* Confirm pre-UID-switch allocation was NOT inside this managed arena */
    if (pre_u >= arena_base && pre_u < arena_base + 0x100000000ull) {
        fprintf(stderr, "FAIL: pre-uid mmap 0x%lx landed in arena 0x%lx!\n",
                (unsigned long)pre_u, (unsigned long)arena_base);
        return 6;
    }
    printf("ARENA_BASE=0x%lx P1=0x%lx PRE=0x%lx\n",
           (unsigned long)arena_base, (unsigned long)p1_u, (unsigned long)pre_u);

    /* 3. Touch 16 MiB and verify madvise(MADV_DONTNEED) reclaims RSS & zeros pages. */
    long rss0 = read_rss_kb();
    memset(p1, 0x5A, kTouch);
    long rss1 = read_rss_kb();
    if (madvise(p1, kTouch, MADV_DONTNEED) != 0) { perror("madvise"); return 7; }
    long rss2 = read_rss_kb();
    /* Verify zero-fill after MADV_DONTNEED */
    if (((volatile uint8_t *)p1)[0] != 0 || ((volatile uint8_t *)p1)[kTouch - 1] != 0) {
        fprintf(stderr, "FAIL: MADV_DONTNEED did not zero-fill!\n");
        return 8;
    }
    printf("MADVISE_RSS: before=%ld touched=%ld after=%ld\n", rss0, rss1, rss2);
    if (rss1 - rss0 < 12000 || rss1 - rss2 < 12000) {
        fprintf(stderr, "FAIL: MADV_DONTNEED did not reclaim RSS!\n");
        return 9;
    }

    /* 4. Re-touch 16 MiB, test partial munmap (head 4K + tail 4K) + full munmap RSS reclaim. */
    memset(p1, 0xA5, kTouch);
    long rss3 = read_rss_kb();
    if (munmap(p1, 4096) != 0) { perror("partial head munmap"); return 10; }
    if (munmap((char *)p1 + kTouch - 4096, 4096) != 0) { perror("partial tail munmap"); return 11; }
    if (((volatile uint8_t *)p1)[4096] != 0xA5) {
        fprintf(stderr, "FAIL: partial munmap clobbered middle page!\n");
        return 12;
    }
    if (munmap((char *)p1 + 4096, kTouch - 8192) != 0) { perror("middle munmap"); return 13; }
    long rss4 = read_rss_kb();
    printf("MUNMAP_RSS: touched=%ld after=%ld\n", rss3, rss4);
    if (rss3 - rss4 < 12000) {
        fprintf(stderr, "FAIL: munmap did not reclaim RSS!\n");
        return 14;
    }

    /* 5. Reuse same VA pages and verify they are cleanly zero-filled. */
    void *p2 = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p2 == MAP_FAILED) { perror("p2 mmap"); return 15; }
    if (((volatile uint8_t *)p2)[0] != 0 || ((volatile uint8_t *)p2)[65535] != 0) {
        fprintf(stderr, "FAIL: reused arena page not zeroed!\n");
        return 16;
    }

    /* 6. Bidirectional fork() isolation test. */
    volatile uint64_t *shared_test = (volatile uint64_t *)p2;
    *shared_test = 0x1111222233334444ull;
    int p2c[2], c2p[2];
    if (pipe(p2c) != 0 || pipe(c2p) != 0) { perror("pipe"); return 17; }
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 18; }
    if (pid == 0) {
        close(p2c[1]); close(c2p[0]);
        /* Wait for parent to overwrite its page first */
        char ch = 0;
        if (read(p2c[0], &ch, 1) != 1) _exit(20);
        uint64_t seen_in_child = *shared_test;
        if (seen_in_child != 0x1111222233334444ull) {
            fprintf(stderr, "FAIL: child saw parent post-fork write 0x%lx!\n",
                    (unsigned long)seen_in_child);
            _exit(21);
        }
        /* Now child overwrites its own copy */
        *shared_test = 0xDEADBEEFCAFEBABEull;
        if (write(c2p[1], "Y", 1) != 1) _exit(22);
        _exit(0);
    }
    close(p2c[0]); close(c2p[1]);
    *shared_test = 0x5555666677778888ull;
    if (write(p2c[1], "G", 1) != 1) return 23;
    char ack = 0;
    if (read(c2p[0], &ack, 1) != 1) return 24;
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: child exited with status=%d\n", status);
        return 25;
    }
    if (*shared_test != 0x5555666677778888ull) {
        fprintf(stderr, "FAIL: parent saw child write 0x%lx!\n",
                (unsigned long)*shared_test);
        return 26;
    }
    printf("FORK_ISOLATION=OK\n");
    munmap(p2, 65536);

    /* 7. Multi-segment file-backed ELF simulation inside 4 GiB arena:
     *    reserve 12 KiB -> map page 0 (r--p, off 0), page 1 (r-xp, off 4096),
     *    page 2 (rw-p anon .bss). Kernel merges contiguous r--s memfd VMAs;
     *    /proc/self/maps MUST split them cleanly and madvise MUST preserve file bytes. */
    const char *fpath = "/tmp/svbox_arena_maps_test.bin";
    int ffd = open(fpath, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (ffd < 0) { perror("open test bin"); return 27; }
    uint8_t fbuf[8192];
    memset(fbuf, 0x42, 4096);
    memset(fbuf + 4096, 0x99, 4096);
    if (write(ffd, fbuf, sizeof(fbuf)) != (ssize_t)sizeof(fbuf)) { perror("write bin"); return 28; }
    void *res = mmap(NULL, 12288, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (res == MAP_FAILED) { perror("res mmap"); return 29; }
    uintptr_t rbase = (uintptr_t)res;
    if (mmap(res, 4096, PROT_READ, MAP_PRIVATE | MAP_FIXED, ffd, 0) != res) {
        perror("seg0 mmap"); return 30;
    }
    if (mmap((char *)res + 4096, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, ffd, 4096) != (char *)res + 4096) {
        perror("seg1 mmap"); return 31;
    }
    if (mmap((char *)res + 8192, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != (char *)res + 8192) {
        perror("seg2 mmap"); return 32;
    }
    /* Verify madvise(MADV_DONTNEED) on file-backed arena segment does NOT zero-fill it */
    if (madvise(res, 4096, MADV_DONTNEED) != 0) { perror("madvise file"); return 33; }
    if (((volatile uint8_t *)res)[0] != 0x42) {
        fprintf(stderr, "FAIL: MADV_DONTNEED wiped file-backed arena page to 0x%x!\n",
                ((volatile uint8_t *)res)[0]);
        return 34;
    }
    FILE *mf = fopen("/proc/self/maps", "r");
    if (!mf) { perror("fopen maps"); return 35; }
    char mline[512];
    int saw_ro = 0, saw_rx = 0, saw_bss = 0, saw_memfd = 0;
    while (fgets(mline, sizeof(mline), mf)) {
        if (strstr(mline, "svbox-arena")) saw_memfd = 1;
        unsigned long lo = 0, hi = 0, off = 0;
        char perms[8] = {0};
        if (sscanf(mline, "%lx-%lx %7s %lx", &lo, &hi, perms, &off) == 4) {
            if (lo == rbase && hi == rbase + 4096 && strcmp(perms, "r--p") == 0 &&
                off == 0 && strstr(mline, "svbox_arena_maps_test.bin"))
                saw_ro = 1;
            if (lo == rbase + 4096 && hi == rbase + 8192 && strcmp(perms, "r-xp") == 0 &&
                off == 0x1000 && strstr(mline, "svbox_arena_maps_test.bin"))
                saw_rx = 1;
            if (lo == rbase + 8192 && hi == rbase + 12288 && strcmp(perms, "rw-p") == 0 &&
                !strstr(mline, "svbox_arena_maps_test.bin") && !strstr(mline, "svbox-arena"))
                saw_bss = 1;
        }
    }
    fclose(mf);
    munmap(res, 12288);
    close(ffd);
    unlink(fpath);
    printf("MAPS_SPLIT: ro=%d rx=%d bss=%d memfd_leak=%d\n", saw_ro, saw_rx, saw_bss, saw_memfd);
    if (!saw_ro || !saw_rx || !saw_bss || saw_memfd) {
        fprintf(stderr, "FAIL: /proc/self/maps split check failed!\n");
        return 36;
    }

    /* 8. Non-fixed advisory hint != 0 allocation inside 4 GiB arena:
     *    a) hint = prev_end (contiguous Boehm GC / heap growth) lands at exact prev_end;
     *    b) hint = occupied addr falls back to free pages inside arena;
     *    c) hint = high-VA (>= 4 GiB) outside arena ignores hint and lands inside arena;
     *    d) hint = low-32-bit (< 4 GiB) passes through to kernel (not forced >= 4 GiB). */
    void *h1 = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (h1 == MAP_FAILED) return 37;
    uintptr_t u_h1 = (uintptr_t)h1;
    void *h2 = mmap((char *)h1 + 65536, 65536, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (h2 == MAP_FAILED) return 38;
    uintptr_t u_h2 = (uintptr_t)h2;
    if (u_h2 != u_h1 + 65536) {
        fprintf(stderr, "FAIL: contiguous hint expected 0x%lx got 0x%lx\n",
                (unsigned long)(u_h1 + 65536), (unsigned long)u_h2);
        return 39;
    }
    void *h3 = mmap(h1, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (h3 == MAP_FAILED) return 40;
    uintptr_t u_h3 = (uintptr_t)h3;
    if (u_h3 == u_h1 || u_h3 < arena_base || u_h3 >= arena_base + (4ull << 30)) {
        fprintf(stderr, "FAIL: occupied hint fallback outside arena: 0x%lx\n", (unsigned long)u_h3);
        return 41;
    }
    void *h4 = mmap((void *)0x7f12340000ull, 65536, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (h4 == MAP_FAILED) return 42;
    uintptr_t u_h4 = (uintptr_t)h4;
    if (u_h4 < arena_base || u_h4 >= arena_base + (4ull << 30)) {
        fprintf(stderr, "FAIL: high-VA advisory hint escaped arena: 0x%lx\n", (unsigned long)u_h4);
        return 43;
    }
    void *h5 = mmap((void *)0x60000000ull, 65536, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (h5 == MAP_FAILED) return 44;
    uintptr_t u_h5 = (uintptr_t)h5;
    if (u_h5 >= arena_base && u_h5 < arena_base + (4ull << 30)) {
        fprintf(stderr, "FAIL: low-32-bit hint was hijacked into >=4GiB arena: 0x%lx\n",
                (unsigned long)u_h5);
        return 45;
    }
    printf("HINT_ALLOC=OK h1=0x%lx h2=0x%lx h3=0x%lx h4=0x%lx h5=0x%lx\n",
           (unsigned long)u_h1, (unsigned long)u_h2, (unsigned long)u_h3,
           (unsigned long)u_h4, (unsigned long)u_h5);
    munmap(h1, 65536);
    munmap(h2, 65536);
    munmap(h3, 65536);
    munmap(h4, 65536);
    munmap(h5, 65536);
    return 0;
}
"""


def main() -> None:
    loader = lib.loader()
    with tempfile.TemporaryDirectory(prefix="arena-test-", dir="/tmp") as tmp:
        work = Path(tmp)
        src = work / "probe.c"
        bin_p = work / "probe"
        src.write_text(PROBE_C, encoding="utf-8")
        subprocess.run(
            ["clang", "-static", "-O2", "-Wall", "-Wextra", str(src), "-o", str(bin_p)],
            check=True,
        )
        p = subprocess.run(
            [
                str(loader),
                "--mode", "container",
                "--seccomp-backstop", "--trap-sigsys", "--no-inline-patch",
                "--ro-exec-policy", "hybrid",
                "--hybrid-arena-gb", "4",
                "--hybrid-arena-min-uid", "10000",
                "--", str(bin_p),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        print(p.stdout.strip())
        if p.stderr.strip():
            print("STDERR:", p.stderr.strip())
        assert p.returncode == 0, f"test_hybrid_arena failed rc={p.returncode}"
        assert "ARENA_BASE=" in p.stdout and "FORK_ISOLATION=OK" in p.stdout
        print("PASS: test_hybrid_arena (4GiB alignment + min-uid + PUNCH_HOLE + partial munmap + fork isolation)")


if __name__ == "__main__":
    main()
