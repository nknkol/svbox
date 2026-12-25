#!/usr/bin/env python3
"""Verify Stage 1 entry.S memory syscall fast paths & safety fallbacks."""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lib  # noqa: E402

SRC = r'''
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void) {
    const int N = 200;
    for (int i = 0; i < N; i++) {
        void *p = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) { perror("mmap"); return 1; }
        if (mprotect(p, 65536, PROT_READ) != 0) { perror("mprotect"); return 2; }
        if (madvise(p, 65536, MADV_DONTNEED) != 0) { perror("madvise"); return 3; }
        if (madvise(p, 65536, MADV_WILLNEED) != 0) { perror("madvise2"); return 4; }
        if (munmap(p, 65536) != 0) { perror("munmap"); return 5; }
    }
    /* Protected range (payload at 0x3f80000000) MUST still return EPERM! */
    errno = 0;
    if (mprotect((void *)0x3f80000000UL, 4096, PROT_READ | PROT_WRITE) != -1 || errno != EPERM) {
        fprintf(stderr, "mprotect payload not EPERM: errno=%d\n", errno);
        return 10;
    }
    errno = 0;
    if (munmap((void *)0x3f80000000UL, 4096) != -1 || errno != EPERM) {
        fprintf(stderr, "munmap payload not EPERM: errno=%d\n", errno);
        return 11;
    }
    errno = 0;
    if (madvise((void *)0x3f80000000UL, 4096, MADV_DONTNEED) != -1 || errno != EPERM) {
        fprintf(stderr, "madvise payload not EPERM: errno=%d\n", errno);
        return 12;
    }
    /* High-bit MADV_DONTNEED (32-bit int ABI) on payload MUST still return EPERM! */
    long rc = syscall(SYS_madvise, (long)0x3f80000000UL, 4096L, (long)((1ULL << 32) | 4ULL));
    if (rc != -1 || errno != EPERM) {
        fprintf(stderr, "high-bit madvise payload not EPERM: rc=%ld errno=%d\n", rc, errno);
        return 13;
    }
    printf("OK\n");
    return 0;
}
'''

loader = lib.loader()
with tempfile.TemporaryDirectory(prefix='memfp-', dir=lib.BUILD) as tmp:
    work = Path(tmp)
    src = work / 'probe.c'
    exe = work / 'probe'
    src.write_text(SRC)
    subprocess.run(['clang', '-O2', '-static', str(src), '-o', str(exe)], check=True)
    pdir = work / 'prof'
    pdir.mkdir()
    env = dict(os.environ, SVBOX_PROF_PATH=str(pdir / 'p.%d'))
    p = subprocess.run([str(loader), '--mode', 'compat', '--', str(exe)],
                       env=env, capture_output=True, text=True, timeout=30)
    assert p.returncode == 0 and p.stdout.strip() == 'OK', (p.returncode, p.stdout, p.stderr)
    files = list(pdir.glob('p.*'))
    assert files, 'no profile generated'
    txt = files[0].read_text()
    m = re.search(r'MEM_FAST mmap=(\d+) mprotect=(\d+) madvise=(\d+) munmap=(\d+)', txt)
    assert m, txt
    mm, mp, ma, mu = (int(x) for x in m.groups())
    # Expect >90% of the 200 loops (and 400 madvise calls) to hit assembly fast path
    assert mm >= 180, (mm, txt)
    assert mp >= 180, (mp, txt)
    assert ma >= 360, (ma, txt)
    assert mu >= 180, (mu, txt)
    print(f'PASS: Stage 1 memory fast paths (mmap={mm}, mprotect={mp}, madvise={ma}, munmap={mu}) + EPERM guards')
