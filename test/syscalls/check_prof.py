#!/usr/bin/env python3
"""Verify Stage 0 runtime svc hotspot profiler (SVBOX_PROF_PATH)."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lib  # noqa: E402

SRC = r'''
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>

int main(void) {
    for (int i = 0; i < 50; i++) {
        (void)getpid();
    }
    for (int i = 0; i < 20; i++) {
        int fd = open("/dev/null", O_RDONLY);
        if (fd >= 0) close(fd);
    }
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) {
        mprotect(p, 4096, PROT_READ);
        madvise(p, 4096, MADV_DONTNEED);
        munmap(p, 4096);
    }
    pid_t c = fork();
    if (c == 0) {
        for (int i = 0; i < 10; i++) (void)getpid();
        _exit(0);
    }
    int st = 0;
    if (c > 0) waitpid(c, &st, 0);
    printf("CLEAN_OUT\n");
    return 0;
}
'''

loader = lib.loader()
with tempfile.TemporaryDirectory(prefix='prof-', dir=lib.BUILD) as tmp:
    work = Path(tmp)
    src = work / 'probe.c'
    exe = work / 'probe'
    src.write_text(SRC)
    subprocess.run(['clang', '-O2', '-static', str(src), '-o', str(exe)], check=True)

    # 1. Default (disabled): no files created, stdout clean
    env0 = {k: v for k, v in os.environ.items() if k != 'SVBOX_PROF_PATH'}
    p0 = subprocess.run([str(loader), '--mode', 'compat', '--', str(exe)],
                        env=env0, capture_output=True, text=True, timeout=30)
    assert p0.returncode == 0 and p0.stdout == 'CLEAN_OUT\n', (p0.returncode, p0.stdout, p0.stderr)

    # 2. Enabled (normal inline-patched mode)
    prof_dir = work / 'out_normal'
    prof_dir.mkdir()
    env1 = dict(env0, SVBOX_PROF_PATH=str(prof_dir / 'p.%d'))
    p1 = subprocess.run([str(loader), '--mode', 'compat', '--', str(exe)],
                        env=env1, capture_output=True, text=True, timeout=30)
    assert p1.returncode == 0 and p1.stdout == 'CLEAN_OUT\n', (p1.returncode, p1.stdout, p1.stderr)
    files1 = sorted(prof_dir.glob('p.*'))
    assert len(files1) >= 2, f'expected parent + child profiles, got {files1}'
    texts1 = [f.read_text() for f in files1]
    assert any('SUMMARY ' in t and 'TOP_BY_NS' in t and 'TOP_BY_CALLS' in t for t in texts1), texts1
    assert any('slow=' in t and 'slow=0 ' not in t for t in texts1), texts1
    assert any('fast=' in t and 'fast=0 ' not in t for t in texts1), texts1

    # 3. Enabled (--seccomp-backstop --no-inline-patch): verify sigsys accounting
    prof_dir2 = work / 'out_backstop'
    prof_dir2.mkdir()
    env2 = dict(env0, SVBOX_PROF_PATH=str(prof_dir2 / 'b.%d'))
    p2 = subprocess.run([str(loader), '--mode', 'compat', '--seccomp-backstop', '--no-inline-patch',
                         '--', str(exe)],
                        env=env2, capture_output=True, text=True, timeout=30)
    assert p2.returncode == 0 and p2.stdout == 'CLEAN_OUT\n', (p2.returncode, p2.stdout, p2.stderr)
    files2 = sorted(prof_dir2.glob('b.*'))
    assert len(files2) >= 1, f'expected backstop profiles, got {files2}'
    texts2 = [f.read_text() for f in files2]
    assert any('sigsys=' in t and 'sigsys=0 ' not in t for t in texts2), texts2

print('PASS: Stage 0 profiler (disabled/normal/fork/backstop-sigsys)')
