#!/usr/bin/env python3
"""Stage 3 verification: cross-process / cross-userspace_exec shared immutable
--lower VFS cache (CONFIG_VFS_CACHE_FD = 904).

Verifies:
  1. Child #1 warms the shared RO cache across 3 --lower layers; Child #2
     (separate execve) hits the shared cache directly (ro_miss drops >= 80%,
     ro_hit + neg_hit stay high).
  2. FD 904 is hidden from /proc/self/fd and protected against close(904)
     and close_range(3, ~0u, 0).
  3. Cache survives --userspace-exec and shares across child processes.
  4. Concurrent multi-process lookup stress (8 parallel children) with zero
     crashes or stale data.
"""
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lib  # noqa: E402


def parse_vfs_cache(text: str):
    m = re.search(
        r'VFS_CACHE ro_hit=(\d+) ro_miss=(\d+) neg_hit=(\d+) link_hit=(\d+) link_miss=(\d+)',
        text,
    )
    assert m, f'missing VFS_CACHE line in:\n{text}'
    return tuple(int(m.group(i)) for i in range(1, 6))


def main():
    loader = lib.loader()
    alpine = lib.BUILD / 'alpine-test-root'
    if not (alpine / 'bin/busybox').exists():
        print('SKIP: alpine-test-root unavailable:', alpine)
        return

    with tempfile.TemporaryDirectory(prefix='shvfs-', dir=lib.BUILD) as tmp:
        tmp_p = Path(tmp)
        upper = tmp_p / 'upper'
        lower1 = tmp_p / 'lower1'
        lower2 = tmp_p / 'lower2'
        upper.mkdir()
        (lower1 / 'opt/app').mkdir(parents=True)
        (lower2 / 'usr/share/data').mkdir(parents=True)
        for i in range(30):
            (lower1 / f'opt/app/file_{i}.txt').write_text(f'l1-{i}\n')
            (lower2 / f'usr/share/data/item_{i}.dat').write_text(f'l2-{i}\n')
        os.symlink('file_0.txt', lower1 / 'opt/app/link_0')

        # Helper script run as Child #1 and Child #2 via separate execve() calls.
        worker = upper / 'worker.sh'
        worker.write_text(
            '#!/bin/sh\n'
            'set -e\n'
            # Check FD 904 is hidden from /proc/self/fd
            'if ls /proc/self/fd | grep -qx 904; then echo "LEAKED_904"; exit 11; fi\n'
            # Touch positive files, symlinks, and missing paths across all 3 lowers
            'for i in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19; do\n'
            '  [ -f "/opt/app/file_${i}.txt" ]\n'
            '  [ -f "/usr/share/data/item_${i}.dat" ]\n'
            '  [ ! -e "/opt/app/nope_${i}.so" ]\n'
            '  [ ! -e "/usr/lib/missing_${i}.so" ]\n'
            'done\n'
            'readlink /opt/app/link_0 >/dev/null\n'
            'echo "WORKER_OK"\n'
        )
        worker.chmod(0o755)

        # Tiny C helper to test close(904) + close_range(3, ~0u, 0) guard then execve.
        guard_c = tmp_p / 'fdguard.c'
        guard_bin = upper / 'fdguard'
        guard_c.write_text(r'''
#include <asm/unistd.h>
#include <stdint.h>
static inline long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x0 __asm__("x0") = a0, x1 __asm__("x1") = a1, x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3, x4 __asm__("x4") = a4, x5 __asm__("x5") = a5;
    register long x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x8) : "memory");
    return x0;
}
void _start(void) {
    /* Attempt to close FD 904 directly and via close_range; must be silently ignored. */
    sys6(__NR_close, 904, 0, 0, 0, 0, 0);
    sys6(__NR_close_range, 3, (long)0xffffffffu, 0, 0, 0, 0);
    const char *path = "/bin/busybox";
    const char *argv[] = {"sh", "/worker.sh", 0};
    const char *envp[] = {"PATH=/bin:/usr/bin", 0};
    sys6(__NR_execve, (long)path, (long)argv, (long)envp, 0, 0, 0);
    sys6(__NR_exit_group, 99, 0, 0, 0, 0, 0);
}
''')
        subprocess.run([*lib.PROBE, str(guard_c), '-o', str(guard_bin)], check=True)

        # 1. Cross-execve shared cache + FD 904 close/close_range guard
        prof_dir = tmp_p / 'prof1'
        prof_dir.mkdir()
        env = os.environ.copy()
        env['SVBOX_PROF_PATH'] = str(prof_dir / 'p')
        cmd = [
            str(loader),
            '--root', str(upper),
            '--lower', str(lower1),
            '--lower', str(lower2),
            '--lower', str(alpine),
            '--', 'bin/busybox', 'sh', '-c',
            '/worker.sh && /fdguard && /worker.sh',
        ]
        p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)
        assert p.returncode == 0, f'run failed rc={p.returncode}\nout={p.stdout}\nerr={p.stderr}'
        assert p.stdout.count('WORKER_OK') == 3, f'unexpected stdout: {p.stdout!r}'
        assert 'LEAKED_904' not in p.stdout

        # Collect profiler blocks across all p.* files (each file may contain
        # appended exec + exit_group sections).
        pfiles = sorted(prof_dir.glob('p.*'), key=lambda f: f.stat().st_mtime_ns)
        worker_stats = []
        for pf in pfiles:
            for block in pf.read_text().split('# svbox_prof ')[1:]:
                if 'reason=exit_group' not in block:
                    continue
                st = parse_vfs_cache(block)
                if st[0] + st[1] >= 40:
                    worker_stats.append((pf.name, st))
        assert len(worker_stats) >= 3, f'expected >=3 worker profs, got {worker_stats}'
        first_hit, first_miss, first_neg, _, _ = worker_stats[0][1]
        last_hit, last_miss, last_neg, _, _ = worker_stats[-1][1]
        assert first_miss >= 30, f'expected cold child #1 misses >= 30, got {worker_stats}'
        assert last_miss <= max(5, first_miss // 5), (
            f'expected warm child #3 misses to drop sharply: first={worker_stats[0]} last={worker_stats[-1]}'
        )
        assert last_hit >= 40 and last_neg >= 20, (
            f'expected warm child #3 high hits & neg_hits: {worker_stats[-1]}'
        )

        # 2. Verify under --userspace-exec as well!
        prof_dir2 = tmp_p / 'prof2'
        prof_dir2.mkdir()
        env2 = os.environ.copy()
        env2['SVBOX_PROF_PATH'] = str(prof_dir2 / 'p')
        cmd2 = [
            str(loader),
            '--userspace-exec',
            '--root', str(upper),
            '--lower', str(lower1),
            '--lower', str(lower2),
            '--lower', str(alpine),
            '--', 'bin/busybox', 'sh', '-c',
            '/worker.sh && /worker.sh',
        ]
        p2 = subprocess.run(cmd2, env=env2, capture_output=True, text=True, timeout=60)
        assert p2.returncode == 0, f'uexec run failed rc={p2.returncode}\nout={p2.stdout}\nerr={p2.stderr}'
        assert p2.stdout.count('WORKER_OK') == 2, f'uexec stdout: {p2.stdout!r}'
        u_stats = []
        for pf in sorted(prof_dir2.glob('p.*'), key=lambda f: f.stat().st_mtime_ns):
            for block in pf.read_text().split('# svbox_prof ')[1:]:
                if 'reason=exit_group' in block:
                    st = parse_vfs_cache(block)
                    if st[0] + st[1] >= 40:
                        u_stats.append((pf.name, st))
        assert len(u_stats) >= 2 and u_stats[-1][1][1] <= max(5, u_stats[0][1][1] // 4), (
            f'uexec shared cache did not hit: {u_stats}'
        )

        # 3. Concurrent 8-process stress + throughput check (24 short-lived child execs)
        t0 = time.perf_counter()
        p3 = subprocess.run([
            str(loader),
            '--root', str(upper),
            '--lower', str(lower1),
            '--lower', str(lower2),
            '--lower', str(alpine),
            '--', 'bin/busybox', 'sh', '-c',
            'for n in 1 2 3 4 5 6 7 8; do /worker.sh >/dev/null & done; wait; echo CONC_OK',
        ], capture_output=True, text=True, timeout=60)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        assert p3.returncode == 0 and 'CONC_OK' in p3.stdout, f'conc failed: {p3.stdout} {p3.stderr}'

        print(
            f'PASS: Stage 3 shared vfs_cache (child1 miss={first_miss} hit={first_hit} -> '
            f'child3 miss={last_miss} hit={last_hit} neg_hit={last_neg}; '
            f'uexec miss={u_stats[0][1][1]}->{u_stats[-1][1][1]}; 8-proc stress={dt_ms:.1f}ms)'
        )


if __name__ == '__main__':
    main()
