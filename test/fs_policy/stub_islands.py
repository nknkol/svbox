#!/usr/bin/env python3
"""Every guest svc is hooked, from a few stub islands. Both builds.

The guest (host python under the loader, root "/") scans its own anonymous
executable memory: no raw `svc #0` may remain outside the payload (which
issues the real calls; it carries the "HOOK" magic) and the stub islands
(whose only svc is each stub's rt_sigreturn path), and stubs come in
islands next to the code rather than one page per site."""
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lib  # noqa: E402
repo = Path(__file__).resolve().parents[2]
build = lib.BUILD

GUEST = r'''
import ctypes, struct
regions = left = 0
for line in open("/proc/self/maps").read().splitlines():
    p = line.split(); name = p[5] if len(p) > 5 else ""
    if "x" not in p[1] or "r" not in p[1] or name: continue
    lo, hi = (int(x, 16) for x in p[0].split("-")); regions += 1
    w = struct.unpack("<%dI" % ((hi - lo) // 4), ctypes.string_at(lo, hi - lo))
    if 0x484F4F4B in w: continue                     # The payload ("HOOK" magic).
    if len(w) >= 4 and w[0] == 0xd503245f and w[3] == 0x7103711f:     # A stub island (bti c; ...; cmp w8, clone):
        continue                                      # its svc is the rt_sigreturn path.
    left += sum(1 for x in w if x == 0xd4000001)
print("regions", regions, "unpatched", left)
# Islands and the payload are sealed against the guest's own mm calls.
# /proc/self/maps hides protected runtime mappings; when hidden, locate the
# payload at its fixed address (0x3f80000000) and an island by decoding a
# patched `b <imm26>` branch from an executable guest segment.
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
island = payload = None
exec_ranges = []
for line in open("/proc/self/maps").read().splitlines():
    p = line.split(); name = p[5] if len(p) > 5 else ""
    if "x" not in p[1] or "r" not in p[1]: continue
    lo, hi = (int(x, 16) for x in p[0].split("-"))
    exec_ranges.append((lo, hi, name))
    if not name:
        w = struct.unpack("<%dI" % ((hi - lo) // 4), ctypes.string_at(lo, hi - lo))
        if 0x484F4F4B in w: payload = lo
        elif len(w) >= 4 and w[0] == 0xd503245f and w[3] == 0x7103711f: island = lo
if payload is None:
    payload = 0x3f80000000
if island is None:
    libc.msync.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    libc.msync.restype = ctypes.c_int
    for lo, hi, _ in exec_ranges:
        words = struct.unpack("<%dI" % ((hi - lo) // 4), ctypes.string_at(lo, hi - lo))
        for idx, ins in enumerate(words):
            if (ins & 0xfc000000) != 0x14000000:
                continue
            imm = ins & 0x03ffffff
            if imm & 0x02000000:
                imm -= 0x04000000
            target = lo + idx * 4 + (imm << 2)
            if lo <= target < hi:
                continue
            page = target & ~0xfff
            if page < 0x10000 or any(rlo <= page < rhi for rlo, rhi, _ in exec_ranges):
                continue
            if libc.msync(ctypes.c_void_p(page), 4096, 1) != 0:
                continue
            hdr = struct.unpack("<4I", ctypes.string_at(page, 16))
            if hdr[0] == 0xd503245f and hdr[3] == 0x7103711f:
                island = page
                break
        if island is not None:
            break
assert island is not None and payload is not None
calls = [libc.munmap(ctypes.c_void_p(island), 4096), libc.mprotect(ctypes.c_void_p(island), 4096, 3),
         libc.madvise(ctypes.c_void_p(island), 4096, 4), libc.munmap(ctypes.c_void_p(payload), 4096)]
errors = [ctypes.get_errno()]
fixed = libc.mmap(ctypes.c_void_p(island), 4096, 3, 0x32, -1, 0)
print("sealed", calls, errors, fixed == ctypes.c_void_p(-1).value, ctypes.get_errno(), open("/proc/self/comm").read().strip())
'''
python = str(Path(sys.executable).resolve())
for suffix in ('', '-guarded'):
    loader = lib.loader(suffix)
    p = subprocess.run([str(loader), '--mode', 'container', '--root', '/', '--',
                        python.lstrip('/'), '-B', '-c', 'import ctypes, ssl, sqlite3\n' + GUEST],
                       cwd='/', capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, (suffix, p.stdout, p.stderr[-1500:])
    regions, left = (int(x) for x in p.stdout.split()[1:4:2])
    sealed = p.stdout.splitlines()[1]
    # munmap/mprotect/madvise/munmap(payload) fail with EPERM; MAP_FIXED too;
    # and the process keeps working (the open above still ran).
    assert sealed.startswith('sealed [-1, -1, -1, -1] [1] True 1 '), sealed
    assert left == 0, p.stdout
    # Code plus at most two islands per executable segment, not a page per svc.
    assert regions < 100, p.stdout
    print(f'PASS: all guest syscalls hooked from {regions} executable regions:', loader.name)

# Section headers do not limit control flow: code outside SHF_EXECINSTR
# sections but inside an executable mapping must still be intercepted
# (scanned whole without the backstop, trapped with it). Only with the
# backstop may scanning skip non-code sections, leaving literal data alone.
alpine = build / 'alpine-test-root'
if (alpine / 'bin/busybox').exists():
    release = (alpine / 'etc/alpine-release').read_text().strip()
    with tempfile.TemporaryDirectory(prefix='code-only-', dir=build) as tmp:
        probe = Path(tmp) / 'probe'
        subprocess.run([*lib.PROBE, '-Wl,--no-rosegment',
                        str(repo / 'test/fs_policy/code_only_probe.c'), '-o', str(probe)], check=True)
        for suffix, extra in (('', []), ('-guarded', ['--guard', 'track'])):
            loader = lib.loader()
            for options, literal in (([], 'literal=patched'), (['--seccomp-backstop'], 'literal=intact')):
                p = subprocess.run([str(loader), *extra, '--mode', 'container', '--root', str(alpine), *options,
                                    '-v', f'{tmp}:/work', '--', './bin/busybox', 'sh', '-c',
                                    'exec /work/probe'],
                                   cwd=alpine, capture_output=True, text=True, timeout=60)
                assert p.returncode == 0, (suffix, options, p.stdout, p.stderr[-800:])
                assert p.stdout.split() == [literal, f'open={release}'], (suffix, options, p.stdout)
            print('PASS: svc outside code sections is intercepted; literals kept only with backstop:',
                  loader.name)
