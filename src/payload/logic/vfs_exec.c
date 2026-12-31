/* SPDX-License-Identifier: MIT */
/* Chain guest execution through the signed loader, preserving root/binds and
 * caller argv/env. This is a first, bounded ELF/single-shebang implementation. */
#include <asm/stat.h>
#include <asm/unistd.h>
#include <linux/fcntl.h>
#include <errno.h>
#include <elf.h>
#include <string.h>
#include "config.h"
#include "binfmt_match.h"
#include "fake_ids.h"
#include "ksu.h"
#include "container_state.h"
#define PAYLOAD_BUILD 1
#include "prof.h"
#include "reentry_guard.h"
#include "syscall_nums.h"
#include "vfs_bridge.h"
#include "vfs_scratch.h"
#include "fd_runtime.h"

extern int ro_file_map_lookup(const char *guest, char *host_out, size_t cap);

/* Guest argv entries held inline; longer vectors get their own mapping. */
#define EXEC_ARGS 128
/* The kernel bounds argv by bytes (E2BIG at execve), not by count. */
#define MAX_ARGS (1 << 20)
/* Script levels the kernel follows (exec_binprm allows five rewrites
 * before ELOOP): the script plus four script interpreters. */
#define SCRIPT_DEPTH 5
#define CHAIN_EXTRA (20 + SCRIPT_DEPTH * 2)
#define CHAIN_ARGS (EXEC_ARGS + CHAIN_EXTRA)
#define S_IFMT 0170000
#define S_IFREG 0100000
#define S_IFLNK 0120000
extern long raw_syscall(long, long, long, long, long, long, long);
/* Host path calls go through the broker in isolation mode. */
#include "host_syscall.h"
#define raw_syscall host_syscall

typedef struct {
    char guest[CONFIG_MAX_PATH], host[CONFIG_MAX_PATH];
    char interpreter_guest[CONFIG_MAX_PATH], interpreter_host[CONFIG_MAX_PATH];
    char header[SCRIPT_DEPTH + 1][256];
    char **argv;
    char *inline_argv[CHAIN_ARGS];
    char handoff_fd[16];
    /* PT_INTERP as stored in the target, then its resolution in guest terms
     * (file access guard, isolation mode). */
    char elf_interp[CONFIG_MAX_PATH];
    char elf_interp_guest[CONFIG_MAX_PATH], elf_interp_host[CONFIG_MAX_PATH];
    char binfmt_interp_guest[CONFIG_MAX_PATH], binfmt_interp_host[CONFIG_MAX_PATH];
    Elf64_Phdr phdrs[64];
    svbox_handoff_t handoff;
} ExecScratch;

size_t vfs_exec_scratch_size(void) { return sizeof(ExecScratch); }

static void fd_name(char *out, const char *prefix, int fd)
{
    char digits[12];
    int count = 0;
    unsigned value = (unsigned)fd;
    strcpy(out, prefix);
    out += strlen(out);
    do { digits[count++] = '0' + value % 10; value /= 10; } while (value);
    while (count) *out++ = digits[--count];
    *out = 0;
}

static int copy_bounded(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(src);
    if (n >= cap)
        return -ENAMETOOLONG;
    memcpy(dst, src, n + 1);
    return 0;
}

/* execve's permission check (execute for the real ids), from the file's
 * metadata: no round trip to the broker for an access(X_OK). */
static long may_execute(const struct stat *st)
{
    long uid = raw_syscall(__NR_getuid, 0, 0, 0, 0, 0, 0);
    if (!uid)
        return st->st_mode & 0111 ? 0 : -EACCES;
    if (st->st_uid == (unsigned long)uid)
        return st->st_mode & 0100 ? 0 : -EACCES;
    unsigned groups[33];
    long count = raw_syscall(__NR_getgroups, 32, (long)groups, 0, 0, 0, 0);
    groups[count < 0 ? 0 : count] = (unsigned)raw_syscall(__NR_getgid, 0, 0, 0, 0, 0, 0);
    for (long i = 0; i <= (count < 0 ? 0 : count); i++)
        if (groups[i] == st->st_gid)
            return st->st_mode & 0010 ? 0 : -EACCES;
    return st->st_mode & 0001 ? 0 : -EACCES;
}

/* Isolation mode (keep): the file is opened first (unless *keep already is
 * an FD the broker opened), checked and read through that FD, which is kept
 * for the child loader (not close-on-exec). */
static int read_open_executable(const char *path, int nofollow, char header[256], long *keep)
{
    struct stat st;
    long fd = *keep;
    if (fd < 0)
        fd = raw_syscall(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | (nofollow ? O_NOFOLLOW : 0),
                         0, 0, 0);
    *keep = -1;
    if (fd < 0)
        return (int)fd;
    long ret = raw_syscall(__NR_fstat, fd, (long)&st, 0, 0, 0, 0);
    if (!ret && ((st.st_mode & S_IFMT) != S_IFREG || !(st.st_mode & 0111)))
        ret = -EACCES;
    if (!ret)
        ret = may_execute(&st);
    if (!ret)
        ret = raw_syscall(__NR_pread64, fd, (long)header, 255, 0, 0, 0);
    if (ret < 0) {
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        return (int)ret;
    }
    header[ret] = 0;
    *keep = fd;
    return (int)ret;
}

static int read_executable_ex(const char *path, int nofollow, char header[256], long *keep,
                              int bypass_dac)
{
    if (g_payload_config.isolate)
        return read_open_executable(path, nofollow, header, keep);
    struct stat st;
    /* Resolved host paths are final; /proc/self/fd/N (fexecve) is followed. */
    long ret = raw_syscall(__NR_newfstatat, AT_FDCWD, (long)path, (long)&st,
                          nofollow ? AT_SYMLINK_NOFOLLOW : 0, 0, 0);
    if (ret < 0)
        return (int)ret;
    if (nofollow && (st.st_mode & S_IFMT) == S_IFLNK)
        return -ELOOP;
    if ((st.st_mode & S_IFMT) != S_IFREG || !(st.st_mode & 0111))
        return -EACCES;
    if (!bypass_dac && owners_dac_active()) {
        long drc = owners_check_dac(&st, 1u /* X_OK */);
        if (drc < 0)
            return (int)drc;
    }
    ret = raw_syscall(__NR_faccessat, AT_FDCWD, (long)path, 1, 0, 0, 0);
    if (ret < 0)
        return (int)ret;
    long fd = raw_syscall(__NR_openat, AT_FDCWD, (long)path, O_RDONLY, 0, 0, 0);
    if (fd < 0)
        return (int)fd;
    ret = raw_syscall(__NR_read, fd, (long)header, 255, 0, 0, 0);
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    if (ret < 0)
        return (int)ret;
    header[ret] = 0;
    return (int)ret;
}

static int read_executable(const char *path, int nofollow, char header[256], long *keep)
{
    return read_executable_ex(path, nofollow, header, keep, 0);
}

static int elf_magic(const char *p, int n)
{
    if (n < (int)sizeof(Elf64_Ehdr))
        return 0;
    /* Copy into aligned storage: callers may pass an unaligned byte buffer. */
    Elf64_Ehdr h;
    memcpy(&h, p, sizeof(h));
    return h.e_ident[0] == 127 && h.e_ident[1] == 'E' &&
        h.e_ident[2] == 'L' && h.e_ident[3] == 'F' &&
        h.e_ident[EI_CLASS] == ELFCLASS64 &&
        h.e_ident[EI_DATA] == ELFDATA2LSB &&
        h.e_ident[EI_VERSION] == EV_CURRENT && h.e_version == EV_CURRENT &&
        h.e_machine == EM_AARCH64 && (h.e_type == ET_EXEC || h.e_type == ET_DYN) &&
        h.e_ehsize == sizeof(Elf64_Ehdr) &&
        h.e_phentsize == sizeof(Elf64_Phdr) && h.e_phnum > 0;
}

/* Read the target's PT_INTERP string (from fd, else opening path).
 * 0: static, 1: found, <0: refused. Bounded like the loader: a non-empty
 * pathname ending in NUL. */
static int elf_interpreter(const char *path, long fd, ExecScratch *s)
{
    int own = fd < 0;
    if (own)
        fd = raw_syscall(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return (int)fd;
    Elf64_Ehdr h;
    long ret = raw_syscall(__NR_pread64, fd, (long)&h, sizeof(h), 0, 0, 0);
    if (ret == (long)sizeof(h)) {
        size_t bytes = (size_t)h.e_phnum * sizeof(Elf64_Phdr);
        if (!h.e_phnum || h.e_phnum > sizeof(s->phdrs) / sizeof(s->phdrs[0]) ||
            h.e_phentsize != sizeof(Elf64_Phdr)) ret = -ENOEXEC;
        else ret = raw_syscall(__NR_pread64, fd, (long)s->phdrs, (long)bytes,
                               (long)h.e_phoff, 0, 0) == (long)bytes ? 0 : -ENOEXEC;
    } else if (ret >= 0) ret = -ENOEXEC;
    for (size_t i = 0; !ret && i < h.e_phnum; i++) {
        const Elf64_Phdr *p = &s->phdrs[i];
        if (p->p_type != PT_INTERP) continue;
        if (p->p_filesz < 2 || p->p_filesz > sizeof(s->elf_interp)) { ret = -ENOEXEC; break; }
        ret = raw_syscall(__NR_pread64, fd, (long)s->elf_interp, (long)p->p_filesz,
                          (long)p->p_offset, 0, 0);
        if (ret != (long)p->p_filesz || s->elf_interp[p->p_filesz - 1] ||
            !s->elf_interp[0]) { ret = -ENOEXEC; break; }
        ret = 1;
    }
    if (own) raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    return (int)ret;
}

/* ------------------------------------------------------------------------
 * Userspace self-re-exec fallback for environments where kernel execve(2)
 * of the loader binary is denied (EACCES/EPERM) while anonymous RX memory
 * is permitted. Runs entirely inside [payload_lo, payload_hi) so the
 * seccomp backstop filter allows every syscall natively; fresh loader
 * replaces [payload_lo, payload_hi) immediately upon entry.
 * ------------------------------------------------------------------------ */

#define UEXEC_PAGE_SIZE   4096ul
#define UEXEC_STACK_SIZE  (8ul * 1024ul * 1024ul)
#define UEXEC_MAX_UNMAPS  16384
#define UEXEC_MAX_PHDRS   32
#define UEXEC_MAX_SEGS    16
#define UEXEC_MAX_PROTS   32

struct uexec_unmap { uint64_t addr, len; };
struct uexec_seg   { uint64_t file_off, vaddr, filesz, memsz, prot, direct_ok; };
struct uexec_prot  { uint64_t addr, len, prot; };
struct uexec_keep  { uint64_t lo, hi; };

struct uexec_plan {
    uint64_t work_sp;
    uint64_t init_sp;
    uint64_t entry_pc;
    uint64_t elf_fd;
    uint64_t map_base;
    uint64_t map_len;
    struct uexec_unmap *unmaps;
    size_t   unmap_count;
    struct uexec_seg   segs[UEXEC_MAX_SEGS];
    size_t   seg_count;
    struct uexec_prot  prots[UEXEC_MAX_PROTS];
    size_t   prot_count;
};

static inline long uexec_syscall(long nr, long a0, long a1, long a2,
                                 long a3, long a4, long a5)
{
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    register long x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}

static long uexec_pread_all(int fd, void *buf, size_t count, uint64_t off)
{
    unsigned char *p = (unsigned char *)buf;
    size_t done = 0;
    while (done < count) {
        long r = uexec_syscall(__NR_pread64, fd, (long)(p + done),
                               (long)(count - done), (long)(off + done), 0, 0);
        if (r == -EINTR) continue;
        if (r <= 0) return r < 0 ? r : -EIO;
        done += (size_t)r;
    }
    return (long)done;
}

static int uexec_parse_hex(const char **pp, uint64_t *out)
{
    uint64_t v = 0;
    const char *s = *pp;
    int any = 0;
    while (*s) {
        uint64_t d;
        if (*s >= '0' && *s <= '9') d = (uint64_t)(*s - '0');
        else if (*s >= 'a' && *s <= 'f') d = (uint64_t)(*s - 'a' + 10);
        else if (*s >= 'A' && *s <= 'F') d = (uint64_t)(*s - 'A' + 10);
        else break;
        v = (v << 4) | d;
        s++;
        any = 1;
    }
    *pp = s;
    *out = v;
    return any;
}

static int uexec_is_kernel_vma(const char *line, uint64_t lo, uint64_t hi, uint64_t vdso_addr)
{
    if (vdso_addr && lo <= vdso_addr && vdso_addr < hi)
        return 1;
    const char *br = NULL;
    for (const char *p = line; *p; p++)
        if (*p == '[') br = p;
    if (!br) return 0;
    return !strcmp(br, "[vdso]") || !strcmp(br, "[vvar]") ||
           !strcmp(br, "[vvar_vclock]") || !strcmp(br, "[vectors]") ||
           !strcmp(br, "[kshare]") || !strcmp(br, "[shmm]");
}

static void uexec_emit_unmap(struct uexec_unmap *out, size_t *count, size_t cap,
                             uint64_t lo, uint64_t hi,
                             const struct uexec_keep *keeps, size_t keep_count)
{
    if (lo >= hi) return;
    uint64_t p_lo[8], p_hi[8];
    size_t pn = 1;
    p_lo[0] = lo;
    p_hi[0] = hi;
    for (size_t k = 0; k < keep_count; k++) {
        uint64_t n_lo[8], n_hi[8];
        size_t nn = 0;
        for (size_t i = 0; i < pn; i++) {
            uint64_t a = p_lo[i], b = p_hi[i];
            if (!(a < keeps[k].hi && keeps[k].lo < b)) {
                if (nn < 8) { n_lo[nn] = a; n_hi[nn] = b; nn++; }
            } else {
                if (a < keeps[k].lo && nn < 8) { n_lo[nn] = a; n_hi[nn] = keeps[k].lo; nn++; }
                if (b > keeps[k].hi && nn < 8) { n_lo[nn] = keeps[k].hi; n_hi[nn] = b; nn++; }
            }
        }
        pn = nn;
        for (size_t i = 0; i < pn; i++) { p_lo[i] = n_lo[i]; p_hi[i] = n_hi[i]; }
    }
    for (size_t i = 0; i < pn; i++) {
        if (p_lo[i] < p_hi[i] && *count < cap) {
            out[*count].addr = p_lo[i];
            out[*count].len = p_hi[i] - p_lo[i];
            (*count)++;
        }
    }
}

static int uexec_read_kernel_mm_arg_range(uint64_t *lo_out, uint64_t *hi_out)
{
    *lo_out = 0;
    *hi_out = 0;
    long fd = uexec_syscall(__NR_openat, AT_FDCWD, (long)"/proc/self/stat",
                            O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return 0;
    char buf[1024];
    long n = uexec_syscall(__NR_read, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
    uexec_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    if (n <= 0) return 0;
    buf[n] = '\0';
    const char *rp = NULL;
    for (long i = n - 1; i >= 0; i--)
        if (buf[i] == ')') { rp = buf + i; break; }
    if (!rp) return 0;
    const char *p = rp + 1;
    uint64_t min_a = ~0ull, max_a = 0;
    int idx = 0;
    while (*p && *p != '\n' && *p != '\r') {
        while (*p == ' ') p++;
        if (!*p || *p == '\n' || *p == '\r') break;
        const char *tok = p;
        while (*p && *p != ' ' && *p != '\n' && *p != '\r') p++;
        if (idx == 25 || (idx >= 45 && idx <= 48)) {
            uint64_t v = 0;
            int ok = 1;
            for (const char *q = tok; q < p; q++) {
                if (*q < '0' || *q > '9') { ok = 0; break; }
                v = v * 10 + (uint64_t)(*q - '0');
            }
            if (ok && v >= UEXEC_PAGE_SIZE) {
                if (v < min_a) min_a = v;
                if (v > max_a) max_a = v;
            }
        }
        idx++;
    }
    if (min_a >= max_a || max_a - min_a > 4ul * 1024ul * 1024ul)
        return 0;
    *lo_out = min_a & ~(uint64_t)(UEXEC_PAGE_SIZE - 1);
    *hi_out = (max_a + 1 + UEXEC_PAGE_SIZE - 1) & ~(uint64_t)(UEXEC_PAGE_SIZE - 1);
    return *hi_out > *lo_out;
}

static size_t uexec_collect_unmaps(struct uexec_unmap *out, size_t cap,
                                   const struct uexec_keep *keeps, size_t keep_count,
                                   uint64_t vdso_addr)
{
    long fd = uexec_syscall(__NR_openat, AT_FDCWD, (long)"/proc/self/maps",
                            O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return 0;
    size_t count = 0;
    char buf[4096], line[1024];
    size_t ll = 0;
    for (;;) {
        long n = uexec_syscall(__NR_read, fd, (long)buf, sizeof(buf), 0, 0, 0);
        if (n == -EINTR) continue;
        if (n <= 0) break;
        for (long i = 0; i < n; i++) {
            char c = buf[i];
            if (c == '\n') {
                line[ll] = '\0';
                const char *p = line;
                uint64_t lo = 0, hi = 0;
                if (uexec_parse_hex(&p, &lo) && *p == '-') {
                    p++;
                    if (uexec_parse_hex(&p, &hi) && hi > lo && !uexec_is_kernel_vma(line, lo, hi, vdso_addr))
                        uexec_emit_unmap(out, &count, cap, lo, hi, keeps, keep_count);
                }
                ll = 0;
            } else if (ll + 1 < sizeof(line)) {
                line[ll++] = c;
            }
        }
    }
    if (ll > 0) {
        line[ll] = '\0';
        const char *p = line;
        uint64_t lo = 0, hi = 0;
        if (uexec_parse_hex(&p, &lo) && *p == '-') {
            p++;
            if (uexec_parse_hex(&p, &hi) && hi > lo && !uexec_is_kernel_vma(line, lo, hi, vdso_addr))
                uexec_emit_unmap(out, &count, cap, lo, hi, keeps, keep_count);
        }
    }
    uexec_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    return count;
}

static void uexec_close_cloexec_fds(int keep_elf_fd)
{
    /* NOTE: On AArch64, O_DIRECTORY is 040000 while 0200000 is O_DIRECT (which
     * causes openat("/proc/self/fd", ...) to fail with -EINVAL!). Opening
     * /proc/self/fd with plain O_RDONLY | O_CLOEXEC works on all architectures. */
    long dfd = uexec_syscall(__NR_openat, AT_FDCWD, (long)"/proc/self/fd",
                             O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (dfd < 0) {
        /* Fallback when /proc is unavailable: scan standard low FD range. */
        for (int fd = 0; fd < 1024; fd++) {
            if (fd == keep_elf_fd) continue;
            long fl = uexec_syscall(__NR_fcntl, fd, F_GETFD, 0, 0, 0, 0);
            if (fl >= 0 && (fl & FD_CLOEXEC))
                uexec_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        }
        return;
    }
    struct {
        uint64_t d_ino;
        int64_t  d_off;
        uint16_t d_reclen;
        uint8_t  d_type;
        char     d_name[1];
    } *d;
    unsigned char dbuf[4096] __attribute__((aligned(8)));
    for (;;) {
        long n = uexec_syscall(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
        if (n == -EINTR) continue;
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            d = (void *)(dbuf + pos);
            if (d->d_reclen == 0) break;
            if (d->d_name[0] >= '0' && d->d_name[0] <= '9') {
                int fd = 0, ok = 1;
                for (const char *p = d->d_name; *p; p++) {
                    if (*p < '0' || *p > '9') { ok = 0; break; }
                    fd = fd * 10 + (*p - '0');
                }
                if (ok && fd != (int)dfd && fd != keep_elf_fd) {
                    long fl = uexec_syscall(__NR_fcntl, fd, F_GETFD, 0, 0, 0, 0);
                    if (fl >= 0 && (fl & FD_CLOEXEC))
                        uexec_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
                }
            }
            pos += d->d_reclen;
        }
    }
    uexec_syscall(__NR_close, dfd, 0, 0, 0, 0, 0);
}

static __attribute__((noinline)) void uexec_sibling_exit_handler(int sig)
{
    (void)sig;
    for (;;)
        uexec_syscall(__NR_exit, 0, 0, 0, 0, 0, 0);
}

/* Emulate Linux execve() de_thread(): terminate any sibling threads in this
 * thread group before unmapping the old address space. Leaving sibling threads
 * alive across userspace exec leaks threads into the new image and allows them
 * to steal process-directed signals (e.g. SIGCHLD from bubblewrap's signalfd). */
static void uexec_terminate_sibling_threads(void)
{
    long my_pid = uexec_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    long my_tid = uexec_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    if (my_pid <= 0 || my_tid <= 0)
        return;

    int installed = 0;
    struct { uint64_t handler, flags, restorer, mask; } act;
    struct { long tv_sec, tv_nsec; } ts = { 0, 1000000L }; /* 1 ms */

    for (int round = 0; round < 200; round++) {
        long dfd = uexec_syscall(__NR_openat, AT_FDCWD, (long)"/proc/self/task",
                                 O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
        if (dfd < 0)
            return;
        int others = 0;
        unsigned char dbuf[4096] __attribute__((aligned(8)));
        for (;;) {
            long n = uexec_syscall(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
            if (n == -EINTR) continue;
            if (n <= 0) break;
            long pos = 0;
            while (pos < n) {
                struct {
                    uint64_t d_ino;
                    int64_t  d_off;
                    uint16_t d_reclen;
                    uint8_t  d_type;
                    char     d_name[];
                } *d = (void *)(dbuf + pos);
                if (d->d_reclen == 0) break;
                if (d->d_name[0] >= '0' && d->d_name[0] <= '9') {
                    long tid = 0;
                    int ok = 1;
                    for (const char *p = d->d_name; *p; p++) {
                        if (*p < '0' || *p > '9') { ok = 0; break; }
                        tid = tid * 10 + (*p - '0');
                    }
                    if (ok && tid > 0 && tid != my_tid) {
                        if (!installed) {
                            memset(&act, 0, sizeof(act));
                            act.handler = (uint64_t)(uintptr_t)&uexec_sibling_exit_handler;
                            uexec_syscall(__NR_rt_sigaction, 64 /* SIGRTMAX */,
                                          (long)&act, 0, 8, 0, 0);
                            installed = 1;
                        }
                        if (uexec_syscall(__NR_tgkill, my_pid, tid, 64, 0, 0, 0) == 0)
                            others++;
                    }
                }
                pos += d->d_reclen;
            }
        }
        uexec_syscall(__NR_close, dfd, 0, 0, 0, 0, 0);
        if (!others)
            return;
        uexec_syscall(__NR_nanosleep, (long)&ts, 0, 0, 0, 0, 0);
    }
}

static void uexec_reset_kernel_state(void)
{
    struct { uint64_t handler, flags, restorer, mask; } old_act, dfl_act;
    memset(&dfl_act, 0, sizeof(dfl_act));
    for (int sig = 1; sig <= 64; sig++) {
        if (sig == 9 || sig == 19 || sig == 31) continue; /* KILL, STOP, SYS */
        if (uexec_syscall(__NR_rt_sigaction, sig, 0, (long)&old_act, 8, 0, 0) == 0) {
            if (old_act.handler != 0 && old_act.handler != 1)
                uexec_syscall(__NR_rt_sigaction, sig, (long)&dfl_act, 0, 8, 0, 0);
        }
    }
    struct { uint64_t ss_sp; int32_t ss_flags; int32_t _pad; uint64_t ss_size; } ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_flags = 2; /* SS_DISABLE */
    uexec_syscall(__NR_sigaltstack, (long)&ss, 0, 0, 0, 0, 0);
    uexec_syscall(__NR_set_tid_address, 0, 0, 0, 0, 0, 0);
    uexec_syscall(__NR_set_robust_list, 0, 0, 0, 0, 0, 0);
}

/* Executes on the brand-new stack inside [payload_lo, payload_hi); must never
 * touch old stacks, old globals, or helpers that depend on unmapped memory. */
static __attribute__((noinline, noreturn)) void
uexec_finish_on_new_stack(const struct uexec_plan *plan)
{
    for (size_t i = 0; i < plan->unmap_count; i++) {
        uexec_syscall(__NR_munmap, (long)plan->unmaps[i].addr,
                      (long)plan->unmaps[i].len, 0, 0, 0, 0);
    }

    long mapped = uexec_syscall(__NR_mmap, (long)plan->map_base, (long)plan->map_len,
                                3 /* PROT_READ|PROT_WRITE */,
                                0x32 /* MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED */, -1, 0);
    if ((uint64_t)mapped != plan->map_base) {
        static const char m[] = "[svbox-uexec] mmap map_base failed (126)\n";
        uexec_syscall(__NR_write, 2, (long)m, sizeof(m) - 1, 0, 0, 0);
        uexec_syscall(__NR_exit_group, 126, 0, 0, 0, 0, 0);
    }

    uint8_t seg_direct[UEXEC_MAX_SEGS];
    for (size_t i = 0; i < plan->seg_count; i++) {
        seg_direct[i] = 0;
        if (plan->segs[i].direct_ok) {
            uint64_t plo = plan->segs[i].vaddr & ~(uint64_t)(UEXEC_PAGE_SIZE - 1);
            uint64_t phi = (plan->segs[i].vaddr + plan->segs[i].memsz + UEXEC_PAGE_SIZE - 1) &
                           ~(uint64_t)(UEXEC_PAGE_SIZE - 1);
            uint64_t off_pg = plan->segs[i].file_off & ~(uint64_t)(UEXEC_PAGE_SIZE - 1);
            long dm = uexec_syscall(__NR_mmap, (long)plo, (long)(phi - plo),
                                    (long)plan->segs[i].prot,
                                    0x12 /* MAP_PRIVATE|MAP_FIXED */,
                                    (long)plan->elf_fd, (long)off_pg);
            if ((uint64_t)dm == plo) {
                seg_direct[i] = 1;
                continue;
            }
        }
        if (plan->segs[i].filesz > 0) {
            long r = uexec_pread_all((int)plan->elf_fd,
                                     (void *)(uintptr_t)plan->segs[i].vaddr,
                                     (size_t)plan->segs[i].filesz,
                                     plan->segs[i].file_off);
            if (r < 0) {
                static const char m[] = "[svbox-uexec] pread failed (125)\n";
                uexec_syscall(__NR_write, 2, (long)m, sizeof(m) - 1, 0, 0, 0);
                uexec_syscall(__NR_exit_group, 125, 0, 0, 0, 0, 0);
            }
        }
    }
    uexec_syscall(__NR_close, (long)plan->elf_fd, 0, 0, 0, 0, 0);

    for (size_t i = 0; i < plan->prot_count; i++) {
        int covered_direct = 0;
        uint64_t pa = plan->prots[i].addr, pb = pa + plan->prots[i].len;
        for (size_t s = 0; s < plan->seg_count; s++) {
            if (!seg_direct[s]) continue;
            uint64_t slo = plan->segs[s].vaddr & ~(uint64_t)(UEXEC_PAGE_SIZE - 1);
            uint64_t shi = (plan->segs[s].vaddr + plan->segs[s].memsz + UEXEC_PAGE_SIZE - 1) &
                           ~(uint64_t)(UEXEC_PAGE_SIZE - 1);
            if (slo <= pa && pb <= shi && plan->segs[s].prot == plan->prots[i].prot) {
                covered_direct = 1;
                break;
            }
        }
        if (covered_direct)
            continue;
        int is_exec = (plan->prots[i].prot & 4 /* PROT_EXEC */) != 0;
        /* Fast path: try direct mprotect first (succeeds directly with
         * ALLOW_WRITABLE_CODE_MEMORY without touching PR_HM_JIT). */
        long rc = uexec_syscall(__NR_mprotect, (long)plan->prots[i].addr,
                                (long)plan->prots[i].len,
                                (long)plan->prots[i].prot, 0, 0, 0);
        if (rc != 0 && is_exec) {
            for (int attempt = 0; attempt < 32; attempt++) {
                uexec_syscall(__NR_prctl, 0x6a6974 /* PR_HM_JIT */, 0, 0, 0, 0, 0);
                rc = uexec_syscall(__NR_mprotect, (long)plan->prots[i].addr,
                                   (long)plan->prots[i].len,
                                   (long)plan->prots[i].prot, 0, 0, 0);
                uexec_syscall(__NR_prctl, 0x6a6974 /* PR_HM_JIT */, 0, 1, 0, 0, 0);
                if (rc == 0)
                    break;
                uexec_syscall(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
            }
        }
        if (rc != 0) {
            static const char m[] = "[svbox-uexec] mprotect failed (124)\n";
            uexec_syscall(__NR_write, 2, (long)m, sizeof(m) - 1, 0, 0, 0);
            uexec_syscall(__NR_exit_group, 124, 0, 0, 0, 0, 0);
        }
        if (is_exec) {
            uint64_t ctr = 0;
            __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
            uintptr_t dline = (uintptr_t)4 << ((ctr >> 16) & 0xf);
            uintptr_t iline = (uintptr_t)4 << (ctr & 0xf);
            uintptr_t s = (uintptr_t)plan->prots[i].addr;
            uintptr_t e = s + (uintptr_t)plan->prots[i].len;
            for (uintptr_t p = s & ~(dline - 1); p < e; p += dline)
                __asm__ volatile("dc cvau, %0" : : "r"(p) : "memory");
            __asm__ volatile("dsb ish" : : : "memory");
            for (uintptr_t p = s & ~(iline - 1); p < e; p += iline)
                __asm__ volatile("ic ivau, %0" : : "r"(p) : "memory");
            __asm__ volatile("dsb ish\nisb" : : : "memory");
        }
    }

    uint64_t init_sp = plan->init_sp;
    uint64_t entry_pc = plan->entry_pc;
    __asm__ volatile(
        "mov sp, %0\n"
        "mov x0, #0\n"
        "mov x1, #0\n"
        "mov x2, #0\n"
        "mov x29, #0\n"
        "br %1\n"
        :
        : "r"(init_sp), "r"(entry_pc)
        : "x0", "x1", "x2", "memory"
    );
    for (;;) uexec_syscall(__NR_exit_group, 123, 0, 0, 0, 0, 0);
}

static long userspace_reexec_loader(const char *loader_path, char *const argv[],
                                    char *const envp[], long handoff_fd,
                                    svbox_handoff_t *handoff)
{
    if (!loader_path || !loader_path[0])
        return -ENOENT;
    uint64_t payload_lo = g_payload_config.payload_lo;
    uint64_t payload_hi = g_payload_config.payload_hi;
    if (!payload_lo || payload_hi <= payload_lo)
        return -EACCES;

    long elf_fd_l = uexec_syscall(__NR_openat, AT_FDCWD, (long)loader_path, O_RDONLY, 0, 0, 0);
    if (elf_fd_l < 0)
        return elf_fd_l;
    int elf_fd = (int)elf_fd_l;
    if (elf_fd < 3) {
        long hi = uexec_syscall(__NR_fcntl, elf_fd, 0 /* F_DUPFD */, 3, 0, 0, 0);
        uexec_syscall(__NR_close, elf_fd, 0, 0, 0, 0, 0);
        if (hi < 0) return hi;
        elf_fd = (int)hi;
    }

    Elf64_Ehdr ehdr;
    if (uexec_pread_all(elf_fd, &ehdr, sizeof(ehdr), 0) != (long)sizeof(ehdr) ||
        ehdr.e_ident[EI_MAG0] != ELFMAG0 || ehdr.e_ident[EI_MAG1] != ELFMAG1 ||
        ehdr.e_ident[EI_MAG2] != ELFMAG2 || ehdr.e_ident[EI_MAG3] != ELFMAG3 ||
        ehdr.e_ident[EI_CLASS] != ELFCLASS64 || ehdr.e_machine != EM_AARCH64 ||
        ehdr.e_type != ET_EXEC || ehdr.e_phentsize != sizeof(Elf64_Phdr) ||
        ehdr.e_phnum == 0 || ehdr.e_phnum > UEXEC_MAX_PHDRS) {
        uexec_syscall(__NR_close, elf_fd, 0, 0, 0, 0, 0);
        return -ENOEXEC;
    }

    Elf64_Phdr phdrs[UEXEC_MAX_PHDRS];
    size_t ph_bytes = (size_t)ehdr.e_phnum * sizeof(Elf64_Phdr);
    if (uexec_pread_all(elf_fd, phdrs, ph_bytes, ehdr.e_phoff) != (long)ph_bytes) {
        uexec_syscall(__NR_close, elf_fd, 0, 0, 0, 0, 0);
        return -ENOEXEC;
    }

    struct uexec_seg segs[UEXEC_MAX_SEGS];
    uint64_t seg_lo[UEXEC_MAX_SEGS], seg_hi[UEXEC_MAX_SEGS], seg_prot[UEXEC_MAX_SEGS];
    size_t seg_count = 0;
    uint64_t min_pg = ~0ull, max_pg = 0, phdr_vaddr = 0;
    for (uint16_t i = 0; i < ehdr.e_phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type == PT_INTERP || ph->p_type == PT_DYNAMIC) {
            uexec_syscall(__NR_close, elf_fd, 0, 0, 0, 0, 0);
            return -ENOEXEC;
        }
        if (ph->p_type == PT_PHDR) {
            phdr_vaddr = ph->p_vaddr;
        } else if (ph->p_type == PT_LOAD) {
            if (seg_count >= UEXEC_MAX_SEGS || ph->p_filesz > ph->p_memsz) {
                uexec_syscall(__NR_close, elf_fd, 0, 0, 0, 0, 0);
                return -ENOEXEC;
            }
            uint64_t plo = ph->p_vaddr & ~(uint64_t)(UEXEC_PAGE_SIZE - 1);
            uint64_t phi = (ph->p_vaddr + ph->p_memsz + UEXEC_PAGE_SIZE - 1) & ~(uint64_t)(UEXEC_PAGE_SIZE - 1);
            if (phi <= plo) continue;
            if (plo < min_pg) min_pg = plo;
            if (phi > max_pg) max_pg = phi;
            if (!phdr_vaddr && ph->p_offset <= ehdr.e_phoff &&
                ehdr.e_phoff < ph->p_offset + ph->p_filesz)
                phdr_vaddr = ph->p_vaddr + (ehdr.e_phoff - ph->p_offset);
            uint64_t pr = 0;
            if (ph->p_flags & PF_R) pr |= 1;
            if (ph->p_flags & PF_W) pr |= 2;
            if (ph->p_flags & PF_X) pr |= 4;
            segs[seg_count].file_off = ph->p_offset;
            segs[seg_count].vaddr = ph->p_vaddr;
            segs[seg_count].filesz = ph->p_filesz;
            segs[seg_count].memsz = ph->p_memsz;
            segs[seg_count].prot = pr;
            segs[seg_count].direct_ok =
                ((g_payload_config.ro_file_map[0] || g_payload_config.payload_path[0]) &&
                 !(pr & 2) && ph->p_filesz == ph->p_memsz &&
                 (ph->p_offset & (UEXEC_PAGE_SIZE - 1)) ==
                 (ph->p_vaddr & (UEXEC_PAGE_SIZE - 1))) ? 1 : 0;
            seg_lo[seg_count] = plo;
            seg_hi[seg_count] = phi;
            seg_prot[seg_count] = pr;
            seg_count++;
        }
    }
    if (seg_count == 0 || min_pg >= max_pg) {
        uexec_syscall(__NR_close, elf_fd, 0, 0, 0, 0, 0);
        return -ENOEXEC;
    }
    /* Clear direct_ok if any two segments share a page. */
    for (size_t i = 0; i < seg_count; i++) {
        if (!segs[i].direct_ok) continue;
        for (size_t j = 0; j < seg_count; j++) {
            if (i != j && seg_lo[i] < seg_hi[j] && seg_lo[j] < seg_hi[i]) {
                segs[i].direct_ok = 0;
                break;
            }
        }
    }

    uint64_t bounds[UEXEC_MAX_SEGS * 2];
    size_t bc = 0;
    for (size_t i = 0; i < seg_count; i++) { bounds[bc++] = seg_lo[i]; bounds[bc++] = seg_hi[i]; }
    for (size_t i = 1; i < bc; i++) {
        uint64_t key = bounds[i];
        size_t j = i;
        while (j > 0 && bounds[j - 1] > key) { bounds[j] = bounds[j - 1]; j--; }
        bounds[j] = key;
    }
    size_t uc = 0;
    for (size_t i = 0; i < bc; i++)
        if (uc == 0 || bounds[i] != bounds[uc - 1]) bounds[uc++] = bounds[i];

    struct uexec_prot prots[UEXEC_MAX_PROTS];
    size_t prot_count = 0;
    for (size_t i = 0; i + 1 < uc; i++) {
        uint64_t lo = bounds[i], hi = bounds[i + 1], pr = 0;
        for (size_t s = 0; s < seg_count; s++)
            if (seg_lo[s] <= lo && hi <= seg_hi[s]) pr |= seg_prot[s];
        if (prot_count > 0 &&
            prots[prot_count - 1].addr + prots[prot_count - 1].len == lo &&
            prots[prot_count - 1].prot == pr) {
            prots[prot_count - 1].len += (hi - lo);
        } else if (prot_count < UEXEC_MAX_PROTS) {
            prots[prot_count].addr = lo;
            prots[prot_count].len = hi - lo;
            prots[prot_count].prot = pr;
            prot_count++;
        }
    }

    /* Allocate fresh 8 MiB stack above 4 GiB and outside [0x3e..0x40) GiB. */
    static const uint64_t hints[6] = {
        0x7d80000000ull, 0x7c80000000ull, 0x7b80000000ull,
        0x5800000000ull, 0x4800000000ull, 0
    };
    uint64_t stack_base = 0;
    for (int hi = 0; hi < 6; hi++) {
        long r = uexec_syscall(__NR_mmap, (long)hints[hi], (long)UEXEC_STACK_SIZE,
                               3 /* PROT_READ|PROT_WRITE */,
                               0x20022 /* MAP_PRIVATE|MAP_ANONYMOUS|MAP_STACK */, -1, 0);
        if (r < 0 && r > -4096) continue;
        uint64_t lo = (uint64_t)r, end = lo + UEXEC_STACK_SIZE;
        int bad = (lo < 0x100000000ull) ||
                  (lo < 0x4000000000ull && 0x3e00000000ull < end) ||
                  (lo < max_pg && min_pg < end) ||
                  (lo < payload_hi && payload_lo < end);
        if (!bad) { stack_base = lo; break; }
        uexec_syscall(__NR_munmap, (long)lo, (long)UEXEC_STACK_SIZE, 0, 0, 0, 0);
    }
    if (!stack_base) {
        uexec_syscall(__NR_close, elf_fd, 0, 0, 0, 0, 0);
        return -ENOMEM;
    }
    uint64_t stack_top = stack_base + UEXEC_STACK_SIZE;
    uint64_t plan_limit = stack_base + 512ul * 1024ul;

    size_t argc = 0;
    while (argv && argv[argc]) argc++;
    size_t envc = 0;
    while (envp && envp[envc]) envc++;

    size_t total_str = 0;
    for (size_t i = 0; i < argc; i++) total_str += strlen(argv[i]) + 1;
    for (size_t i = 0; i < envc; i++) total_str += strlen(envp[i]) + 1;
    size_t execfn_len = strlen(loader_path) + 1;

    uint64_t scalar_aux[16][2];
    size_t scalar_count = 0;
    size_t gpairs = (size_t)(g_payload_config.guest_auxv_bytes / (2 * sizeof(uint64_t)));
    for (size_t i = 0; i < gpairs && i < CONFIG_AUXV_PAIRS && scalar_count < 16; i++) {
        uint64_t t = g_payload_config.guest_auxv[i * 2];
        uint64_t v = g_payload_config.guest_auxv[i * 2 + 1];
        if (t == AT_NULL) break;
        if (t == AT_HWCAP || t == AT_CLKTCK || t == AT_FLAGS || t == 26 /* AT_HWCAP2 */ ||
            t == 33 /* AT_SYSINFO_EHDR */ || t == 19 || t == 20 || t == 21 || t == 51) {
            if (g_payload_config.ro_exec_policy == 2) {
                const uint64_t kHybridHwcapClear =
                    (1ULL << 13) | (1ULL << 14) | (1ULL << 17) | (1ULL << 18) |
                    (1ULL << 19) | (1ULL << 21) | (1ULL << 22) | (1ULL << 23);
                if (t == AT_HWCAP) v &= ~kHybridHwcapClear;
                else if (t == 26 /* AT_HWCAP2 */) v = 0;
            }
            scalar_aux[scalar_count][0] = t;
            scalar_aux[scalar_count][1] = v;
            scalar_count++;
        }
    }

    size_t aux_pairs = 14 + scalar_count;
    size_t vec_bytes = (1 + argc + 1 + envc + 1 + aux_pairs * 2) * sizeof(uint64_t);
    uint64_t cursor = stack_top - 16;
    if (cursor < plan_limit + 16 + execfn_len + total_str + vec_bytes + 4096) {
        uexec_syscall(__NR_munmap, (long)stack_base, (long)UEXEC_STACK_SIZE, 0, 0, 0, 0);
        uexec_syscall(__NR_close, elf_fd, 0, 0, 0, 0, 0);
        return -E2BIG;
    }

    cursor -= 16;
    uint64_t at_random = cursor;
    unsigned char rnd[16];
    for (int i = 0; i < 16; i++) rnd[i] = (unsigned char)(0xa5u ^ (i * 29u));
    uexec_syscall(__NR_getrandom, (long)rnd, 16, 0, 0, 0, 0);
    memcpy((void *)(uintptr_t)at_random, rnd, 16);

    cursor -= execfn_len;
    uint64_t at_execfn = cursor;
    memcpy((void *)(uintptr_t)at_execfn, loader_path, execfn_len);

    uint64_t str_start = cursor - total_str;
    uint64_t init_sp = (str_start - vec_bytes) & ~(uint64_t)15;
    uint64_t *sp = (uint64_t *)(uintptr_t)init_sp;
    size_t w = 0;
    uint64_t sc = str_start;

    sp[w++] = (uint64_t)argc;
    for (size_t i = 0; i < argc; i++) {
        size_t l = strlen(argv[i]) + 1;
        memcpy((void *)(uintptr_t)sc, argv[i], l);
        sp[w++] = sc;
        sc += l;
    }
    sp[w++] = 0;
    for (size_t i = 0; i < envc; i++) {
        size_t l = strlen(envp[i]) + 1;
        memcpy((void *)(uintptr_t)sc, envp[i], l);
        sp[w++] = sc;
        sc += l;
    }
    sp[w++] = 0;

    sp[w++] = AT_PHDR;    sp[w++] = phdr_vaddr;
    sp[w++] = AT_PHENT;   sp[w++] = ehdr.e_phentsize;
    sp[w++] = AT_PHNUM;   sp[w++] = ehdr.e_phnum;
    sp[w++] = AT_PAGESZ;  sp[w++] = UEXEC_PAGE_SIZE;
    sp[w++] = AT_BASE;    sp[w++] = 0;
    sp[w++] = AT_ENTRY;   sp[w++] = ehdr.e_entry;
    sp[w++] = AT_UID;     sp[w++] = (uint64_t)uexec_syscall(__NR_getuid, 0, 0, 0, 0, 0, 0);
    sp[w++] = AT_EUID;    sp[w++] = (uint64_t)uexec_syscall(__NR_geteuid, 0, 0, 0, 0, 0, 0);
    sp[w++] = AT_GID;     sp[w++] = (uint64_t)uexec_syscall(__NR_getgid, 0, 0, 0, 0, 0, 0);
    sp[w++] = AT_EGID;    sp[w++] = (uint64_t)uexec_syscall(__NR_getegid, 0, 0, 0, 0, 0, 0);
    sp[w++] = AT_SECURE;  sp[w++] = 0;
    sp[w++] = AT_RANDOM;  sp[w++] = at_random;
    sp[w++] = AT_EXECFN;  sp[w++] = at_execfn;
    for (size_t i = 0; i < scalar_count; i++) {
        sp[w++] = scalar_aux[i][0];
        sp[w++] = scalar_aux[i][1];
    }
    sp[w++] = AT_NULL;    sp[w++] = 0;

    /* Ensure child handoff marks userspace_exec=1 so child replaces old payload. */
    if (handoff && !handoff->cfg.userspace_exec && handoff_fd >= 0) {
        handoff->cfg.userspace_exec = 1;
        uexec_syscall(__NR_pwrite64, handoff_fd, (long)handoff, sizeof(*handoff), 0, 0, 0);
        uexec_syscall(__NR_lseek, handoff_fd, 0, 0, 0, 0, 0);
    }

    struct uexec_plan *plan = (struct uexec_plan *)(uintptr_t)(stack_base + 4096);
    struct uexec_unmap *unmaps = (struct uexec_unmap *)(uintptr_t)(stack_base + 12288);
    memset(plan, 0, sizeof(*plan));
    plan->work_sp = stack_base + 327680;
    plan->init_sp = init_sp;
    plan->entry_pc = ehdr.e_entry;
    plan->elf_fd = (uint64_t)elf_fd;
    plan->map_base = min_pg;
    plan->map_len = max_pg - min_pg;
    plan->unmaps = unmaps;
    plan->seg_count = seg_count;
    for (size_t i = 0; i < seg_count; i++) plan->segs[i] = segs[i];
    plan->prot_count = prot_count;
    for (size_t i = 0; i < prot_count; i++) plan->prots[i] = prots[i];

    uint64_t vdso_addr = 0;
    for (size_t i = 0; i < scalar_count; i++) {
        if (scalar_aux[i][0] == 33 /* AT_SYSINFO_EHDR */)
            vdso_addr = scalar_aux[i][1];
    }
    uint64_t mm_arg_lo = 0, mm_arg_hi = 0;
    int has_mm_arg = uexec_read_kernel_mm_arg_range(&mm_arg_lo, &mm_arg_hi);
    struct uexec_keep keeps[4] = {
        { stack_base, stack_top },
        { payload_lo, payload_hi },
        { 0, 0 },
        { 0, 0 },
    };
    size_t keep_count = 2;
    if (vdso_addr >= 0x4000ull) {
        keeps[keep_count].lo = vdso_addr - 0x3000ull;
        keeps[keep_count].hi = vdso_addr + 0x4000ull;
        keep_count++;
    }
    if (has_mm_arg && !(mm_arg_lo < max_pg && min_pg < mm_arg_hi)) {
        keeps[keep_count].lo = mm_arg_lo;
        keeps[keep_count].hi = mm_arg_hi;
        keep_count++;
    }
    plan->unmap_count = uexec_collect_unmaps(unmaps, UEXEC_MAX_UNMAPS, keeps, keep_count, vdso_addr);

    /* Point of no return: stop sibling threads (de_thread), close O_CLOEXEC FDs,
     * reset exec state, pivot stack. */
    uexec_terminate_sibling_threads();
    uexec_close_cloexec_fds(elf_fd);
    uexec_reset_kernel_state();

    void (*finish_fn)(const struct uexec_plan *) = uexec_finish_on_new_stack;
    uint64_t wsp = plan->work_sp;
    __asm__ volatile(
        "mov sp, %0\n"
        "mov x0, %1\n"
        "br %2\n"
        :
        : "r"(wsp), "r"(plan), "r"(finish_fn)
        : "x0", "memory"
    );
    return -ENOEXEC;
}

long vfs_execve_context(long number, long a[6], const struct vfs_path_context *context)
{
    int at = number == __NR_execveat;
    int dirfd = at ? (int)a[0] : AT_FDCWD;
    int flags = at ? (int)a[4] : 0;
    const char *path = (const char *)a[at ? 1 : 0];
    char *const *argv = (void *)a[at ? 2 : 1];
    char *const *env = (void *)a[at ? 3 : 2];
    payload_config_t *cfg = &g_payload_config;
    if (flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW))
        return -EINVAL;
    if (!path)
        return -EFAULT;
    /* fexecve runs the object the FD names, never whatever its name
     * resolves to now: the child loader opens it through /proc/self/fd. Like
     * the kernel, only a regular executable qualifies (a directory or an
     * O_PATH symlink FD is EACCES), AT_EXECFN and a script's file argument
     * are /dev/fd/N, and a script behind an O_CLOEXEC FD is ENOENT. */
    char fd_host[32] = "", fd_guest[32] = "";
    char named[CONFIG_MAX_PATH] = "";
    int exec_fd = -1;
    /* The object to run: a copy pinned when the guard checked it. */
    int object = context && context->pinned > 0 ? context->pinned : dirfd;
    if (!*path) {
        if (!(flags & AT_EMPTY_PATH))
            return -ENOENT;
        struct stat st;
        long rc = raw_syscall(__NR_fstat, object, (long)&st, 0, 0, 0, 0);
        if (rc < 0)
            return rc;
        if ((st.st_mode & S_IFMT) != S_IFREG)
            return -EACCES;
        fd_name(fd_host, "/proc/self/fd/", object);
        fd_name(fd_guest, "/dev/fd/", dirfd);
        rc = raw_syscall(__NR_faccessat, AT_FDCWD, (long)fd_host, 1, 0, 0, 0);
        if (rc < 0)
            return rc;
        /* /proc/self/exe: the guest name, else the kernel's own link text. */
        if (vfs_fd_guest_path(object, named, sizeof(named)) < 0) {
            rc = raw_syscall(__NR_readlinkat, AT_FDCWD, (long)fd_host, (long)named,
                             sizeof(named) - 1, 0, 0);
            named[rc > 0 ? rc : 0] = 0;
            if (rc <= 0) strcpy(named, fd_guest);
        }
        exec_fd = object;
        path = fd_guest;
    }
    if (!cfg->loader_path[0])
        return -ENOENT;
    size_t argc = 0;
    while (argv && argv[argc]) {
        if (++argc >= MAX_ARGS)
            return -E2BIG;
    }
    long mem = vfs_scratch_alloc(sizeof(ExecScratch));
    if ((unsigned long)mem >= (unsigned long)-4095)
        return mem;
    ExecScratch *s = (void *)mem;
    /* A large vector is mapped separately (a vfork child's exec leaves it in
     * the shared parent, like any memory a vfork child allocates). */
    size_t argv_bytes = 0;
    s->argv = s->inline_argv;
    if (argc >= EXEC_ARGS) {
        argv_bytes = (argc + CHAIN_EXTRA) * sizeof(char *);
        long array = svbox_internal_mmap(argv_bytes, 3, 0x22, -1, 0);
        if ((unsigned long)array >= (unsigned long)-4095) {
            vfs_scratch_free((void *)mem, sizeof(ExecScratch));
            return array;
        }
        s->argv = (char **)array;
    }
    long transport = -1;
    long handoff_fd = -1;
    long ret;
    long fd_copy = -1;
    /* Isolation mode: the program (the final ELF) and its interpreter as
     * FDs the broker opened; the child loader reads only those. */
    long target_fd = -1, interp_fd = -1;
    long binfmt_open_fd = -1;
    int ksu_su_exec = 0;
    long ksu_su_session_fd = -1;
    if (exec_fd >= 0) {
        /* The guest's FD may be close-on-exec: the chain gets its own copy,
         * which the child loader closes once it has opened the program. In
         * isolation mode the broker reopens it, so the copy stays here. */
        fd_copy = raw_syscall(__NR_fcntl, exec_fd, cfg->isolate ? F_DUPFD_CLOEXEC : F_DUPFD, 3,
                              0, 0, 0);
        if (fd_copy < 0) { ret = fd_copy; goto done; }
        fd_name(s->host, "/proc/self/fd/", (int)fd_copy);
        strcpy(s->guest, named);
    } else if (cfg->isolate) {
        target_fd = vfs_open_exec_path(dirfd, path, !(flags & AT_SYMLINK_NOFOLLOW),
                                         s->guest, s->host, sizeof(s->host), context);
        if (target_fd < 0) { ret = target_fd; goto done; }
    } else {
        if (ksu_sucompat_match_path(path) && ksu_sucompat_allowed()) {
            const char *su_tgt = ksu_sucompat_target_guest();
            ret = vfs_resolve_exec_path_nodac(AT_FDCWD, su_tgt, true,
                                              s->guest, s->host, sizeof(s->host), context);
            if (ret == 0)
                ksu_su_exec = 1;
        }
        if (!ksu_su_exec) {
            ret = vfs_resolve_exec_path(dirfd, path, !(flags & AT_SYMLINK_NOFOLLOW),
                                          s->guest, s->host, sizeof(s->host), context);
            if (ret < 0)
                goto done;
            if (ksu_sucompat_match_path(s->guest) && ksu_sucompat_allowed()) {
                const char *su_tgt = ksu_sucompat_target_guest();
                ret = vfs_resolve_exec_path_nodac(AT_FDCWD, su_tgt, true,
                                                  s->guest, s->host, sizeof(s->host), context);
                if (ret == 0)
                    ksu_su_exec = 1;
            }
        }
    }
    if (!strcmp(s->host, cfg->loader_path)) {
        ret = -EPERM;
        goto done;
    }
    /* fexecve already checked the FD's own object (fstat above); its
     * internal /proc/self/fd/N name is a magic link that must be followed,
     * whatever AT_SYMLINK_NOFOLLOW asked of the (empty) path. */
    int n = read_executable_ex(s->host, !ksu_su_exec && exec_fd < 0 && (flags & AT_SYMLINK_NOFOLLOW),
                               s->header[0], &target_fd, ksu_su_exec);
    if (n < 0) { ret = n; goto done; }
    char *target = s->host;
    /* Like the kernel, an interpreter may itself be a script: level i's
     * interpreter and optional argument are names[i] and options[i]. */
    char *names[SCRIPT_DEPTH], *options[SCRIPT_DEPTH];
    int depth = 0;
    const struct binfmt_entry *bf = NULL;
    while (!elf_magic(s->header[depth], n)) {
        bf = binfmt_find_match(cfg, (const uint8_t *)s->header[depth], n);
        if (bf)
            break;
        char *header = s->header[depth];
        if (n < 3 || header[0] != '#' || header[1] != '!') {
            ret = -ENOEXEC;
            goto done;
        }
        if (depth == SCRIPT_DEPTH) { ret = -ELOOP; goto done; }
        char *end = strchr(header, '\n');
        if (!end && n == 255) { ret = -ENOEXEC; goto done; }
        if (end) *end = 0;
        end = header + strlen(header);
        while (end > header && (end[-1] == ' ' || end[-1] == '\t')) *--end = 0;
        char *interpreter = header + 2, *optional_arg = NULL;
        while (*interpreter == ' ' || *interpreter == '\t') interpreter++;
        char *arg = interpreter;
        while (*arg && *arg != ' ' && *arg != '\t') arg++;
        if (*arg) {
            *arg++ = 0;
            while (*arg == ' ' || *arg == '\t') arg++;
            if (*arg) optional_arg = arg;
        }
        if (!*interpreter) { ret = -ENOEXEC; goto done; }
        if (!depth && exec_fd >= 0) {
            long fd_flags = object != dirfd ? context->pinned_cloexec :
                raw_syscall(__NR_fcntl, exec_fd, F_GETFD, 0, 0, 0, 0);
            if (fd_flags < 0 || (fd_flags & FD_CLOEXEC)) { ret = -ENOENT; goto done; }
        }
        names[depth] = interpreter;
        options[depth++] = optional_arg;
        long previous = target_fd;
        target_fd = -1;
        if (cfg->isolate) {
            ret = target_fd = vfs_open_exec_path(AT_FDCWD, interpreter, true, s->interpreter_guest,
                                                   s->interpreter_host, sizeof(s->interpreter_host),
                                                   context);
            if (ret >= 0) ret = 0;
        } else {
            ret = vfs_resolve_exec_path(AT_FDCWD, interpreter, true,
                                          s->interpreter_guest, s->interpreter_host,
                                          sizeof(s->interpreter_host), context);
        }
        if (ret < 0) {
            if (previous >= 0) raw_syscall(__NR_close, previous, 0, 0, 0, 0, 0);
            goto done;
        }
        n = read_executable(s->interpreter_host, 0, s->header[depth], &target_fd);
        if (previous >= 0) raw_syscall(__NR_close, previous, 0, 0, 0, 0, 0);
        if (n < 0) { ret = n; goto done; }
        target = s->interpreter_host;
    }
    int script = depth > 0;
    int exec_host_interp = 0;
    if (bf) {
        if (bf->flags & BINFMT_FLAG_OPEN) {
            if (target_fd >= 0) {
                binfmt_open_fd = target_fd;
                target_fd = -1;
                raw_syscall(__NR_lseek, binfmt_open_fd, 0, 0, 0, 0, 0);
            } else if (exec_fd >= 0 && !script) {
                binfmt_open_fd = raw_syscall(__NR_fcntl, exec_fd, F_DUPFD_CLOEXEC, 3, 0, 0, 0);
            } else {
                binfmt_open_fd = raw_syscall(__NR_openat, AT_FDCWD, (long)target,
                                             O_RDONLY | O_CLOEXEC, 0, 0, 0);
            }
            if (binfmt_open_fd < 0) { ret = binfmt_open_fd; goto done; }
            if (binfmt_open_fd < 3) {
                long hi = raw_syscall(__NR_fcntl, binfmt_open_fd, F_DUPFD_CLOEXEC, 3, 0, 0, 0);
                raw_syscall(__NR_close, binfmt_open_fd, 0, 0, 0, 0, 0);
                if (hi < 0) { binfmt_open_fd = -1; ret = hi; goto done; }
                binfmt_open_fd = hi;
            }
        }
        if (target_fd >= 0) {
            raw_syscall(__NR_close, target_fd, 0, 0, 0, 0, 0);
            target_fd = -1;
        }
        if (bf->flags & BINFMT_FLAG_GUEST) {
            if (cfg->isolate) {
                ret = target_fd = vfs_open_exec_path(AT_FDCWD, bf->interp, true,
                                                       s->binfmt_interp_guest,
                                                       s->binfmt_interp_host,
                                                       sizeof(s->binfmt_interp_host),
                                                       context);
                if (ret >= 0) ret = 0;
            } else {
                ret = vfs_resolve_exec_path(AT_FDCWD, bf->interp, true,
                                              s->binfmt_interp_guest,
                                              s->binfmt_interp_host,
                                              sizeof(s->binfmt_interp_host),
                                              context);
            }
            if (ret < 0) { target_fd = -1; goto done; }
            target = s->binfmt_interp_host;
        } else {
            if (cfg->isolate) {
                ret = -EPERM;
                goto done;
            }
            if ((ret = copy_bounded(s->binfmt_interp_host, sizeof(s->binfmt_interp_host),
                                    bf->interp)) < 0)
                goto done;
            target = s->binfmt_interp_host;
            exec_host_interp = 1;
        }
        char bf_hdr[256];
        int bfn = read_executable(target, 0, bf_hdr, &target_fd);
        if (bfn < 0) { ret = bfn; goto done; }
        if (!elf_magic(bf_hdr, bfn)) { ret = -ELIBBAD; goto done; }
    }
    int dynamic = 0;
    int resolve_interp = (cfg->isolate | (cfg->guard == GUARD_READS)) && !exec_host_interp;
    if (resolve_interp) {
        /* The dynamic linker is loaded content too: resolve it with guest
         * symlinks and the read policy instead of lexical host mapping (an
         * isolated child loader cannot open it at all). */
        dynamic = elf_interpreter(target, target_fd, s);
        if (dynamic < 0) { ret = dynamic; goto done; }
        if (dynamic) {
            if (cfg->isolate) {
                ret = interp_fd = vfs_open_exec_path(AT_FDCWD, s->elf_interp, true,
                                                       s->elf_interp_guest, s->elf_interp_host,
                                                       sizeof(s->elf_interp_host), context);
                if (ret >= 0) ret = 0;
            } else {
                ret = vfs_resolve_exec_path(AT_FDCWD, s->elf_interp, true,
                                              s->elf_interp_guest, s->elf_interp_host,
                                              sizeof(s->elf_interp_host), context);
            }
            if (ret < 0) { interp_fd = -1; goto done; }
            char magic[256];
            n = read_executable(s->elf_interp_host, 0, magic, &interp_fd);
            if (n < 0) { ret = n; goto done; }
            if (!elf_magic(magic, n)) { ret = -ELIBBAD; goto done; }
        }
    }
    if (ksu_su_exec) {
        int erc = ksu_escape_with_root_profile();
        if (erc < 0) { ret = erc; goto done; }
        ksu_su_session_fd = ksu_install_su_session_fd();
    }
    /* Materialize any pending COW mount table before copying cfg into handoff. */
    extern void ns_domain_prepare_exec(void);
    ns_domain_prepare_exec();
    /* Populate binary child-loader handoff struct (transferred via memfd). */
    memset(&s->handoff, 0, sizeof(s->handoff));
    s->handoff.magic = SVBOX_HANDOFF_MAGIC;
    s->handoff.version = SVBOX_HANDOFF_VERSION;
    s->handoff.size = sizeof(svbox_handoff_t);
    memcpy(&s->handoff.cfg, cfg, sizeof(s->handoff.cfg));
    if (ksu_su_exec) {
        s->handoff.cfg.ksu_su_fd = (int32_t)ksu_su_session_fd;
    } else if (cfg->ksu_su_fd >= 0) {
        long fl = raw_syscall(__NR_fcntl, cfg->ksu_su_fd, F_GETFD, 0, 0, 0, 0);
        if (fl < 0 || (fl & FD_CLOEXEC))
            s->handoff.cfg.ksu_su_fd = -1;
    }
    s->handoff.cfg.guest_auxv_bytes = 0;
    s->handoff.cfg.protected_count = 0;

    const char *final_guest = bf
        ? ((bf->flags & BINFMT_FLAG_GUEST) ? s->binfmt_interp_guest : NULL)
        : (script ? s->interpreter_guest : s->guest);
    char mapped_target[CONFIG_MAX_PATH];
    const char *exec_host = target;
    if (final_guest && ro_file_map_lookup(final_guest, mapped_target, sizeof(mapped_target)))
        exec_host = mapped_target;

    if ((ret = copy_bounded(s->handoff.exec_target, sizeof(s->handoff.exec_target), exec_host)) < 0 ||
        (ret = copy_bounded(s->handoff.exec_path, sizeof(s->handoff.exec_path),
                            exec_fd >= 0 ? fd_guest : s->guest)) < 0 ||
        (ret = copy_bounded(s->handoff.exec_exe, sizeof(s->handoff.exec_exe),
                            script ? s->interpreter_guest : s->guest)) < 0)
        goto done;

    /* Kernel comm: basename of the path as passed (symlink name included). */
    const char *name = path;
    for (const char *p = path; *p; p++)
        if (*p == '/' && p[1]) name = p + 1;
    if (*name && *name != '/') {
        if ((ret = copy_bounded(s->handoff.exec_name, sizeof(s->handoff.exec_name), name)) < 0)
            goto done;
    }

    if (dynamic && !cfg->isolate && (cfg->guard == GUARD_READS || cfg->ro_file_map[0])) {
        char mapped_interp[CONFIG_MAX_PATH];
        const char *interp_host = s->elf_interp_host;
        if (s->elf_interp_guest[0] &&
            ro_file_map_lookup(s->elf_interp_guest, mapped_interp, sizeof(mapped_interp)))
            interp_host = mapped_interp;
        if ((ret = copy_bounded(s->handoff.exec_interp, sizeof(s->handoff.exec_interp),
                                interp_host)) < 0)
            goto done;
    }

    s->handoff.exec_fd = cfg->isolate ? (int32_t)target_fd :
                         (!bf && exec_fd >= 0 ? (int32_t)fd_copy : -1);
    s->handoff.exec_interp_fd = (cfg->isolate && interp_fd >= 0) ? (int32_t)interp_fd : -1;
    s->handoff.exec_host_interp = exec_host_interp ? 1 : 0;
    s->handoff.binfmt_exec_fd = (int32_t)binfmt_open_fd;

    uint32_t ids[8];
    fake_ids_current(ids);
    /* A set-user/group-ID program (the final ELF, interpreter for scripts)
     * runs with its reported owner as effective, saved and fs id; only the
     * new image gets them. */
    struct stat program;
    if (!(target_fd >= 0 ? raw_syscall(__NR_fstat, target_fd, (long)&program, 0, 0, 0, 0) :
          raw_syscall(__NR_newfstatat, AT_FDCWD, (long)target, (long)&program, 0, 0, 0))) {
        uint32_t owner_of[2] = {fake_ids_reported_owner(program.st_uid, 0),
                                fake_ids_reported_owner(program.st_gid, 1)};
        uint32_t mode = program.st_mode;
        if (owners_enabled())
            owners_lookup(&program, &owner_of[0], &owner_of[1], &mode);
        for (int group = 0; group < 2; group++) {
            if (!(mode & (group ? 02000 : 04000))) continue;
            uint32_t owner = owner_of[group];
            ids[group * 4 + 1] = ids[group * 4 + 2] = ids[group * 4 + 3] = owner;
        }
    }
    memcpy(s->handoff.cfg.fake_ids, ids, sizeof(ids));

    uint32_t groups[32];
    int group_count = fake_ids_groups(groups);
    s->handoff.cfg.fake_group_count = group_count;
    for (int i = 0; i < group_count && i < 32; i++)
        s->handoff.cfg.fake_groups[i] = groups[i];
    /* Child execve passes the guest's own envp directly to the kernel and
     * reserves a fresh high internal VA arena in the new address space. */
    s->handoff.cfg.init_env_addr = 0;
    s->handoff.cfg.init_env_size = 0;
    s->handoff.cfg.internal_arena_base = 0;
    s->handoff.cfg.internal_arena_size = 0;
    s->handoff.cfg.prof_state_addr = 0;
    s->handoff.cfg.init_lazy_seg_count = 0;
    s->handoff.cfg.init_brk_buf = 0;
    s->handoff.cfg.init_brk_count = 0;
    s->handoff.cfg.init_brk_bytes = 0;

    /* Export FD runtime snapshot BEFORE creating handoff_fd so the snapshot
     * never records the internal handoff descriptor. */
    if (cfg->guard != GUARD_NONE) {
        transport = fd_runtime_export();
        if (transport < 0) { ret = transport; goto done; }
        s->handoff.cfg.fd_state = (int32_t)transport;
    } else {
        s->handoff.cfg.fd_state = -1;
    }

    handoff_fd = raw_syscall(__NR_memfd_create, (long)"svbox-handoff", 1 /* MFD_CLOEXEC */,
                             0, 0, 0, 0);
    if (handoff_fd < 0) { ret = handoff_fd; goto done; }
    if (handoff_fd < 3) {
        long high = raw_syscall(__NR_fcntl, handoff_fd, F_DUPFD_CLOEXEC, 3, 0, 0, 0);
        raw_syscall(__NR_close, handoff_fd, 0, 0, 0, 0, 0);
        if (high < 0) { handoff_fd = -1; ret = high; goto done; }
        handoff_fd = high;
    }
    const char *src_bytes = (const char *)&s->handoff;
    size_t written = 0;
    while (written < sizeof(s->handoff)) {
        long w = raw_syscall(__NR_write, handoff_fd, (long)(src_bytes + written),
                             (long)(sizeof(s->handoff) - written), 0, 0, 0);
        if (w <= 0) { ret = w < 0 ? w : -EIO; goto done; }
        written += (size_t)w;
    }
    if ((ret = raw_syscall(__NR_lseek, handoff_fd, 0, 0, 0, 0, 0)) < 0)
        goto done;

    fd_name(s->handoff_fd, "", (int)handoff_fd);
    size_t pos = 0;
    s->argv[pos++] = cfg->loader_path;
    s->argv[pos++] = SVBOX_CHILD_HANDOFF_FD;
    s->argv[pos++] = s->handoff_fd;
    if (s->handoff.exec_exe[0] == '/') {
        s->argv[pos++] = SVBOX_CHILD_EXEC_EXE;
        s->argv[pos++] = s->handoff.exec_exe;
    }
    s->argv[pos++] = "--";
    if (bf) {
        char *bf_prog = script ? s->interpreter_guest : s->guest;
        char *orig_argv0 = script ? names[depth - 1] : (argc ? argv[0] : bf_prog);
        s->argv[pos++] = (char *)bf->interp;
        if (bf->flags & BINFMT_FLAG_ARGV0) {
            s->argv[pos++] = "-0";
            s->argv[pos++] = orig_argv0;
            s->argv[pos++] = bf_prog;
        } else if (bf->flags & BINFMT_FLAG_PRESERVE) {
            s->argv[pos++] = bf_prog;
            s->argv[pos++] = orig_argv0;
        } else {
            s->argv[pos++] = bf_prog;
        }
        if (script) {
            if (options[depth - 1])
                s->argv[pos++] = options[depth - 1];
            for (int level = depth - 2; level >= 0; level--) {
                s->argv[pos++] = names[level];
                if (options[level]) s->argv[pos++] = options[level];
            }
            s->argv[pos++] = exec_fd >= 0 ? fd_guest : s->guest;
            for (size_t i = 1; i < argc; i++) s->argv[pos++] = argv[i];
        } else {
            for (size_t i = 1; i < argc; i++) s->argv[pos++] = argv[i];
        }
    } else if (script) {
        /* Innermost interpreter first; each level's file is the name the
         * previous level's line gave, the outermost one the script itself. */
        for (int level = depth - 1; level >= 0; level--) {
            s->argv[pos++] = names[level];
            if (options[level]) s->argv[pos++] = options[level];
        }
        s->argv[pos++] = exec_fd >= 0 ? fd_guest : s->guest;
        for (size_t i = 1; i < argc; i++) s->argv[pos++] = argv[i];
    } else if (argc) {
        for (size_t i = 0; i < argc; i++) s->argv[pos++] = argv[i];
    } else {
        s->argv[pos++] = "";
    }
    s->argv[pos] = NULL;
    /* The signed loader starts the same embedded backend. Do not fall back
     * to raw target exec, which would lose the guest filesystem view. */
    ret = raw_syscall(__NR_fcntl, handoff_fd, F_SETFD, 0, 0, 0, 0);
    if (ret < 0) goto done;
    if (transport >= 0) {
        ret = raw_syscall(__NR_fcntl, transport, F_SETFD, 0, 0, 0, 0);
        if (ret < 0) goto done;
    }
    if (binfmt_open_fd >= 0) {
        ret = raw_syscall(__NR_fcntl, binfmt_open_fd, F_SETFD, 0, 0, 0, 0);
        if (ret < 0) goto done;
    }
    if (prof_enabled())
        prof_flush("exec");
    struct reentry_slot *lease = reentry_exec_release();
    /* Isolation mode: the guest filter only lets an FD run. */
    /* The empty path of the loader's constant page (--allow-device). */
    if (cfg->isolate) {
        ret = raw_syscall(__NR_execveat, cfg->loader_fd,
                          cfg->empty_path ? (long)cfg->empty_path : (long)"", (long)s->argv,
                          (long)env, AT_EMPTY_PATH, 0);
    } else {
        ret = cfg->userspace_exec ? -EACCES
            : raw_syscall(__NR_execve, (long)cfg->loader_path, (long)s->argv,
                          (long)env, 0, 0, 0);
        if (ret == -EACCES || ret == -EPERM)
            ret = userspace_reexec_loader(cfg->loader_path, s->argv, env,
                                          handoff_fd, &s->handoff);
    }
    reentry_exec_restore(lease);
    if (prof_enabled())
        prof_reset_flushed();
 done:
    if (ksu_su_session_fd >= 0) raw_syscall(__NR_close, ksu_su_session_fd, 0, 0, 0, 0, 0);
    if (handoff_fd >= 0) raw_syscall(__NR_close, handoff_fd, 0, 0, 0, 0, 0);
    if (transport >= 0) raw_syscall(__NR_close, transport, 0, 0, 0, 0, 0);
    if (fd_copy >= 0) raw_syscall(__NR_close, fd_copy, 0, 0, 0, 0, 0);
    if (target_fd >= 0) raw_syscall(__NR_close, target_fd, 0, 0, 0, 0, 0);
    if (interp_fd >= 0) raw_syscall(__NR_close, interp_fd, 0, 0, 0, 0, 0);
    if (binfmt_open_fd >= 0) raw_syscall(__NR_close, binfmt_open_fd, 0, 0, 0, 0, 0);
    if (argv_bytes) svbox_internal_munmap(s->argv, argv_bytes);
    vfs_scratch_free((void *)mem,sizeof(ExecScratch));
    return ret;
}

long vfs_execve(long number, long args[6])
{
    return vfs_execve_context(number, args, NULL);
}
