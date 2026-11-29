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
#include "container_state.h"
#include "reentry_guard.h"
#include "syscall_nums.h"
#include "vfs_bridge.h"
#include "vfs_scratch.h"
#include "fd_runtime.h"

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

size_t proot_exec_scratch_size(void) { return sizeof(ExecScratch); }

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

static int read_executable(const char *path, int nofollow, char header[256], long *keep)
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

long proot_execve_context(long number, long a[6], const struct proot_path_context *context)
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
        if (proot_fd_guest_path(object, named, sizeof(named)) < 0) {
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
    long mem = proot_scratch_alloc(sizeof(ExecScratch));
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
            proot_scratch_free((void *)mem, sizeof(ExecScratch));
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
        target_fd = proot_open_exec_path(dirfd, path, !(flags & AT_SYMLINK_NOFOLLOW),
                                         s->guest, s->host, sizeof(s->host), context);
        if (target_fd < 0) { ret = target_fd; goto done; }
    } else {
        ret = proot_resolve_exec_path(dirfd, path, !(flags & AT_SYMLINK_NOFOLLOW),
                                      s->guest, s->host, sizeof(s->host), context);
        if (ret < 0)
            goto done;
    }
    if (!strcmp(s->host, cfg->loader_path)) {
        ret = -EPERM;
        goto done;
    }
    /* fexecve already checked the FD's own object (fstat above); its
     * internal /proc/self/fd/N name is a magic link that must be followed,
     * whatever AT_SYMLINK_NOFOLLOW asked of the (empty) path. */
    int n = read_executable(s->host, exec_fd < 0 && (flags & AT_SYMLINK_NOFOLLOW), s->header[0],
                            &target_fd);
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
            ret = target_fd = proot_open_exec_path(AT_FDCWD, interpreter, true, s->interpreter_guest,
                                                   s->interpreter_host, sizeof(s->interpreter_host),
                                                   context);
            if (ret >= 0) ret = 0;
        } else {
            ret = proot_resolve_exec_path(AT_FDCWD, interpreter, true,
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
                ret = target_fd = proot_open_exec_path(AT_FDCWD, bf->interp, true,
                                                       s->binfmt_interp_guest,
                                                       s->binfmt_interp_host,
                                                       sizeof(s->binfmt_interp_host),
                                                       context);
                if (ret >= 0) ret = 0;
            } else {
                ret = proot_resolve_exec_path(AT_FDCWD, bf->interp, true,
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
                ret = interp_fd = proot_open_exec_path(AT_FDCWD, s->elf_interp, true,
                                                       s->elf_interp_guest, s->elf_interp_host,
                                                       sizeof(s->elf_interp_host), context);
                if (ret >= 0) ret = 0;
            } else {
                ret = proot_resolve_exec_path(AT_FDCWD, s->elf_interp, true,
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
    /* Populate binary child-loader handoff struct (transferred via memfd). */
    memset(&s->handoff, 0, sizeof(s->handoff));
    s->handoff.magic = SVBOX_HANDOFF_MAGIC;
    s->handoff.version = SVBOX_HANDOFF_VERSION;
    s->handoff.size = sizeof(svbox_handoff_t);
    memcpy(&s->handoff.cfg, cfg, sizeof(s->handoff.cfg));
    s->handoff.cfg.guest_auxv_bytes = 0;
    s->handoff.cfg.protected_count = 0;

    if ((ret = copy_bounded(s->handoff.exec_target, sizeof(s->handoff.exec_target), target)) < 0 ||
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

    if (dynamic && !cfg->isolate && cfg->guard == GUARD_READS) {
        if ((ret = copy_bounded(s->handoff.exec_interp, sizeof(s->handoff.exec_interp),
                                s->elf_interp_host)) < 0)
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
    struct reentry_slot *lease = reentry_exec_release();
    /* Isolation mode: the guest filter only lets an FD run. */
    /* The empty path of the loader's constant page (--allow-device). */
    if (cfg->isolate)
        ret = raw_syscall(__NR_execveat, cfg->loader_fd,
                          cfg->empty_path ? (long)cfg->empty_path : (long)"", (long)s->argv,
                          (long)env, AT_EMPTY_PATH, 0);
    else
        ret = raw_syscall(__NR_execve, (long)cfg->loader_path, (long)s->argv,
                          (long)env, 0, 0, 0);
    reentry_exec_restore(lease);
 done:
    if (handoff_fd >= 0) raw_syscall(__NR_close, handoff_fd, 0, 0, 0, 0, 0);
    if (transport >= 0) raw_syscall(__NR_close, transport, 0, 0, 0, 0, 0);
    if (fd_copy >= 0) raw_syscall(__NR_close, fd_copy, 0, 0, 0, 0, 0);
    if (target_fd >= 0) raw_syscall(__NR_close, target_fd, 0, 0, 0, 0, 0);
    if (interp_fd >= 0) raw_syscall(__NR_close, interp_fd, 0, 0, 0, 0, 0);
    if (binfmt_open_fd >= 0) raw_syscall(__NR_close, binfmt_open_fd, 0, 0, 0, 0, 0);
    if (argv_bytes) svbox_internal_munmap(s->argv, argv_bytes);
    proot_scratch_free((void *)mem,sizeof(ExecScratch));
    return ret;
}

long proot_execve(long number, long args[6])
{
    return proot_execve_context(number, args, NULL);
}
