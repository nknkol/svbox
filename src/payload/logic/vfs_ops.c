/* SPDX-License-Identifier: MIT */
/* VFS syscall dispatch: path mutations, R5 ownership/mode emulation,
 * AF_UNIX/AF_INET socket address translation, and main vfs_dispatch(). */
#include "vfs_bridge_internal.h"
#include "vpty.h"
#include "ns_domain.h"
#include "platform.h"
#include "vdev.h"
#include "net_stack.h"
#include "fake_ids.h"
#include "ksu.h"

uint64_t vfs_virt_mnt_id(size_t mid)
{
    if (mid == 0)
        return 20ull;
    if (mid <= (size_t)g_payload_config.bind_count)
        return 20ull + (uint64_t)mid;
    return 21ull + (uint64_t)CONFIG_MAX_BINDS +
           (uint64_t)(mid - 1 - (size_t)g_payload_config.bind_count);
}

static void fix_statx_mnt_id(Bridge *b, int fd, const char *guest, void *stx_buf)
{
    uint32_t mask = 0;
    uint64_t cur_id = 0;
    memcpy(&mask, stx_buf, sizeof(mask));
    memcpy(&cur_id, (char *)stx_buf + 144, sizeof(cur_id));
    if (mounts_enabled()) {
        const char *g = guest;
        if (!g && fd >= 0 && vfs_host_fd(b, fd, b->guest) == 0)
            g = b->guest;
        size_t mid = 0;
        if (g && binding_table_mount_id(&b->table, g, &mid) == 0) {
            uint64_t id = vfs_virt_mnt_id(mid);
            memcpy((char *)stx_buf + 144, &id, sizeof(id));
            mask |= 0x1000u; /* STATX_MNT_ID */
            memcpy(stx_buf, &mask, sizeof(mask));
            return;
        }
    }
    if ((mask & 0x1000u) && cur_id == 0) {
        mask &= ~0x1000u;
        memcpy(stx_buf, &mask, sizeof(mask));
    }
}

/* On HarmonyOS, openat("/proc/<self|thread-self|pid>[/task/<tid>]/fd/<N>", ...)
 * returns -EACCES when <N> refers to a memfd (whereas Linux permits re-opening
 * a memfd via /proc/<pid>/fd/<N>, e.g. to obtain a read-only offset-0 FD after
 * applying F_ADD_SEALS). Emulate Linux semantics for /proc/<self>/fd/<memfd>. */
/* HongMeng Kernel returns -ENOENT on stat/statx("/proc/<pid>/fd/<n>") when
 * the fd is a socket/pipe/anon_inode, even though readlinkat returns
 * "socket:[<ino>]" / "pipe:[<ino>]" / "anon_inode:[...]". Synthesize the
 * standard Linux stat/statx metadata so tools like lsof/ss/psutil work. */
static long vfs_proc_fd_stat_fallback(long number, const char *host, const long a[6])
{
    char target[128];
    long rlen = raw_syscall(__NR_readlinkat, AT_FDCWD, (long)host,
                            (long)target, (long)(sizeof(target) - 1), 0, 0);
    if (rlen <= 0)
        return -ENOENT;
    target[rlen] = '\0';

    uint32_t mode = 0;
    uint32_t dev_minor = 0;
    uint64_t ino = 0;
    const char *num = NULL;

    if (strncmp(target, "socket:[", 8) == 0) {
        mode = 0140000u /* S_IFSOCK */ | 0777u;
        dev_minor = 8u;
        num = target + 8;
    } else if (strncmp(target, "pipe:[", 6) == 0) {
        mode = 0010000u /* S_IFIFO */ | 0600u;
        dev_minor = 9u;
        num = target + 6;
    } else if (strncmp(target, "anon_inode:[", 12) == 0) {
        mode = S_IFREG | 0600u;
        dev_minor = 10u;
    } else {
        return -ENOENT;
    }

    if (num) {
        while (*num >= '0' && *num <= '9') {
            ino = ino * 10ull + (uint64_t)(*num - '0');
            num++;
        }
    }

    uint32_t uid = fake_ids_effective(0);
    uint32_t gid = fake_ids_effective(1);

    if (number == __NR_newfstatat && a[2]) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        st.st_dev = dev_minor;
        st.st_ino = ino;
        st.st_mode = mode;
        st.st_nlink = 1;
        st.st_uid = uid;
        st.st_gid = gid;
        st.st_blksize = 4096;
        memcpy((void *)(uintptr_t)a[2], &st, sizeof(st));
        return 0;
    }
    if (number == __NR_statx && a[4]) {
        uint8_t sx[256];
        memset(sx, 0, sizeof(sx));
        uint32_t mask = 0x07ffu; /* STATX_BASIC_STATS */
        uint32_t blksize = 4096u;
        uint32_t nlink = 1u;
        uint16_t smode = (uint16_t)mode;
        memcpy(sx + 0, &mask, 4);
        memcpy(sx + 4, &blksize, 4);
        memcpy(sx + 16, &nlink, 4);
        memcpy(sx + 20, &uid, 4);
        memcpy(sx + 24, &gid, 4);
        memcpy(sx + 28, &smode, 2);
        memcpy(sx + 32, &ino, 8);
        memcpy(sx + 140, &dev_minor, 4);
        memcpy((void *)(uintptr_t)a[4], sx, sizeof(sx));
        return 0;
    }
    return -ENOENT;
}

static bool is_unix98_pty_slave(const struct stat *st)
{
    if ((st->st_mode & S_IFMT) != 0020000u /* S_IFCHR */)
        return false;
    unsigned maj = (unsigned)(((st->st_rdev >> 8) & 0xfffu) |
                              ((unsigned)(st->st_rdev >> 32) & ~0xfffu));
    return maj >= 136u && maj <= 143u;
}

static void fill_synth_stat_or_statx(void *buf, int is_statx,
                                     uint32_t mode, uint32_t nlink,
                                     uint32_t dev_minor, uint64_t ino,
                                     uint32_t rdev_maj, uint32_t rdev_min)
{
    if (!is_statx) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        st.st_dev = dev_minor;
        st.st_ino = ino;
        st.st_mode = mode;
        st.st_nlink = nlink;
        st.st_uid = 0;
        st.st_gid = 0;
        st.st_rdev = (rdev_min & 0xffu) | ((uint64_t)rdev_maj << 8) |
                     ((uint64_t)(rdev_min & ~0xffu) << 12);
        st.st_blksize = 4096;
        memcpy(buf, &st, sizeof(st));
        return;
    }
    uint8_t sx[256];
    memset(sx, 0, sizeof(sx));
    uint32_t mask = 0x07ffu; /* STATX_BASIC_STATS */
    uint32_t blksize = 4096u;
    uint16_t smode = (uint16_t)mode;
    memcpy(sx + 0, &mask, 4);
    memcpy(sx + 4, &blksize, 4);
    memcpy(sx + 16, &nlink, 4);
    memcpy(sx + 28, &smode, 2);
    memcpy(sx + 32, &ino, 8);
    memcpy(sx + 128, &rdev_maj, 4);
    memcpy(sx + 132, &rdev_min, 4);
    memcpy(sx + 140, &dev_minor, 4);
    memcpy(buf, sx, sizeof(sx));
}

long vfs_ptmx_fstat_fallback(int fd, void *buf, int is_statx)
{
    if (fd < 0 || !buf)
        return -EACCES;
    int ptn = -1;
    if (raw_syscall(__NR_ioctl, fd, 0x80045430UL /* TIOCGPTN */,
                    (long)&ptn, 0, 0, 0) == 0 && ptn >= 0) {
        fill_synth_stat_or_statx(buf, is_statx, 0020000u /* S_IFCHR */ | 0666u, 1u, 5u, 2ull, 5u, 2u);
        return 0;
    }
    return -EACCES;
}

/* When host LSM denies getattr (stat/statx/access/statfs) on host
 * /dev/ptmx and /dev/pts even when open("/dev/ptmx") + TIOCGPTN + open("/dev/pts/N")
 * succeed. Synthesize standard Linux metadata when host bind-mounted PTY nodes
 * return -EACCES. */
static long vfs_pty_dev_stat_fallback(long number, const char *host, const long a[6])
{
    if (!host)
        return -EACCES;
    int is_ptmx = !strcmp(host, "/dev/ptmx");
    int is_pts = !is_ptmx && !strcmp(host, "/dev/pts");
    if (!is_ptmx && !is_pts)
        return -EACCES;
    if (number == __NR_newfstatat && a[2]) {
        if (is_ptmx)
            fill_synth_stat_or_statx((void *)(uintptr_t)a[2], 0,
                                     0020000u /* S_IFCHR */ | 0666u, 1u, 5u, 2ull, 5u, 2u);
        else
            fill_synth_stat_or_statx((void *)(uintptr_t)a[2], 0,
                                     S_IFDIR | 0755u, 2u, 16u, 1ull, 0u, 0u);
        return 0;
    }
    if (number == __NR_statx && a[4]) {
        if (is_ptmx)
            fill_synth_stat_or_statx((void *)(uintptr_t)a[4], 1,
                                     0020000u /* S_IFCHR */ | 0666u, 1u, 5u, 2ull, 5u, 2u);
        else
            fill_synth_stat_or_statx((void *)(uintptr_t)a[4], 1,
                                     S_IFDIR | 0755u, 2u, 16u, 1ull, 0u, 0u);
        return 0;
    }
    if (number == __NR_faccessat || number == __NR_faccessat2) {
        unsigned req = (unsigned)a[2] & 7u;
        if (is_ptmx)
            return (req & 1u /* X_OK */) ? -EACCES : 0;
        if ((req & 2u /* W_OK */) &&
            fake_ids_effective(0) != 0 && !fake_ids_capable(1 /* CAP_DAC_OVERRIDE */))
            return -EACCES;
        return 0;
    }
    return -EACCES;
}

static long vfs_pty_dev_statfs_fallback(uint64_t magic, void *buf)
{
    if (!buf)
        return -EFAULT;
    unsigned char sf[120];
    memset(sf, 0, sizeof(sf));
    uint64_t bsize = 4096ull;
    uint64_t namelen = 255ull;
    memcpy(sf + 0, &magic, 8);
    memcpy(sf + 8, &bsize, 8);
    memcpy(sf + 64, &namelen, 8);
    memcpy(sf + 72, &bsize, 8);
    memcpy(buf, sf, sizeof(sf));
    return 0;
}

static long vfs_reopen_memfd_fallback(const char *guest, long flags)
{
    if (!guest || strncmp(guest, "/proc/", 6) != 0)
        return -ENOENT;
    const char *c = guest + 6;
    long self_pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    if (!strncmp(c, "self/", 5)) {
        c += 4;
    } else if (!strncmp(c, "thread-self/", 12)) {
        c += 11;
    } else if (*c >= '1' && *c <= '9') {
        long pid = 0;
        while (*c >= '0' && *c <= '9') pid = pid * 10 + (*c++ - '0');
        if (pid != self_pid)
            return -ENOENT;
    } else {
        return -ENOENT;
    }
    if (!strncmp(c, "/task/", 6)) {
        c += 6;
        if (*c < '1' || *c > '9')
            return -ENOENT;
        while (*c >= '0' && *c <= '9') c++;
    }
    if (strncmp(c, "/fd/", 4) != 0)
        return -ENOENT;
    c += 4;
    if (*c < '0' || *c > '9')
        return -ENOENT;
    long src_fd = 0;
    while (*c >= '0' && *c <= '9') {
        src_fd = src_fd * 10 + (*c++ - '0');
        if (src_fd >= 1048576)
            return -ENOENT;
    }
    if (*c != '\0')
        return -ENOENT;

    char link[32] = "/proc/self/fd/";
    char digs[12];
    int dn = 0;
    long v = src_fd;
    do { digs[dn++] = (char)('0' + (v % 10)); v /= 10; } while (v > 0 && dn < 12);
    size_t lp = 14;
    while (dn > 0) link[lp++] = digs[--dn];
    link[lp] = '\0';

    char target[128];
    long rlen = raw_syscall(__NR_readlinkat, AT_FDCWD, (long)link,
                            (long)target, (long)(sizeof(target) - 1), 0, 0);
    if (rlen < 7 || strncmp(target, "/memfd:", 7) != 0)
        return -ENOENT;
    target[rlen] = '\0';

    const char *mname_src = target + 7;
    size_t mlen = (size_t)(rlen - 7);
    if (mlen > 10 && !strncmp(mname_src + mlen - 10, " (deleted)", 10))
        mlen -= 10;
    char mname[64];
    if (mlen == 0) {
        strcpy(mname, "memfd");
    } else {
        if (mlen >= sizeof(mname)) mlen = sizeof(mname) - 1;
        memcpy(mname, mname_src, mlen);
        mname[mlen] = '\0';
    }

    long seals = raw_syscall(__NR_fcntl, src_fd, 1034 /* F_GET_SEALS */, 0, 0, 0, 0);
    int acc = (int)(flags & O_ACCMODE);
    int cloexec = (flags & O_CLOEXEC) != 0;
    if (seals > 0 && (seals & 0x0008 /* F_SEAL_WRITE */)) {
        if (acc != O_RDONLY && !(flags & O_PATH))
            return -EPERM;
        long mflags = (cloexec ? 1L /* MFD_CLOEXEC */ : 0L) | 2L /* MFD_ALLOW_SEALING */;
        long nfd = raw_syscall(__NR_memfd_create, (long)mname, mflags, 0, 0, 0, 0);
        if (nfd < 0)
            return nfd;
        char buf[4096];
        long off = 0;
        for (;;) {
            long nr = raw_syscall(__NR_pread64, src_fd, (long)buf, sizeof(buf), off, 0, 0);
            if (nr < 0) {
                if (nr == -EINTR) continue;
                raw_syscall(__NR_close, nfd, 0, 0, 0, 0, 0);
                return nr;
            }
            if (nr == 0)
                break;
            long pos = 0;
            while (pos < nr) {
                long nw = raw_syscall(__NR_write, nfd, (long)(buf + pos), nr - pos, 0, 0, 0);
                if (nw <= 0) {
                    if (nw == -EINTR) continue;
                    raw_syscall(__NR_close, nfd, 0, 0, 0, 0, 0);
                    return nw < 0 ? nw : -EIO;
                }
                pos += nw;
            }
            off += nr;
        }
        raw_syscall(__NR_lseek, nfd, 0, 0 /* SEEK_SET */, 0, 0, 0);
        raw_syscall(__NR_fcntl, nfd, 1033 /* F_ADD_SEALS */, seals, 0, 0, 0);
        return nfd;
    }
    return raw_syscall(__NR_fcntl, src_fd, cloexec ? F_DUPFD_CLOEXEC : F_DUPFD, 0, 0, 0, 0);
}

int vfs_handles_syscall(long number)
{
    switch (number) {
    case __NR_mount:
    case __NR_umount2:
        return mounts_enabled();
    case __NR_chroot:
    case __NR_pivot_root:
        return (g_payload_config.mode == CONFIG_MODE_CONTAINER ||
                mounts_enabled() || g_payload_config.ns.active_mask != 0);
    case __NR_setxattr: case __NR_lsetxattr:
    case __NR_getxattr: case __NR_lgetxattr:
    case __NR_listxattr: case __NR_llistxattr:
    case __NR_removexattr: case __NR_lremovexattr:
    case __NR_inotify_add_watch:
    case __NR_bind: case __NR_connect: case __NR_sendto: case __NR_sendmsg:
    case __NR_fchmodat:
    case __NR_fchownat:
    case __NR_utimensat:
    case __NR_fchmod:
    case __NR_fchown:
    case __NR_statfs:
    case __NR_fstatfs:
    case __NR_mknodat:
    case __NR_truncate:
    case __NR_ftruncate:
    case __NR_mkdirat:
    case __NR_unlinkat:
    case __NR_symlinkat:
    case __NR_linkat:
    case __NR_renameat:
    case __NR_renameat2:
    case __NR_openat:
    case __NR_newfstatat:
    case __NR_statx:
    case __NR_readlinkat:
    case __NR_chdir:
    case __NR_fchdir:
    case __NR_getcwd:
    case __NR_faccessat:
    case __NR_faccessat2:
        return 1;
    default:
        return 0;
    }
}

/* Identity-root fast check: --root "/" with zero binds, zero dynamic mounts,
 * no union, no guard, no owner DB, and a lexical absolute path outside /proc,
 * /dev, /sys. Such paths have guest == host identically. */
static inline bool is_special_prefix(const char *p)
{
    if (p[1] == 'p' && p[2] == 'r' && p[3] == 'o' && p[4] == 'c' && (!p[5] || p[5] == '/'))
        return true;
    if (p[1] == 'd' && p[2] == 'e' && p[3] == 'v' && (!p[4] || p[4] == '/'))
        return true;
    if (p[1] == 's' && p[2] == 'y' && p[3] == 's' && (!p[4] || p[4] == '/'))
        return true;
    return false;
}

static inline bool identity_fast_path(const Bridge *b, const char *path)
{
    return b->table.count == 0 && b->table.root[0] == '/' && b->table.root[1] == '\0' &&
           !b->union_on && g_payload_config.guard == GUARD_NONE && !owners_enabled() &&
           path && path[0] == '/' && path[1] != '\0' &&
           !is_special_prefix(path) && vfs_lexical_path(path);
}

static bool path_under_prefix(const char *path, const char *prefix)
{
    size_t n = strlen(prefix);
    return !strncmp(path, prefix, n) && (path[n] == '\0' || path[n] == '/');
}

static uint64_t fstype_to_magic(const char *fstype, bool *zero_blocks)
{
    *zero_blocks = false;
    if (!fstype || !fstype[0]) return 0;
    if (!strcmp(fstype, "tmpfs")) return 0x01021994ULL;
    if (!strcmp(fstype, "ramfs")) return 0x858458f6ULL;
    if (!strcmp(fstype, "overlay")) return 0x794c7630ULL;
    if (!strcmp(fstype, "erofs")) return 0xe0f5e1e2ULL;
    if (!strcmp(fstype, "proc")) { *zero_blocks = true; return 0x9fa0ULL; }
    if (!strcmp(fstype, "sysfs")) { *zero_blocks = true; return 0x62656572ULL; }
    if (!strcmp(fstype, "cgroup")) { *zero_blocks = true; return 0x27e0ebULL; }
    if (!strcmp(fstype, "cgroup2")) { *zero_blocks = true; return 0x63677270ULL; }
    if (!strcmp(fstype, "devpts")) { *zero_blocks = true; return 0x1cd1ULL; }
    if (!strcmp(fstype, "bpf")) { *zero_blocks = true; return 0xcafe4a11ULL; }
    if (!strcmp(fstype, "selinuxfs")) { *zero_blocks = true; return 0xf97cff8cULL; }
    if (!strcmp(fstype, "mqueue")) { *zero_blocks = true; return 0x19800202ULL; }
    return 0;
}

static void vfs_fix_statfs_magic(const Bridge *b, const char *guest, void *buf)
{
    if (!guest || !buf || guest[0] != '/')
        return;
    uint64_t magic = 0;
    bool zero_blocks = false;

    if (b && b->mount_count > 0) {
        size_t best_len = 0;
        const char *best_fs = NULL;
        for (int i = 0; i < b->mount_count; i++) {
            const char *mg = b->mounts[i].guest;
            if (!mg[0]) continue;
            if (path_under_prefix(guest, mg)) {
                size_t ml = strlen(mg);
                if (ml >= best_len) {
                    best_len = ml;
                    best_fs = b->mounts[i].fstype;
                }
            }
        }
        if (best_fs)
            magic = fstype_to_magic(best_fs, &zero_blocks);
    }

    if (!magic) {
        if (guest[1] == 'd') {
            if (path_under_prefix(guest, "/dev/pts")) {
                magic = 0x1cd1ULL; zero_blocks = true;
            } else if (path_under_prefix(guest, "/dev/mqueue")) {
                magic = 0x19800202ULL; zero_blocks = true;
            } else if (path_under_prefix(guest, "/dev")) {
                magic = 0x01021994ULL; /* TMPFS_MAGIC */
            }
        } else if (guest[1] == 's') {
            if (path_under_prefix(guest, "/sys/fs/cgroup")) {
                magic = 0x27e0ebULL; zero_blocks = true;
            } else if (path_under_prefix(guest, "/sys/fs/bpf")) {
                magic = 0xcafe4a11ULL; zero_blocks = true;
            } else if (path_under_prefix(guest, "/sys/fs/selinux")) {
                magic = 0xf97cff8cULL; zero_blocks = true;
            } else if (path_under_prefix(guest, "/sys")) {
                magic = 0x62656572ULL; zero_blocks = true; /* SYSFS_MAGIC */
            }
        } else if (guest[1] == 'p' && path_under_prefix(guest, "/proc")) {
            magic = 0x9fa0ULL; zero_blocks = true; /* PROC_SUPER_MAGIC */
        }
    }

    if (!magic)
        return;
    unsigned char *sf = (unsigned char *)buf;
    memcpy(sf + 0, &magic, 8);
    if (zero_blocks) {
        uint64_t z = 0;
        memcpy(sf + 16, &z, 8); /* f_blocks */
        memcpy(sf + 24, &z, 8); /* f_bfree */
        memcpy(sf + 32, &z, 8); /* f_bavail */
        memcpy(sf + 40, &z, 8); /* f_files */
        memcpy(sf + 48, &z, 8); /* f_ffree */
    }
}

static bool host_path_in_root_or_lower(const char *host)
{
    if (!host || !host[0])
        return false;
    if (g_payload_config.root[0] &&
        (strcmp(g_payload_config.root, "/") == 0 || path_under_prefix(host, g_payload_config.root)))
        return true;
    for (int i = 0; i < g_payload_config.lower_count; i++) {
        const char *l = g_payload_config.lower[i];
        if (l[0] && (strcmp(l, "/") == 0 || path_under_prefix(host, l)))
            return true;
    }
    return false;
}

static void vfs_fix_statfs_cap(const char *guest, void *buf)
{
    if (!buf || (!g_payload_config.disk_limit_mb && !g_payload_config.root_disk_mb))
        return;
    unsigned char *sf = (unsigned char *)buf;
    uint64_t f_type = 0, f_bsize = 0, f_blocks = 0, f_bfree = 0, f_bavail = 0, f_frsize = 0;
    memcpy(&f_type, sf + 0, 8);
    if (f_type == 0x9fa0ULL || f_type == 0x62656572ULL || f_type == 0x1cd1ULL ||
        f_type == 0x27e0ebULL || f_type == 0x63677270ULL || f_type == 0xcafe4a11ULL ||
        f_type == 0xf97cff8cULL || f_type == 0x19800202ULL || f_type == 0x50495045ULL ||
        f_type == 0x534f434bULL || f_type == 0x01021994ULL)
        return;

    bool is_external_bind = true;
    if (g_payload_config.root_disk_mb > 0 && guest && guest[0] == '/') {
        int best_bind = -1;
        size_t best_len = 0;
        for (int i = 0; i < g_payload_config.bind_count; i++) {
            const char *gp = g_payload_config.binds[i].src;
            if (!gp[0] || (gp[0] == '/' && gp[1] == '\0'))
                continue;
            if (path_under_prefix(guest, gp)) {
                size_t gl = strlen(gp);
                if (gl >= best_len) {
                    best_len = gl;
                    best_bind = i;
                }
            }
        }
        is_external_bind = (best_bind >= 0 &&
                            !host_path_in_root_or_lower(g_payload_config.binds[best_bind].dst));
    }

    memcpy(&f_bsize, sf + 8, 8);
    memcpy(&f_blocks, sf + 16, 8);
    memcpy(&f_bfree, sf + 24, 8);
    memcpy(&f_bavail, sf + 32, 8);
    memcpy(&f_frsize, sf + 72, 8);
    uint64_t unit = f_frsize ? f_frsize : (f_bsize ? f_bsize : 4096ULL);

    if (g_payload_config.root_disk_mb > 0 && !is_external_bind) {
        uint64_t rcap = ((uint64_t)g_payload_config.root_disk_mb * 1024ULL * 1024ULL) / unit;
        if (rcap > 0) {
            uint64_t new_blocks = f_blocks > rcap ? rcap : f_blocks;
            uint64_t zero = 0;
            memcpy(sf + 16, &new_blocks, 8);
            memcpy(sf + 24, &zero, 8);
            memcpy(sf + 32, &zero, 8);
        }
        return;
    }

    if (g_payload_config.disk_limit_mb > 0) {
        uint64_t cap_blocks = ((uint64_t)g_payload_config.disk_limit_mb * 1024ULL * 1024ULL) / unit;
        uint64_t used_blocks = ((uint64_t)g_payload_config.disk_used_mb * 1024ULL * 1024ULL) / unit;
        if (cap_blocks > 0 && f_blocks > cap_blocks) {
            uint64_t avail_cap = used_blocks >= cap_blocks ? 0 : (cap_blocks - used_blocks);
            uint64_t new_bfree = f_bfree > avail_cap ? avail_cap : f_bfree;
            uint64_t new_bavail = f_bavail > new_bfree ? new_bfree : f_bavail;
            memcpy(sf + 16, &cap_blocks, 8);
            memcpy(sf + 24, &new_bfree, 8);
            memcpy(sf + 32, &new_bavail, 8);
        }
    }
}

static bool contains_mount(Bridge *b, const char *guest)
{
    if (compare_paths("/", guest) == PATHS_ARE_EQUAL)
        return true;
    for (size_t i = 0; i < b->table.count; i++) {
        Comparison c = compare_paths(guest, b->table.entries[i].guest);
        if (c == PATHS_ARE_EQUAL || c == PATH1_IS_PREFIX)
            return true;
    }
    return false;
}

static long fake_chown(long ret)
{
    return ret == -EPERM && fake_ids_capable(0 /* CAP_CHOWN */) ? 0 : ret;
}

static long copy_link(Bridge *b, long error)
{
    struct stat st;
    if (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->first_host, (long)&st,
                    AT_SYMLINK_NOFOLLOW, 0, 0) < 0)
        return error;
    if ((st.st_mode & S_IFMT) == S_IFLNK) {
        long n = raw_syscall(__NR_readlinkat, AT_FDCWD, (long)b->first_host,
                             (long)b->proc_data, sizeof(b->proc_data) - 1, 0, 0);
        if (n < 0 || n >= (long)sizeof(b->proc_data) - 1) return error;
        b->proc_data[n] = 0;
        return raw_syscall(__NR_symlinkat, (long)b->proc_data, AT_FDCWD, (long)b->host, 0, 0, 0) < 0 ?
            error : 0;
    }
    if ((st.st_mode & S_IFMT) != S_IFREG) return error;
    long in = raw_syscall(__NR_openat, AT_FDCWD, (long)b->first_host, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (in < 0) return error;
    long out = raw_syscall(__NR_openat, AT_FDCWD, (long)b->host,
                           O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, st.st_mode & 07777, 0, 0);
    long ret = out < 0 ? out : 0;
    while (!ret) {
        long n = raw_syscall(__NR_read, in, (long)b->proc_data, sizeof(b->proc_data), 0, 0, 0);
        if (n <= 0) { ret = n < 0 ? n : 1; break; }
        for (long done = 0; done < n && !ret;) {
            long w = raw_syscall(__NR_write, out, (long)b->proc_data + done, n - done, 0, 0, 0);
            if (w <= 0) ret = w < 0 ? w : -EIO;
            else done += w;
        }
    }
    if (ret == 1) {
        struct { long sec, nsec; } times[2] = {{st.st_atime, st.st_atime_nsec},
                                               {st.st_mtime, st.st_mtime_nsec}};
        ret = raw_syscall(__NR_fchmod, out, st.st_mode & 07777, 0, 0, 0, 0);
        if (!ret) ret = raw_syscall(__NR_utimensat, out, 0, (long)times, 0, 0, 0);
    }
    raw_syscall(__NR_close, in, 0, 0, 0, 0, 0);
    if (out >= 0) raw_syscall(__NR_close, out, 0, 0, 0, 0, 0);
    if (ret < 0 && out >= 0) raw_syscall(__NR_unlinkat, AT_FDCWD, (long)b->host, 0, 0, 0, 0);
    return ret < 0 ? (out == -EEXIST ? -EEXIST : error) : 0;
}

static long host_stat(const char *host, bool follow, struct stat *st)
{
    return raw_syscall(__NR_newfstatat, AT_FDCWD, (long)host, (long)st,
                       follow ? 0 : AT_SYMLINK_NOFOLLOW, 0, 0);
}

static bool dac_skip_path(Bridge *b, const char *guest)
{
    if (!guest || !guest[0])
        return true;
    if (!strncmp(guest, "/proc", 5) && (!guest[5] || guest[5] == '/'))
        return true;
    if (!strcmp(guest, "/__svbox_detached_fd__"))
        return true;
    return vfs_guest_in_nodac(b, guest);
}

/* Enforce virtual POSIX DAC on the parent directory of (guest, host) for
 * create/unlink/rename operations, including sticky-bit (S_ISVTX) checks. */
static long dac_check_parent(Bridge *b, const char *guest, const char *host,
                             unsigned req, bool check_sticky, const struct stat *victim_st)
{
    if (!owners_dac_active() || dac_skip_path(b, guest))
        return 0;
    size_t glen = strlen(guest);
    while (glen > 1 && guest[glen - 1] == '/') glen--;
    size_t gslash = glen;
    while (gslash > 0 && guest[gslash - 1] != '/') gslash--;
    char pguest[PATH_MAX];
    if (gslash <= 1) {
        pguest[0] = '/'; pguest[1] = '\0';
    } else if (gslash - 1 < sizeof(pguest)) {
        memcpy(pguest, guest, gslash - 1);
        pguest[gslash - 1] = '\0';
    } else {
        return 0;
    }
    if (dac_skip_path(b, pguest))
        return 0;

    size_t hlen = strlen(host);
    while (hlen > 1 && host[hlen - 1] == '/') hlen--;
    size_t hslash = hlen;
    while (hslash > 0 && host[hslash - 1] != '/') hslash--;
    char phost[PATH_MAX];
    if (hslash <= 1) {
        phost[0] = '/'; phost[1] = '\0';
    } else if (hslash - 1 < sizeof(phost)) {
        memcpy(phost, host, hslash - 1);
        phost[hslash - 1] = '\0';
    } else {
        return 0;
    }
    struct stat pst;
    if (host_stat(phost, true, &pst) < 0)
        return 0; /* Let kernel return ENOENT/ENOTDIR accurately. */
    long rc = owners_check_dac(&pst, req);
    if (rc < 0)
        return rc;
    if (check_sticky && victim_st) {
        uint32_t puid, pgid, pmode;
        owners_lookup(&pst, &puid, &pgid, &pmode);
        if (pmode & 01000u /* S_ISVTX */) {
            uint32_t vuid, vgid, vmode;
            owners_lookup(victim_st, &vuid, &vgid, &vmode);
            uint32_t cuid = fake_ids_fs(0);
            if (cuid != puid && cuid != vuid && !fake_ids_capable(3 /* CAP_FOWNER */))
                return -EPERM;
        }
    }
    return 0;
}

/* Anti-escape: match /proc/<pid|self|thread-self>[/task/<tid>]/mem so no
 * container process (including container root) can directly read/write process
 * memory or bypass svbox syscall hooks. */
static bool is_proc_mem_path(const char *guest)
{
    if (!guest || strncmp(guest, "/proc/", 6) != 0)
        return false;
    const char *p = guest + 6;
    if (!strncmp(p, "self/", 5)) {
        p += 5;
    } else if (!strncmp(p, "thread-self/", 12)) {
        p += 12;
    } else if (*p >= '1' && *p <= '9') {
        while (*p >= '0' && *p <= '9') p++;
        if (*p != '/')
            return false;
        p++;
    } else {
        return false;
    }
    if (!strcmp(p, "mem"))
        return true;
    if (!strncmp(p, "task/", 5)) {
        p += 5;
        if (*p < '1' || *p > '9')
            return false;
        while (*p >= '0' && *p <= '9') p++;
        if (!strcmp(p, "/mem"))
            return true;
    }
    return false;
}

/* Enforce hidepid=2 semantics on /proc/<pid> for unprivileged callers when
 * --enforce-dac is active (matching /proc hidepid=2,gid=3009 semantics). */
static long dac_check_proc_hidepid(const char *guest)
{
    if (!owners_dac_active() || !guest || strncmp(guest, "/proc/", 6) != 0)
        return 0;
    const char *p = guest + 6;
    if (*p < '1' || *p > '9')
        return 0;
    long pid = 0;
    while (*p >= '0' && *p <= '9') {
        pid = pid * 10 + (*p++ - '0');
        if (pid > 4194304) return 0;
    }
    if (*p != '\0' && *p != '/')
        return 0;
    long self_pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    if (pid == self_pid)
        return 0;
    if (fake_ids_capable(19 /* CAP_SYS_PTRACE */) || fake_ids_in_group(3009 /* AID_READPROC */))
        return 0;
    uint32_t tids[8];
    fake_ids_read_pid_ids(pid, tids);
    uint32_t me = fake_ids_effective(0);
    if (tids[0] != me && tids[1] != me)
        return -ENOENT;
    return 0;
}

static long owners_apply_mode(long fd, const char *host, const struct stat *st, unsigned mode)
{
    long rc = owners_may_chmod(st);
    if (rc < 0) return rc;
    unsigned wanted = owners_host_mode(st, mode);
    static const unsigned drops[] = {0, 06000, 07000};
    for (size_t i = 0; i < 3; i++) {
        unsigned applied = wanted & ~drops[i];
        rc = host ? raw_syscall(__NR_fchmodat, AT_FDCWD, (long)host, applied, 0, 0, 0) :
            raw_syscall(__NR_fchmod, fd, applied, 0, 0, 0, 0);
        if (rc == -EPERM && i < 2) continue;
        if ((rc == -EACCES || rc == -EPERM) && is_unix98_pty_slave(st)) {
            owners_chmod_done(st, mode, st->st_mode & 07777);
            return 0;
        }
        if (rc < 0) return rc;
        struct stat after;
        unsigned actual = applied;
        if ((host ? host_stat(host, true, &after)
                  : raw_syscall(__NR_fstat, fd, (long)&after, 0, 0, 0, 0)) == 0)
            actual = after.st_mode & 07777;
        owners_chmod_done(st, mode, actual);
        return 0;
    }
    return rc;
}

static void owners_new_name(Bridge *b)
{
    struct stat st;
    if (owners_enabled() && !host_stat(b->host, false, &st))
        owners_created(&st);
}

static void owners_last_name(const struct stat *st, bool known)
{
    if (known && ((st->st_mode & S_IFMT) == S_IFDIR || st->st_nlink <= 1))
        owners_forget(st);
}

/* HarmonyOS normal_hap SELinux denies rename(2) on real kernel symlinks
 * (tclass=lnk_file) with -EACCES even inside writable app storage. Emulate
 * symlink rename by reading the link target, replacing the destination, and
 * unlinking the old symlink while preserving POSIX semantics. */
static long rename_symlink_fallback(Bridge *b, long number, unsigned int rflags, long orig_ret)
{
    if ((orig_ret != -EACCES && orig_ret != -EPERM) || (rflags & 2 /* RENAME_EXCHANGE */))
        return orig_ret;
    struct stat src_st, dst_st;
    if (host_stat(b->first_host, false, &src_st) < 0)
        return orig_ret;
    bool dst_exists = host_stat(b->host, false, &dst_st) == 0;
    if (dst_exists && dst_st.st_dev == src_st.st_dev && dst_st.st_ino == src_st.st_ino)
        return 0;
    if (dst_exists && (rflags & 1 /* RENAME_NOREPLACE */))
        return -EEXIST;

    if ((src_st.st_mode & S_IFMT) == S_IFLNK) {
        long n = raw_syscall(__NR_readlinkat, AT_FDCWD, (long)b->first_host,
                             (long)b->proc_data, sizeof(b->proc_data) - 1, 0, 0);
        if (n < 0 || n >= (long)sizeof(b->proc_data) - 1)
            return orig_ret;
        b->proc_data[n] = '\0';
        if (dst_exists) {
            if ((dst_st.st_mode & S_IFMT) == S_IFDIR)
                return -EISDIR;
            long urc = raw_syscall(__NR_unlinkat, AT_FDCWD, (long)b->host, 0, 0, 0, 0);
            if (urc < 0)
                return urc;
        }
        long crc = raw_syscall(__NR_symlinkat, (long)b->proc_data, AT_FDCWD, (long)b->host, 0, 0, 0);
        if ((crc == -EACCES || crc == -EPERM) && owners_enabled()) {
            long sfd = raw_syscall(__NR_openat, AT_FDCWD, (long)b->host,
                                   O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644, 0, 0);
            if (sfd < 0)
                return sfd;
            long wrc = 0;
            for (long done = 0; done < n;) {
                long w = raw_syscall(__NR_write, sfd, (long)(b->proc_data + done),
                                     n - done, 0, 0, 0);
                if (w <= 0) { wrc = w ? w : -EIO; break; }
                done += w;
            }
            struct stat sst;
            if (wrc >= 0)
                wrc = raw_syscall(__NR_fstat, sfd, (long)&sst, 0, 0, 0, 0);
            raw_syscall(__NR_close, sfd, 0, 0, 0, 0, 0);
            if (wrc >= 0)
                wrc = owners_mark_symlink(&sst);
            if (wrc < 0) {
                raw_syscall(__NR_unlinkat, AT_FDCWD, (long)b->host, 0, 0, 0, 0);
                return wrc;
            }
            crc = 0;
        } else if (crc == 0) {
            owners_new_name(b);
        }
        if (crc < 0)
            return crc;
        raw_syscall(__NR_unlinkat, AT_FDCWD, (long)b->first_host, 0, 0, 0, 0);
        if (owners_enabled())
            owners_forget(&src_st);
        return 0;
    }

    if (dst_exists && (dst_st.st_mode & S_IFMT) == S_IFLNK) {
        if ((src_st.st_mode & S_IFMT) == S_IFDIR)
            return -ENOTDIR;
        long urc = raw_syscall(__NR_unlinkat, AT_FDCWD, (long)b->host, 0, 0, 0, 0);
        if (urc < 0)
            return orig_ret;
        return raw_syscall(number, AT_FDCWD, (long)b->first_host,
                           AT_FDCWD, (long)b->host, rflags, 0);
    }
    return orig_ret;
}

static bool detached_host_allowed(const Bridge *b, const char *host_dir, bool mutation)
{
    if (g_payload_config.mount_scratch[0]) {
        Comparison c = compare_paths(g_payload_config.mount_scratch, host_dir);
        if (c == PATHS_ARE_EQUAL || c == PATH1_IS_PREFIX)
            return true;
    }
    size_t best_len = 0;
    int best_idx = -1;
    for (int i = 0; i < g_payload_config.bind_count; i++) {
        const char *bh = g_payload_config.binds[i].dst;
        if (!bh || !bh[0]) continue;
        Comparison c = compare_paths(bh, host_dir);
        if (c == PATHS_ARE_EQUAL || c == PATH1_IS_PREFIX) {
            size_t bl = strlen(bh);
            if (bl >= best_len) {
                best_len = bl;
                best_idx = i;
            }
        }
    }
    if (best_idx >= 0) {
        char acc = g_payload_config.mount_access_observe[best_idx + 1];
        if (acc == 'd') return false;
        return !mutation || acc != 'r';
    }
    if (b->union_on) {
        for (int i = 0; i < b->view_count; i++) {
            for (int k = 0; k < b->views[i].count; k++) {
                const char *lp = b->views[i].layer[k];
                if (!lp || !lp[0]) continue;
                Comparison c = compare_paths(lp, host_dir);
                if (c == PATHS_ARE_EQUAL || c == PATH1_IS_PREFIX)
                    return !mutation || (k == 0 && !b->views[i].ro_upper);
            }
        }
    }
    if (g_payload_config.root[0]) {
        Comparison c = compare_paths(g_payload_config.root, host_dir);
        if (c == PATHS_ARE_EQUAL || c == PATH1_IS_PREFIX) {
            char acc = g_payload_config.mount_access_observe[0];
            if (acc == 'd') return false;
            return !mutation || acc != 'r';
        }
    }
    return false;
}

/* Linux semantics: an already-opened directory FD remains valid for relative
 * *at(dirfd, relpath, ...) operations even after mount()/pivot_root() shadows
 * or unmounts its path from the current mount table (used by pressure-vessel /
 * capsule-capture-libs / bwrap). Enforce strict sandbox containment and forbid
 * escaping above dirfd via "..". */
static int resolve_detached_dirfd(Bridge *b, int dirfd, const char *relpath,
                                  bool follow, bool mutation)
{
    if (!mounts_enabled() || dirfd < 0 || !relpath || relpath[0] == '/')
        return -EXDEV;
    struct stat dst;
    if (raw_syscall(__NR_fstat, dirfd, (long)&dst, 0, 0, 0, 0) < 0 ||
        (dst.st_mode & S_IFMT) != S_IFDIR)
        return -EXDEV;
    char link[48] = "/proc/self/fd/", digits[16];
    size_t lpos = 14;
    int dn = 0;
    unsigned uv = (unsigned)dirfd;
    do { digits[dn++] = (char)('0' + (uv % 10u)); uv /= 10u; } while (uv && dn < 15);
    while (dn > 0) link[lpos++] = digits[--dn];
    link[lpos] = '\0';
    int n = vfs_host_readlink(b, link, b->fd_host, PATH_MAX - 1);
    if (n <= 0 || n >= PATH_MAX)
        return -EXDEV;
    b->fd_host[n] = '\0';
    if (b->fd_host[0] != '/' || (n >= 10 && !strcmp(b->fd_host + n - 10, " (deleted)")))
        return -EXDEV;
    if (!detached_host_allowed(b, b->fd_host, mutation))
        return -EXDEV;
    size_t base_len = (size_t)n;
    while (base_len > 1 && b->fd_host[base_len - 1] == '/')
        base_len--;
    b->fd_host[base_len] = '\0';

    size_t rlen = strlen(relpath);
    if (rlen >= PATH_MAX)
        return -ENAMETOOLONG;
    memcpy(b->proc_candidate, relpath, rlen + 1);

    for (int hops = 0; hops < 40; hops++) {
        memcpy(b->host, b->fd_host, base_len + 1);
        size_t len = base_len;
        const char *p = b->proc_candidate;
        bool restarted = false;
        while (*p) {
            while (*p == '/') p++;
            if (!*p) break;
            const char *start = p;
            while (*p && *p != '/') p++;
            size_t clen = (size_t)(p - start);
            const char *rest = p;
            while (*rest == '/') rest++;
            bool is_last = (*rest == '\0');
            if (clen == 1 && start[0] == '.')
                continue;
            if (clen == 2 && start[0] == '.' && start[1] == '.') {
                if (len <= base_len)
                    return -EXDEV;
                while (len > base_len && b->host[len - 1] != '/')
                    len--;
                if (len > base_len && b->host[len - 1] == '/')
                    len--;
                b->host[len] = '\0';
                continue;
            }
            if (len + 1 + clen >= PATH_MAX)
                return -ENAMETOOLONG;
            if (!(len == 1 && b->host[0] == '/'))
                b->host[len++] = '/';
            memcpy(b->host + len, start, clen);
            len += clen;
            b->host[len] = '\0';

            if (!is_last || follow) {
                struct stat lst;
                if (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->host, (long)&lst,
                                AT_SYMLINK_NOFOLLOW, 0, 0) == 0) {
                    unsigned int ft = lst.st_mode & S_IFMT;
                    bool is_sym = (ft == S_IFLNK) || (ft == S_IFREG && owners_is_symlink(&lst));
                    if (is_sym) {
                        int ln = vfs_host_readlink(b, b->host, b->mapped, PATH_MAX - 1);
                        if (ln < 0)
                            return ln;
                        b->mapped[ln] = '\0';
                        if (b->mapped[0] == '/') {
                            size_t tail_len = strlen(rest);
                            if ((size_t)ln + (tail_len ? 1 + tail_len : 0) >= PATH_MAX)
                                return -ENAMETOOLONG;
                            memcpy(b->proc_guest, b->mapped, (size_t)ln);
                            size_t gp = (size_t)ln;
                            if (tail_len) {
                                b->proc_guest[gp++] = '/';
                                memcpy(b->proc_guest + gp, rest, tail_len);
                                gp += tail_len;
                            }
                            b->proc_guest[gp] = '\0';
                            return vfs_resolve(b, AT_FDCWD, b->proc_guest, follow);
                        }
                        /* Relative symlink inside detached dirfd: rebuild relative path */
                        size_t parent_rel_len = 0;
                        const char *parent_rel = "";
                        size_t parent_end = len - clen;
                        if (parent_end > base_len) {
                            parent_rel = b->host + base_len + 1;
                            parent_rel_len = parent_end - (base_len + 1);
                            while (parent_rel_len > 0 && parent_rel[parent_rel_len - 1] == '/')
                                parent_rel_len--;
                        }
                        size_t tail_len = strlen(rest);
                        size_t need = (parent_rel_len ? parent_rel_len + 1 : 0) +
                                      (size_t)ln + (tail_len ? 1 + tail_len : 0);
                        if (need >= PATH_MAX)
                            return -ENAMETOOLONG;
                        size_t np = 0;
                        if (parent_rel_len) {
                            memcpy(b->proc_guest, parent_rel, parent_rel_len);
                            np = parent_rel_len;
                            b->proc_guest[np++] = '/';
                        }
                        memcpy(b->proc_guest + np, b->mapped, (size_t)ln);
                        np += (size_t)ln;
                        if (tail_len) {
                            b->proc_guest[np++] = '/';
                            memcpy(b->proc_guest + np, rest, tail_len);
                            np += tail_len;
                        }
                        b->proc_guest[np] = '\0';
                        memcpy(b->proc_candidate, b->proc_guest, np + 1);
                        restarted = true;
                        break;
                    }
                }
            }
        }
        if (!restarted) {
            strcpy(b->guest, "/__svbox_detached_fd__");
            b->union_layer = -1;
            b->uv = NULL;
            b->final_valid = false;
            b->dentry_hit = false;
            return 0;
        }
    }
    return -ELOOP;
}

static long mutate(Bridge *b, long number, long a[6])
{
    long ret;
    if (number == __NR_symlinkat) {
        if (!a[0])
            return -EFAULT;
        ret = vfs_resolve(b, (int)a[1], (const char *)a[2], false);
        if (ret == -EXDEV)
            ret = resolve_detached_dirfd(b, (int)a[1], (const char *)a[2], false, true);
        if (ret < 0)
            return ret;
        if (owners_dac_active()) {
            struct stat est;
            if (!host_stat(b->host, false, &est)) {
                long drc = dac_check_parent(b, b->guest, b->host, 1u /* X_OK */, false, NULL);
                if (drc < 0) return drc;
                return -EEXIST;
            }
            long drc = dac_check_parent(b, b->guest, b->host, 3u /* W_OK|X_OK */, false, NULL);
            if (drc < 0) return drc;
        }
        ret = raw_syscall(number, a[0], AT_FDCWD, (long)b->host, 0, 0, 0);
        if (!ret) {
            if (b->union_on) vfs_upper_note_mutation();
            vfs_dentry_invalidate();
            owners_new_name(b);
            return 0;
        }
        /* Generic POSIX virtual symlink fallback when host sandbox forbids
         * symlink() with EACCES/EPERM: store the target string in a regular
         * backing file and tag its (dev, ino) with OWNER_SYMLINK in owner.db,
         * preserving exact lstat/stat/readlink/open/unlink semantics. */
        if ((ret == -EACCES || ret == -EPERM) && owners_enabled()) {
            const char *target = (const char *)a[0];
            size_t tlen = strlen(target);
            long sfd = raw_syscall(__NR_openat, AT_FDCWD, (long)b->host,
                                   O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644, 0, 0);
            if (sfd < 0)
                return sfd;
            long wrc = 0;
            size_t wdone = 0;
            while (wdone < tlen) {
                long w = raw_syscall(__NR_write, sfd, (long)(target + wdone),
                                     (long)(tlen - wdone), 0, 0, 0);
                if (w <= 0) { wrc = w ? w : -EIO; break; }
                wdone += (size_t)w;
            }
            struct stat sst;
            if (wrc >= 0)
                wrc = raw_syscall(__NR_fstat, sfd, (long)&sst, 0, 0, 0, 0);
            raw_syscall(__NR_close, sfd, 0, 0, 0, 0, 0);
            if (wrc >= 0)
                wrc = owners_mark_symlink(&sst);
            if (wrc < 0) {
                raw_syscall(__NR_unlinkat, AT_FDCWD, (long)b->host, 0, 0, 0, 0);
                return wrc;
            }
            if (b->union_on) vfs_upper_note_mutation();
            vfs_dentry_invalidate();
            return 0;
        }
        /* Fallback when owner.db is not active: materialize a bind mount. */
        if ((ret == -EACCES || ret == -EPERM) && mounts_enabled() &&
            strlen(b->guest) < CONFIG_MAX_PATH && strlen(b->host) < sizeof(b->first_host)) {
            strcpy(b->first_guest, b->guest);
            strcpy(b->first_host, b->host);
            if (vfs_resolve(b, (int)a[1], (const char *)a[0], true) == 0 &&
                strlen(b->host) < CONFIG_MAX_PATH) {
                struct stat tst;
                if (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->host, (long)&tst, 0, 0, 0) == 0) {
                    int is_dir = (tst.st_mode & S_IFMT) == S_IFDIR;
                    int is_reg = (tst.st_mode & S_IFMT) == S_IFREG;
                    if (is_dir || is_reg) {
                        long mk = is_dir
                            ? raw_syscall(__NR_mkdirat, AT_FDCWD, (long)b->first_host, 0755, 0, 0, 0)
                            : raw_syscall(__NR_openat, AT_FDCWD, (long)b->first_host,
                                          O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644, 0, 0);
                        if (!is_dir && mk >= 0) {
                            raw_syscall(__NR_close, mk, 0, 0, 0, 0, 0);
                            mk = 0;
                        }
                        if (mk == 0 || mk == -EEXIST) {
                            struct mount_entry me;
                            memset(&me, 0, sizeof(me));
                            strcpy(me.host, b->host);
                            strcpy(me.guest, b->first_guest);
                            me.kind = MOUNT_BIND;
                            me.access = 'w';
                            strcpy(me.source, "/dev/root");
                            strcpy(me.fstype, "bind");
                            if (mounts_add(&me) == 0)
                                return 0;
                        }
                    }
                }
            }
        }
        return ret;
    }
    if (number == __NR_mkdirat || number == __NR_unlinkat) {
        const char *upath = (const char *)a[1];
        if (identity_fast_path(b, upath))
            return raw_syscall(number, AT_FDCWD, a[1], a[2], 0, 0, 0);
        ret = vfs_resolve(b, (int)a[0], upath, false);
        if (ret == -EXDEV)
            ret = resolve_detached_dirfd(b, (int)a[0], upath, false, true);
        if (ret < 0)
            return ret;
        if (number == __NR_unlinkat && contains_mount(b, b->guest))
            return -EBUSY;
        struct stat old;
        bool exists = !host_stat(b->host, false, &old);
        bool known = number == __NR_unlinkat && owners_enabled() && exists;
        if (owners_dac_active()) {
            if (number == __NR_unlinkat && !exists) {
                /* Match Linux fs/namei.c do_unlinkat()/may_delete(): check
                 * parent search (X_OK) first, then return -ENOENT for
                 * non-existent victims before checking parent W_OK (needed
                 * by dpkg secure_remove("/data.dpkg-tmp") under /). */
                long drc = dac_check_parent(b, b->guest, b->host, 1u /* X_OK */, false, NULL);
                if (drc < 0) return drc;
                return -ENOENT;
            }
            if (number == __NR_mkdirat && exists) {
                /* Match Linux fs/namei.c may_create(): return -EEXIST before
                 * checking parent W_OK (e.g. dpkg/mkdir -p on /data). */
                long drc = dac_check_parent(b, b->guest, b->host, 1u /* X_OK */, false, NULL);
                if (drc < 0) return drc;
                return -EEXIST;
            }
            long drc = dac_check_parent(b, b->guest, b->host, 3u /* W_OK|X_OK */,
                                        number == __NR_unlinkat && known, known ? &old : NULL);
            if (drc < 0) return drc;
        }
        if (number == __NR_unlinkat && b->union_layer >= 0) {
            ret = union_remove(b->uv, b->union_rel, a[2] & AT_REMOVEDIR);
            if (!ret) owners_last_name(&old, known);
            return ret;
        }
        if (number == __NR_unlinkat && !(a[2] & AT_REMOVEDIR) && mounts_enabled() &&
            mounts_pin_unlinked_host(b->host) > 0) {
            vfs_dentry_invalidate();
            if (b->union_on) vfs_upper_note_mutation();
            owners_last_name(&old, known);
            return 0;
        }
        ret = raw_syscall(number, AT_FDCWD, (long)b->host, a[2], 0, 0, 0);
        if (ret < 0 && b->dentry_hit && (ret == -ENOENT || ret == -ENOTDIR || ret == -ELOOP))
            vfs_dentry_invalidate();
        if (!ret && number == __NR_unlinkat && (a[2] & AT_REMOVEDIR))
            vfs_dentry_invalidate();
        if (!ret && b->union_on) vfs_upper_note_mutation();
        if (!ret && number == __NR_mkdirat && b->union_layer >= 0 && b->union_opaque)
            union_make_opaque(b->uv, b->union_rel);
        if (!ret && number == __NR_mkdirat) owners_new_name(b);
        if (!ret) owners_last_name(&old, known);
        return ret;
    }

    bool hardlink = number == __NR_linkat;
    if (hardlink) {
        if (a[4] & ~(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH))
            return -EINVAL;
        if (a[1] && !((const char *)a[1])[0] && (a[4] & AT_EMPTY_PATH))
            return -EOPNOTSUPP;
    }
    bool detached1 = false, detached2 = false;
    ret = vfs_resolve(b, (int)a[0], (const char *)a[1],
                  hardlink && (a[4] & AT_SYMLINK_FOLLOW));
    if (ret == -EXDEV) {
        ret = resolve_detached_dirfd(b, (int)a[0], (const char *)a[1],
                                     hardlink && (a[4] & AT_SYMLINK_FOLLOW), !hardlink);
        if (ret == 0) detached1 = true;
    }
    if (ret < 0)
        return ret;
    strcpy(b->first_host, b->host);
    strcpy(b->first_guest, b->guest);
    b->first_union_layer = b->union_layer;
    b->first_uv = b->uv;
    if (b->union_layer >= 0) strcpy(b->first_union_rel, b->union_rel);
    size_t first_mount = 0, second_mount = 0;
    if (!detached1) {
        ret = binding_table_mount_id(&b->table, b->first_guest, &first_mount);
        if (ret < 0)
            return ret;
    }
    if (hardlink && b->union_on) b->union_op = UOP_CREATE;
    ret = vfs_resolve(b, (int)a[2], (const char *)a[3], false);
    if (ret == -EXDEV) {
        ret = resolve_detached_dirfd(b, (int)a[2], (const char *)a[3], false, true);
        if (ret == 0) detached2 = true;
    }
    if (ret < 0)
        return ret;
    if (!detached2) {
        ret = binding_table_mount_id(&b->table, b->guest, &second_mount);
        if (ret < 0)
            return ret;
    }
    if (!hardlink && ((!detached1 && contains_mount(b, b->first_guest)) ||
                      (!detached2 && contains_mount(b, b->guest))))
        return -EBUSY;
    if (!detached1 && !detached2 && first_mount != second_mount)
        return -EXDEV;
    if (!hardlink && b->first_union_layer >= 0 && b->union_layer >= 0 && b->first_uv != b->uv)
        return -EXDEV;
    if (!hardlink && b->first_union_layer >= 0 && b->union_layer >= 0)
        return union_rename(b->uv, b->first_union_rel, b->union_rel,
                            number == __NR_renameat2 ? (unsigned)a[4] : 0);
    if (!hardlink && (b->first_union_layer >= 0) != (b->union_layer >= 0))
        return -EXDEV;
    struct stat old, moved;
    bool known = !hardlink && owners_enabled() && !(a[4] & 2 /* RENAME_EXCHANGE */) &&
        !host_stat(b->host, false, &old) && !host_stat(b->first_host, false, &moved) &&
        (old.st_dev != moved.st_dev || old.st_ino != moved.st_ino);
    if (owners_dac_active()) {
        if (!hardlink) {
            struct stat src_st, dst_st;
            bool have_src = !host_stat(b->first_host, false, &src_st);
            if (!have_src) {
                long drc = dac_check_parent(b, b->first_guest, b->first_host, 1u /* X_OK */,
                                            false, NULL);
                if (drc < 0) return drc;
                return -ENOENT;
            }
            bool have_dst = !host_stat(b->host, false, &dst_st);
            long drc = dac_check_parent(b, b->first_guest, b->first_host, 3u,
                                        true, &src_st);
            if (drc < 0) return drc;
            drc = dac_check_parent(b, b->guest, b->host, 3u,
                                   have_dst, have_dst ? &dst_st : NULL);
            if (drc < 0) return drc;
        } else {
            struct stat src_st, dst_st;
            bool have_src = !host_stat(b->first_host, !!(a[4] & AT_SYMLINK_FOLLOW), &src_st);
            if (!have_src) {
                long drc = dac_check_parent(b, b->first_guest, b->first_host, 1u /* X_OK */,
                                            false, NULL);
                if (drc < 0) return drc;
                return -ENOENT;
            }
            if (!host_stat(b->host, false, &dst_st)) {
                long drc = dac_check_parent(b, b->guest, b->host, 1u /* X_OK */, false, NULL);
                if (drc < 0) return drc;
                return -EEXIST;
            }
            long drc = dac_check_parent(b, b->guest, b->host, 3u, false, NULL);
            if (drc < 0) return drc;
        }
    }
    ret = raw_syscall(number, AT_FDCWD, (long)b->first_host,
                      AT_FDCWD, (long)b->host, a[4], 0);
    if (!hardlink && (ret == -EACCES || ret == -EPERM))
        ret = rename_symlink_fallback(b, number,
                                      number == __NR_renameat2 ? (unsigned)a[4] : 0, ret);
    if (hardlink && g_payload_config.link_copy && (ret == -EPERM || ret == -EACCES)) {
        ret = copy_link(b, ret);
        if (!ret) owners_new_name(b);
    }
    if (!ret) {
        if (b->union_on) vfs_upper_note_mutation();
        if (!hardlink) vfs_dentry_invalidate();
        owners_last_name(&old, known);
    }
    return ret;
}

static bool path_mutation(long number, long a[6])
{
    switch (number) {
    case __NR_faccessat: case __NR_faccessat2:
        return !!((unsigned int)a[2] & 2);
    case __NR_openat:
        if (a[2] & O_PATH) return false;
        return (a[2] & (O_ACCMODE | O_CREAT | O_TRUNC)) ||
               ((a[2] & O_TMPFILE) == O_TMPFILE);
    case __NR_setxattr: case __NR_lsetxattr:
    case __NR_removexattr: case __NR_lremovexattr:
    case __NR_mknodat: case __NR_mkdirat: case __NR_unlinkat: case __NR_symlinkat:
    case __NR_linkat: case __NR_renameat: case __NR_renameat2:
    case __NR_fchmodat: case __NR_fchownat: case __NR_utimensat: case __NR_truncate:
    case __NR_bind:
        return true;
    default: return false;
    }
}

static bool path_traversal(long number, long a[6])
{
    switch (number) {
    case __NR_newfstatat: case __NR_statx: case __NR_statfs: case __NR_chdir:
        return true;
    case __NR_faccessat: case __NR_faccessat2:
        return !((unsigned int)a[2] & 2);
    case __NR_openat:
        if (a[2] & O_PATH) return true;
        return (a[2] & O_DIRECTORY) && (a[2] & O_TMPFILE) != O_TMPFILE &&
               !(a[2] & (O_ACCMODE | O_CREAT | O_TRUNC));
    default: return false;
    }
}

/* GLib / GDBus / systemd send SOL_SOCKET / SCM_CREDENTIALS with the virtual
 * uid/gid returned by fake_ids (0/0). Unprivileged kernels reject mismatched
 * ucred with -EPERM; rewrite SCM_CREDENTIALS to the real host pid/uid/gid. */
struct guest_cmsghdr {
    size_t len;
    int level;
    int type;
};

struct guest_ucred {
    int32_t pid;
    uint32_t uid;
    uint32_t gid;
};

static int rewrite_scm_credentials(struct guest_msghdr *msg,
                                   unsigned char *cmsg_copy,
                                   size_t copy_cap)
{
    if (!msg->control || msg->control_length < sizeof(struct guest_cmsghdr) ||
        msg->control_length > copy_cap)
        return 0;
    const unsigned char *src = (const unsigned char *)msg->control;
    size_t n = msg->control_length;
    int found = 0;
    size_t off = 0;
    while (off + sizeof(struct guest_cmsghdr) <= n) {
        struct guest_cmsghdr ch;
        memcpy(&ch, src + off, sizeof(ch));
        if (ch.len < sizeof(struct guest_cmsghdr) || off + ch.len > n)
            break;
        if (ch.level == 1 /* SOL_SOCKET */ && ch.type == 2 /* SCM_CREDENTIALS */ &&
            ch.len >= sizeof(struct guest_cmsghdr) + sizeof(struct guest_ucred)) {
            found = 1;
            break;
        }
        size_t step = (ch.len + sizeof(size_t) - 1) & ~(sizeof(size_t) - 1);
        if (step == 0 || step > n - off) break;
        off += step;
    }
    if (!found) return 0;

    memcpy(cmsg_copy, src, n);
    struct guest_ucred real_cred;
    real_cred.pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    real_cred.uid = (uint32_t)raw_syscall(__NR_getuid, 0, 0, 0, 0, 0, 0);
    real_cred.gid = (uint32_t)raw_syscall(__NR_getgid, 0, 0, 0, 0, 0, 0);

    off = 0;
    while (off + sizeof(struct guest_cmsghdr) <= n) {
        struct guest_cmsghdr ch;
        memcpy(&ch, cmsg_copy + off, sizeof(ch));
        if (ch.len < sizeof(struct guest_cmsghdr) || off + ch.len > n)
            break;
        if (ch.level == 1 /* SOL_SOCKET */ && ch.type == 2 /* SCM_CREDENTIALS */ &&
            ch.len >= sizeof(struct guest_cmsghdr) + sizeof(struct guest_ucred)) {
            memcpy(cmsg_copy + off + sizeof(struct guest_cmsghdr),
                   &real_cred, sizeof(real_cred));
        }
        size_t step = (ch.len + sizeof(size_t) - 1) & ~(sizeof(size_t) - 1);
        if (step == 0 || step > n - off) break;
        off += step;
    }
    msg->control = cmsg_copy;
    return 1;
}

static long socket_address(Bridge *b, long number, long a[6])
{
    int sending = number == __NR_sendto, message = number == __NR_sendmsg;
    const void *name;
    unsigned long length;
    unsigned char cmsg_copy[512];
    int cred_rewritten = 0;
    if (message) {
        if (!a[1]) return raw_syscall(number, a[0], a[1], a[2], 0, 0, 0);
        memcpy(&b->message, (const void *)a[1], sizeof(b->message));
        cred_rewritten = rewrite_scm_credentials(&b->message, cmsg_copy, sizeof(cmsg_copy));
        name = b->message.name;
        length = (unsigned int)b->message.name_length;
    } else {
        name = (const void *)a[sending ? 4 : 1];
        length = (unsigned int)a[sending ? 5 : 2];
    }
    uint16_t family = 0;
    if (name && length >= 2) memcpy(&family, name, 2);
    if (number == __NR_bind && family == 16 /* AF_NETLINK */ &&
        platform_has_cap(PLAT_CAP_SANDBOX_BLOCKED_EXT)) {
        long rc = raw_syscall(__NR_bind, a[0], a[1], a[2], 0, 0, 0);
        if (rc == -EAFNOSUPPORT || rc == -EINVAL || rc == -EACCES || rc == -EPERM)
            return 0;
        return rc;
    }
    if (ns_net_active() && (family == AF_INET || family == AF_INET6)) {
        long nrc = ns_net_check_sockaddr(number, family, name, length);
        if (nrc < 0)
            return nrc;
    }
    if (number == __NR_bind && g_payload_config.loopback_bind_port != 0 &&
        !net_enabled() && name && length <= 128) {
        uint16_t want_be = (uint16_t)((g_payload_config.loopback_bind_port << 8) |
                                      (g_payload_config.loopback_bind_port >> 8));
        if (family == AF_INET && length >= 8) {
            unsigned char lo[128];
            memcpy(lo, name, length);
            uint16_t port_be = 0;
            uint32_t addr_be = 0;
            memcpy(&port_be, lo + 2, 2);
            memcpy(&addr_be, lo + 4, 4);
            if (port_be == want_be && addr_be == 0) {
                lo[4] = 127; lo[5] = 0; lo[6] = 0; lo[7] = 1;
                return raw_syscall(__NR_bind, a[0], (long)lo, length, 0, 0, 0);
            }
        } else if (family == AF_INET6 && length >= 24) {
            unsigned char lo[128];
            memcpy(lo, name, length);
            uint16_t port_be = 0;
            memcpy(&port_be, lo + 2, 2);
            if (port_be == want_be) {
                const unsigned char *ip6 = lo + 8;
                bool all_zero = true;
                for (int i = 0; i < 16; i++)
                    if (ip6[i] != 0) { all_zero = false; break; }
                bool v4_any = (!all_zero &&
                    ip6[0] == 0 && ip6[1] == 0 && ip6[2] == 0 && ip6[3] == 0 &&
                    ip6[4] == 0 && ip6[5] == 0 && ip6[6] == 0 && ip6[7] == 0 &&
                    ip6[8] == 0 && ip6[9] == 0 && ip6[10] == 0xff && ip6[11] == 0xff &&
                    ip6[12] == 0 && ip6[13] == 0 && ip6[14] == 0 && ip6[15] == 0);
                if (all_zero || v4_any) {
                    int v6only = 0;
                    unsigned optlen = sizeof(v6only);
                    raw_syscall(__NR_getsockopt, a[0], 41 /* IPPROTO_IPV6 */,
                                26 /* IPV6_V6ONLY */, (long)&v6only, (long)&optlen, 0);
                    memset(lo + 8, 0, 16);
                    if (v4_any || !v6only) {
                        /* Dual-stack or v4-mapped wildcard -> ::ffff:127.0.0.1 so
                         * local IPv4 127.0.0.1:PORT clients connect while LAN is blocked. */
                        lo[8 + 10] = 0xff; lo[8 + 11] = 0xff;
                        lo[8 + 12] = 127;  lo[8 + 15] = 1;
                    } else {
                        lo[8 + 15] = 1; /* ::1 */
                    }
                    return raw_syscall(__NR_bind, a[0], (long)lo, length, 0, 0, 0);
                }
            }
        }
    }
    if (net_enabled() && (family == AF_INET || family == AF_INET6)) {
        unsigned char moved[128];
        unsigned moved_length;
        long rc = net_address(number, a[0], name, (unsigned)length, moved, &moved_length);
        if (rc < 0) return rc;
        if (message) {
            b->message.name = moved;
            b->message.name_length = (int)moved_length;
            return raw_syscall(number, a[0], (long)&b->message, a[2], 0, 0, 0);
        }
        if (sending) return raw_syscall(number, a[0], a[1], a[2], a[3], (long)moved, moved_length);
        long done = raw_syscall(number, a[0], (long)moved, moved_length, 0, 0, 0);
        return done == -EADDRINUSE && rc == 1 ? net_v6only_aside(a[0], done) : done;
    }
    size_t prefix = offsetof(struct sockaddr_un, sun_path);
    if (!name || length <= prefix || length > sizeof(b->address)) {
        if (cred_rewritten) return raw_syscall(number, a[0], (long)&b->message, a[2], 0, 0, 0);
        return raw_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
    }
    memset(&b->address, 0, sizeof(b->address));
    memcpy(&b->address, name, length);
    if (b->address.sun_family != AF_UNIX) {
        if (cred_rewritten) return raw_syscall(number, a[0], (long)&b->message, a[2], 0, 0, 0);
        return raw_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
    }
    if (!b->address.sun_path[0]) {
        /* Abstract AF_UNIX socket: namespace with "\0<abstract_ns>:" when configured. */
        const char *ns = g_payload_config.abstract_ns;
        if (!ns[0] || length <= prefix + 1) {
            if (cred_rewritten) return raw_syscall(number, a[0], (long)&b->message, a[2], 0, 0, 0);
            return raw_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
        }
        size_t ns_len = strlen(ns);
        size_t orig_len = length - prefix - 1;
        size_t max_orig = sizeof(b->address.sun_path) - 1 - ns_len - 1;
        if (orig_len > max_orig) orig_len = max_orig;
        char orig_name[sizeof(b->address.sun_path)];
        memcpy(orig_name, b->address.sun_path + 1, orig_len);
        memset(b->address.sun_path, 0, sizeof(b->address.sun_path));
        b->address.sun_path[0] = '\0';
        memcpy(b->address.sun_path + 1, ns, ns_len);
        b->address.sun_path[1 + ns_len] = ':';
        memcpy(b->address.sun_path + 2 + ns_len, orig_name, orig_len);
        long ns_addr_len = (long)(prefix + 2 + ns_len + orig_len);
        if (message) {
            b->message.name = &b->address;
            b->message.name_length = (int)ns_addr_len;
            return raw_syscall(number, a[0], (long)&b->message, a[2], 0, 0, 0);
        }
        if (sending)
            return raw_syscall(number, a[0], a[1], a[2], a[3], (long)&b->address, ns_addr_len);
        return raw_syscall(number, a[0], (long)&b->address, ns_addr_len, 0, 0, 0);
    }
    char path[sizeof(b->address.sun_path) + 1];
    size_t size = strnlen(b->address.sun_path, length - prefix);
    memcpy(path, b->address.sun_path, size);
    path[size] = 0;
    long ret = vfs_resolve(b, AT_FDCWD, path, number != __NR_bind);
    if (ret < 0) {
        /* On HarmonyOS, host musl binaries (ld-musl, toybox, libselinux) connect
         * to the write-only /dev/unix/socket/hilogInput log sink and spam stderr
         * inside minimal /dev tmpfs sandboxes (e.g. bwrap --dev /dev). Route
         * connect/send to the host log sink when absent in the guest /dev. */
        if (ret == -ENOENT && number != __NR_bind && !g_payload_config.isolate &&
            platform_has_cap(PLAT_CAP_HARMONYOS) &&
            !strcmp(path, "/dev/unix/socket/hilogInput")) {
            strcpy(b->host, path);
            ret = 0;
        } else {
            return ret;
        }
    }
    if (owners_dac_active() && !dac_skip_path(b, b->guest)) {
        if (number == __NR_bind) {
            long drc = dac_check_parent(b, b->guest, b->host, 3u /* W_OK|X_OK */, false, NULL);
            if (drc < 0) return drc;
        } else {
            struct stat sst;
            if (host_stat(b->host, true, &sst) == 0) {
                long drc = owners_check_dac(&sst, 2u /* W_OK */);
                if (drc < 0) return drc;
            }
        }
    }
    if (g_payload_config.isolate) {
        if (sending || message) return -EPERM;
        return raw_syscall(number == __NR_bind ? BROKER_BIND_PATH : BROKER_CONNECT_PATH,
                           a[0], (long)b->host, 0, 0, 0, 0);
    }
    long directory = -1;
    size_t host = strlen(b->host);
    memset(&b->address, 0, sizeof(b->address));
    b->address.sun_family = AF_UNIX;
    if (host < sizeof(b->address.sun_path)) {
        memcpy(b->address.sun_path, b->host, host + 1);
    } else {
        size_t slash = host;
        while (slash && b->host[slash - 1] != '/') slash--;
        if (!slash) return -ENAMETOOLONG;
        char *base = b->host + slash;
        b->host[slash - 1] = 0;
        directory = raw_syscall(__NR_openat, AT_FDCWD, (long)(slash == 1 ? "/" : b->host),
                                O_PATH | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
        if (directory < 0) return directory;
        char *out = b->address.sun_path, *end = out + sizeof(b->address.sun_path) - 1;
        const char *proc = "/proc/self/fd/";
        while (*proc && out < end) *out++ = *proc++;
        char digits[16];
        size_t count = 0;
        unsigned long value = (unsigned long)directory;
        do { digits[count++] = '0' + value % 10; value /= 10; } while (value);
        while (count && out < end) *out++ = digits[--count];
        if (out < end) *out++ = '/';
        size_t left = strlen(base);
        if (count || out + left >= end) {
            raw_syscall(__NR_close, directory, 0, 0, 0, 0, 0);
            return -ENAMETOOLONG;
        }
        memcpy(out, base, left + 1);
    }
    long address_length = (long)(prefix + strlen(b->address.sun_path) + 1);
    if (message) {
        b->message.name = &b->address;
        b->message.name_length = (int)address_length;
        ret = raw_syscall(number, a[0], (long)&b->message, a[2], 0, 0, 0);
    } else if (sending) {
        ret = raw_syscall(number, a[0], a[1], a[2], a[3], (long)&b->address, address_length);
    } else {
        ret = raw_syscall(number, a[0], (long)&b->address, address_length, 0, 0, 0);
    }
    if (directory >= 0) raw_syscall(__NR_close, directory, 0, 0, 0, 0, 0);
    return ret;
}

static long ksu_sucompat_stat_access(Bridge *b, long number, const long a[6])
{
    const char *tgt = ksu_sucompat_target_guest();
    bool saved_bypass = b->bypass_dac;
    b->bypass_dac = true;
    long r = vfs_resolve(b, AT_FDCWD, tgt, true);
    b->bypass_dac = saved_bypass;
    if (r < 0)
        return -ENOENT;
    struct stat st;
    if (host_stat(b->host, true, &st) < 0 || (st.st_mode & S_IFMT) != S_IFREG || !(st.st_mode & 0111u))
        return -ENOENT;
    if (number == __NR_faccessat || number == __NR_faccessat2) {
        unsigned mode = (unsigned)a[2];
        if ((mode & 2u /* W_OK */) && fake_ids_effective(0) != 0)
            return -EACCES;
        return 0;
    }
    if (number == __NR_newfstatat) {
        if (!a[2]) return -EFAULT;
        st.st_uid = 0;
        st.st_gid = 0;
        st.st_mode = (uint32_t)(S_IFREG | 0755u);
        memcpy((void *)a[2], &st, sizeof(st));
        return 0;
    }
    if (number == __NR_statx) {
        if (!a[4]) return -EFAULT;
        long sx = raw_syscall(__NR_statx, AT_FDCWD, (long)b->host, 0, a[3], a[4], 0);
        if (sx < 0) return sx;
        unsigned char *sb = (unsigned char *)(uintptr_t)a[4];
        uint32_t z = 0;
        uint16_t m = (uint16_t)(S_IFREG | 0755u);
        memcpy(sb + 20, &z, 4); /* stx_uid */
        memcpy(sb + 24, &z, 4); /* stx_gid */
        memcpy(sb + 28, &m, 2); /* stx_mode */
        return 0;
    }
    return -ENOENT;
}

long vfs_dispatch(Bridge *b, long number, long a[6], struct vfs_open_origin *origin)
{
    if (number == __NR_faccessat || number == __NR_faccessat2) {
        a[2] = (int)a[2];
        if ((unsigned int)a[2] & ~7u) return -EINVAL;
        if (number == __NR_faccessat2) {
            a[3] = (int)a[3];
            if ((unsigned int)a[3] & ~(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH))
                return -EINVAL;
        }
    }
    b->mutation = path_mutation(number, a);
    b->attributes = number == __NR_fchmodat || number == __NR_fchownat ||
        number == __NR_utimensat || number == __NR_truncate || number == __NR_setxattr ||
        number == __NR_lsetxattr || number == __NR_removexattr || number == __NR_lremovexattr;
    b->creates = number == __NR_mkdirat || number == __NR_mknodat || number == __NR_symlinkat ||
        number == __NR_bind ||
        (number == __NR_openat && !(a[2] & O_PATH) &&
         (a[2] & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL));
    b->traverse = path_traversal(number, a);
    b->open_flags = number == __NR_openat ? a[2] : 0;
    b->union_op = UOP_READ;
    b->union_opaque = false;
    if (b->union_on) switch (number) {
    case __NR_setxattr: case __NR_lsetxattr: case __NR_removexattr: case __NR_lremovexattr:
    case __NR_truncate: case __NR_utimensat: case __NR_linkat:
        b->union_op = UOP_COPY; break;
    case __NR_fchownat: case __NR_fchmodat:
        b->union_op = owners_enabled() ? UOP_RECORD : UOP_COPY; break;
    case __NR_mkdirat: case __NR_mknodat: case __NR_symlinkat: case __NR_bind:
        b->union_op = UOP_CREATE; break;
    case __NR_openat:
        if (!(a[2] & O_PATH)) { b->union_op = UOP_OPEN; }
        break;
    }
    if (number == __NR_mount) {
        vfs_dentry_invalidate();
        return vfs_mount_call(b, a);
    }
    if (number == __NR_umount2) {
        vfs_dentry_invalidate();
        return vfs_umount_call(b, a);
    }
    if (number == __NR_chroot)
        return vfs_chroot_call(b, a);
    if (number == __NR_pivot_root)
        return vfs_pivot_root_call(b, a);
    if (number == __NR_bind || number == __NR_connect ||
        number == __NR_sendto || number == __NR_sendmsg)
        return socket_address(b, number, a);

    /* Under GUARD_PATHS, enforce O_PATH anti-symlink-race walks on all
     * mutating syscalls (writes, creates, unlinks, renames, chmod/chown/xattr);
     * pure read-only queries (O_RDONLY/O_PATH openat, stat, readlink, access)
     * do not modify files and skip the O(depth) O_PATH walk. Under GUARD_FILES
     * and GUARD_READS, keep secure_host active on all syscalls. */
    b->secure = (g_payload_config.guard >= GUARD_PATHS && !g_payload_config.isolate) &&
                (b->mutation || b->reads || g_payload_config.guard >= GUARD_FILES);
    long ret;
    switch (number) {
    case __NR_setxattr: case __NR_getxattr:
    case __NR_listxattr: case __NR_removexattr:
    case __NR_lsetxattr: case __NR_lgetxattr:
    case __NR_llistxattr: case __NR_lremovexattr: {
        bool follow = number != __NR_lsetxattr && number != __NR_lgetxattr &&
                      number != __NR_llistxattr && number != __NR_lremovexattr;
        ret = vfs_resolve(b, AT_FDCWD, (const char *)a[0], follow);
        if (ret < 0) return ret;
        if ((number == __NR_getxattr || number == __NR_lgetxattr) &&
            g_payload_config.mode == CONFIG_MODE_CONTAINER && a[1] &&
            !strcmp((const char *)a[1], "security.selinux")) {
            const char *ctx = NULL;
            size_t best_len = 0;
            uint32_t rc = g_payload_config.selinux_rule_count;
            if (rc > CONFIG_MAX_SELINUX_RULES) rc = CONFIG_MAX_SELINUX_RULES;
            for (uint32_t i = 0; i < rc; i++) {
                const char *pfx = g_payload_config.selinux_rules[i].prefix;
                size_t plen = strlen(pfx);
                if (plen == 0 || plen < best_len) continue;
                if (!strncmp(b->guest, pfx, plen) &&
                    (b->guest[plen] == '\0' || b->guest[plen] == '/' ||
                     (plen == 1 && pfx[0] == '/'))) {
                    best_len = plen;
                    ctx = g_payload_config.selinux_rules[i].ctx;
                }
            }
            if (!ctx && g_payload_config.selinux_default_ctx[0])
                ctx = g_payload_config.selinux_default_ctx;
            if (ctx) {
                size_t need = strlen(ctx) + 1;
                size_t cap = (size_t)a[3];
                if (cap == 0)
                    return (long)need;
                if (cap < need)
                    return -ERANGE;
                if (!a[2])
                    return -EFAULT;
                memcpy((void *)a[2], ctx, need);
                return (long)need;
            }
            return -ENODATA;
        }
        ret = raw_syscall(number, (long)b->host, a[1], a[2], a[3], a[4], a[5]);
        if ((number == __NR_setxattr || number == __NR_lsetxattr) &&
            (ret == -EACCES || ret == -EPERM || ret == -EOPNOTSUPP) &&
            g_payload_config.mode == CONFIG_MODE_CONTAINER && a[1] &&
            !strncmp((const char *)a[1], "security.", 9))
            return 0;
        return ret;
    }
    }
    if (number == __NR_inotify_add_watch) {
        if (!a[1]) return -EFAULT;
        ret = vfs_resolve(b, AT_FDCWD, (const char *)a[1], !(a[2] & IN_DONT_FOLLOW));
        if (ret < 0) return ret;
        ret = vfs_watch_hides_child(b, b->guest);
        if (ret < 0) return ret;
        return raw_syscall(number, a[0], (long)b->host, a[2], 0, 0, 0);
    }
    if (number == __NR_fchmod || number == __NR_fchown) {
        /* Linux open(2): fchmod/fchown on an O_PATH fd must fail with -EBADF so
         * callers (e.g. libc fchmodat(..., AT_SYMLINK_NOFOLLOW)) can fall back
         * to /proc/self/fd/<fd> consistently across host kernels/LSMs. */
        long fl = raw_syscall(__NR_fcntl, a[0], F_GETFL, 0, 0, 0, 0);
        if (fl < 0)
            return fl;
        if (fl & O_PATH)
            return -EBADF;
        /* Linux permits fchmod() on AF_UNIX socket FDs (used before bind() by
         * Rust interprocess / tokio to avoid permission TOCTOU races). HongMeng
         * Kernel rejects fchmod() on sockfs inodes with -ENOENT; emulate Linux. */
        if (number == __NR_fchmod) {
            struct stat sst;
            if (raw_syscall(__NR_fstat, a[0], (long)&sst, 0, 0, 0, 0) == 0 &&
                ((sst.st_mode & S_IFMT) == 0140000 /* S_IFSOCK */)) {
                long r = raw_syscall(__NR_fchmod, a[0], a[1], 0, 0, 0, 0);
                if (r == -EBADF || r == -ENOENT || r == -EROFS || r == -EINVAL ||
                    r == -EOPNOTSUPP || r == -EACCES || r == -EPERM)
                    return 0;
                return r;
            }
        }
    }
    if (b->union_on && (number == __NR_fchmod || (number == __NR_utimensat && !a[1]))) {
        ret = vfs_union_fd(b, (int)a[0]);
        if (ret < 0) return ret;
        if (ret > 0 && number == __NR_fchmod && owners_enabled()) {
            struct stat st;
            ret = raw_syscall(__NR_fstat, a[0], (long)&st, 0, 0, 0, 0);
            if (ret < 0) return ret;
            ret = owners_may_chmod(&st);
            if (ret < 0) return ret;
            owners_chmod_done(&st, (unsigned)a[1], st.st_mode & 07777);
            return 0;
        }
        if (ret > 0) {
            ret = union_copy_up(b->uv, b->union_rel, true);
            if (ret < 0) return ret;
            size_t n = b->uv->length[0];
            if (n + strlen(b->union_rel) >= PATH_MAX) return -ENAMETOOLONG;
            memcpy(b->host, b->uv->layer[0], n);
            strcpy(b->host + n, b->union_rel);
            if (number == __NR_fchmod)
                return raw_syscall(__NR_fchmodat, AT_FDCWD, (long)b->host, a[1], 0, 0, 0);
            return raw_syscall(__NR_utimensat, AT_FDCWD, (long)b->host, a[2], AT_SYMLINK_NOFOLLOW, 0, 0);
        }
    }
    if ((number == __NR_fchown || number == __NR_fchmod) && owners_enabled()) {
        struct stat st;
        ret = raw_syscall(__NR_fstat, a[0], (long)&st, 0, 0, 0, 0);
        if (ret < 0) return ret;
        long orc = number == __NR_fchown ? owners_chown(&st, (int)a[1], (int)a[2]) :
            owners_apply_mode(a[0], NULL, &st, (unsigned)a[1]);
        if (orc == 0) vfs_dentry_invalidate();
        return orc;
    }
    if (number == __NR_fchown) {
        ret = raw_syscall(number, a[0], a[1], a[2], 0, 0, 0);
        if (ret == -EACCES && fake_ids_capable(0 /* CAP_CHOWN */)) {
            struct stat st;
            if (raw_syscall(__NR_fstat, a[0], (long)&st, 0, 0, 0, 0) == 0 &&
                is_unix98_pty_slave(&st))
                return 0;
        }
        return fake_chown(ret);
    }
    if (number == __NR_fchmod) {
        ret = raw_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
        if (ret == -EACCES || ret == -EPERM) {
            struct stat st;
            if (raw_syscall(__NR_fstat, a[0], (long)&st, 0, 0, 0, 0) == 0 &&
                is_unix98_pty_slave(&st))
                return 0;
        }
        return ret;
    }
    if (number == __NR_ftruncate)
        return raw_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
    if (number == __NR_fstatfs) {
        ret = raw_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
        if (ret == -EACCES && a[1]) {
            int ptn = -1;
            if (raw_syscall(__NR_ioctl, a[0], 0x80045430UL /* TIOCGPTN */,
                            (long)&ptn, 0, 0, 0) == 0 && ptn >= 0)
                return vfs_pty_dev_statfs_fallback(0x01021994ULL /* TMPFS_MAGIC */, (void *)a[1]);
        }
        if (ret == 0 && a[1]) {
            const char *gpath = NULL;
            if (vfs_vfd_is_procfs((int)a[0])) {
                gpath = "/proc";
                if (g_payload_config.mode == CONFIG_MODE_CONTAINER)
                    vfs_fix_statfs_magic(NULL, gpath, (void *)a[1]);
            } else if (vfs_host_fd(b, (int)a[0], b->guest) >= 0) {
                gpath = b->guest;
                if (g_payload_config.mode == CONFIG_MODE_CONTAINER)
                    vfs_fix_statfs_magic(b, gpath, (void *)a[1]);
            }
            vfs_fix_statfs_cap(gpath, (void *)a[1]);
        }
        return ret;
    }
    if (number == __NR_statfs || number == __NR_truncate) {
        if (!a[0]) return -EFAULT;
        if (number == __NR_statfs && vpty_enabled() &&
            ((const char *)a[0])[0] == '/' && vpty_match_path((const char *)a[0]))
            return vpty_path_call(number, (const char *)a[0], a);
        if (number == __NR_statfs && g_payload_config.emulate_selinux_permissive &&
            a[1] && path_under_prefix((const char *)a[0], "/sys/fs/selinux"))
            return vfs_pty_dev_statfs_fallback(0xf97cff8cULL /* SELINUX_MAGIC */, (void *)a[1]);
        ret = vfs_resolve(b, AT_FDCWD, (const char *)a[0], true);
        if (ret < 0) return ret;
        if (number == __NR_statfs && vpty_enabled() && vpty_match_path(b->guest))
            return vpty_path_call(number, b->guest, a);
        if (number == __NR_statfs && g_payload_config.emulate_selinux_permissive &&
            a[1] && path_under_prefix(b->guest, "/sys/fs/selinux"))
            return vfs_pty_dev_statfs_fallback(0xf97cff8cULL /* SELINUX_MAGIC */, (void *)a[1]);
        if (number == __NR_truncate && owners_dac_active() && !dac_skip_path(b, b->guest)) {
            struct stat tst;
            if (host_stat(b->host, true, &tst) == 0) {
                long drc = owners_check_dac(&tst, 2u /* W_OK */);
                if (drc < 0) return drc;
            }
        }
        ret = raw_syscall(number, (long)b->host, a[1], a[2], a[3], a[4], a[5]);
        if (number == __NR_statfs && ret == -EACCES && a[1]) {
            if (!strcmp(b->host, "/dev/pts"))
                return vfs_pty_dev_statfs_fallback(0x1cd1ULL /* DEVPTS_SUPER_MAGIC */, (void *)a[1]);
            if (!strcmp(b->host, "/dev/ptmx"))
                return vfs_pty_dev_statfs_fallback(0x01021994ULL /* TMPFS_MAGIC */, (void *)a[1]);
        }
        if (number == __NR_statfs && ret == 0 && a[1]) {
            if (g_payload_config.mode == CONFIG_MODE_CONTAINER)
                vfs_fix_statfs_magic(b, b->guest, (void *)a[1]);
            vfs_fix_statfs_cap(b->guest, (void *)a[1]);
        }
        return ret;
    }
    if (number == __NR_fchownat || number == __NR_utimensat) {
        long flags = a[number == __NR_fchownat ? 4 : 3];
        long allowed = AT_SYMLINK_NOFOLLOW;
        if (number == __NR_fchownat) allowed |= AT_EMPTY_PATH;
        if (flags & ~allowed) return -EINVAL;
        if (number == __NR_utimensat && !a[1])
            return raw_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
        if (!a[1]) return -EFAULT;
        const char *path = (const char *)a[1];
        if (number == __NR_fchownat && vpty_enabled() &&
            path[0] == '/' && vpty_match_path(path))
            return vpty_path_call(number, path, a);
        if (number == __NR_fchownat && owners_enabled()) {
            struct stat st;
            if (!*path && (flags & AT_EMPTY_PATH)) {
                ret = a[0] == AT_FDCWD ? host_stat(".", true, &st) :
                    raw_syscall(__NR_fstat, a[0], (long)&st, 0, 0, 0, 0);
            } else {
                ret = vfs_resolve(b, (int)a[0], path, !(flags & AT_SYMLINK_NOFOLLOW));
                if (ret == -EXDEV)
                    ret = resolve_detached_dirfd(b, (int)a[0], path, !(flags & AT_SYMLINK_NOFOLLOW), true);
                if (ret < 0) return ret;
                if (vpty_enabled() && vpty_match_path(b->guest))
                    return vpty_path_call(number, b->guest, a);
                ret = host_stat(b->host, !(flags & AT_SYMLINK_NOFOLLOW), &st);
            }
            long orc = ret < 0 ? ret : owners_chown(&st, (int)a[2], (int)a[3]);
            if (orc == 0) vfs_dentry_invalidate();
            return orc;
        }
        if (!*path && number == __NR_fchownat && (flags & AT_EMPTY_PATH))
            ret = raw_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
        else {
            ret = vfs_resolve(b, (int)a[0], path, !(flags & AT_SYMLINK_NOFOLLOW));
            if (ret == -EXDEV)
                ret = resolve_detached_dirfd(b, (int)a[0], path, !(flags & AT_SYMLINK_NOFOLLOW), true);
            if (ret < 0) return ret;
            ret = raw_syscall(number, AT_FDCWD, (long)b->host, a[2], a[3], a[4], a[5]);
            /* HarmonyOS normal_hap SELinux denies utimensat(AT_SYMLINK_NOFOLLOW)
             * on symlinks with -EACCES even inside writable app storage. Since
             * vfs_resolve() already enforced RO/RW mount policy, treat symlink
             * timestamp setattr denial on a writable mount as a benign no-op so
             * tar/cp/rsync archive extraction matches Linux behavior. */
            if (number == __NR_utimensat && (ret == -EACCES || ret == -EPERM) &&
                (flags & AT_SYMLINK_NOFOLLOW)) {
                struct stat lst;
                if (host_stat(b->host, false, &lst) == 0 && (lst.st_mode & S_IFMT) == S_IFLNK)
                    ret = 0;
            }
        }
        return number == __NR_fchownat ? fake_chown(ret) : ret;
    }
    if (number == __NR_mkdirat || number == __NR_unlinkat || number == __NR_symlinkat ||
        number == __NR_linkat || number == __NR_renameat || number == __NR_renameat2)
        return mutate(b, number, a);
    if (number == __NR_fchmodat && owners_enabled()) {
        if (!a[1]) return -EFAULT;
        if (vpty_enabled() && ((const char *)a[1])[0] == '/' &&
            vpty_match_path((const char *)a[1]))
            return vpty_path_call(number, (const char *)a[1], a);
        ret = vfs_resolve(b, (int)a[0], (const char *)a[1], true);
        if (ret == -EXDEV)
            ret = resolve_detached_dirfd(b, (int)a[0], (const char *)a[1], true, true);
        if (ret < 0) return ret;
        if (vpty_enabled() && vpty_match_path(b->guest))
            return vpty_path_call(number, b->guest, a);
        struct stat st;
        ret = host_stat(b->host, true, &st);
        if (ret < 0) return ret;
        if (b->union_layer > 0) {
            ret = owners_may_chmod(&st);
            if (ret < 0) return ret;
            owners_chmod_done(&st, (unsigned)a[2], st.st_mode & 07777);
            vfs_dentry_invalidate();
            return 0;
        }
        long orc = owners_apply_mode(-1, b->host, &st, (unsigned)a[2]);
        if (orc == 0) vfs_dentry_invalidate();
        return orc;
    }
    if (number == __NR_getcwd) {
        ret = vfs_guest_cwd(b);
        if (ret < 0)
            return ret;
        size_t size = strlen(b->cwd) + 1;
        if ((unsigned long)a[1] < size)
            return -ERANGE;
        if (!a[0])
            return -EFAULT;
        memcpy((void *)a[0], b->cwd, size);
        return (long)size;
    }
    if (number == __NR_fchdir) {
        ret = vfs_host_fd(b, (int)a[0], b->guest);
        if (ret == -EXDEV && ns_domain_pivot_old_root_pending()) {
            struct stat st;
            if (raw_syscall(__NR_fstat, a[0], (long)&st, 0, 0, 0, 0) == 0 &&
                (st.st_mode & S_IFMT) == S_IFDIR) {
                if (origin) *origin = (struct vfs_open_origin){0, true};
                return 0;
            }
        }
        if (ret < 0)
            return ret;
        ret = vfs_path_visibility(b, b->guest);
        if (ret < 0) return ret;
        if (ret == FS_HIDDEN) return -EACCES;
        ret = raw_syscall(__NR_fchdir, a[0], 0, 0, 0, 0, 0);
        if (ret >= 0 && origin) *origin = b->anchor;
        return ret;
    }
    if (number == __NR_chdir) {
        ret = vfs_resolve(b, AT_FDCWD, (const char *)a[0], true);
        if (ret < 0)
            return ret;
        if (owners_dac_active() && !dac_skip_path(b, b->guest)) {
            struct stat dst;
            if (host_stat(b->host, true, &dst) == 0) {
                long drc = owners_check_dac(&dst, 1u /* X_OK */);
                if (drc < 0) return drc;
            }
        }
        bool known = origin && (((const char *)a[0])[0] == '/' || b->anchor.known);
        size_t id = 0;
        if (known) {
            ret = binding_table_mount_id(&b->table, b->guest, &id);
            if (ret < 0) return ret;
        }
        ret = raw_syscall(__NR_chdir, (long)b->host, 0, 0, 0, 0, 0);
        if (ret >= 0 && known) *origin = (struct vfs_open_origin){id, true};
        return ret;
    }

    const char *path = (const char *)a[1];
    if (!path)
        return -EFAULT;
    bool follow = true;
    if (number == __NR_mknodat) {
        follow = false;
    } else if (number == __NR_openat) {
        int flags = (int)a[2];
        follow = !(flags & O_NOFOLLOW) && !((flags & O_CREAT) && (flags & O_EXCL));
    } else if (number == __NR_readlinkat) {
        follow = false;
        if (a[3] <= 0)
            return -EINVAL;
    } else if (number == __NR_newfstatat || number == __NR_faccessat2 || number == __NR_statx) {
        long flags = number == __NR_statx ? a[2] : a[3];
        follow = !(flags & AT_SYMLINK_NOFOLLOW);
        if (!path[0] && (flags & AT_EMPTY_PATH)) {
            if (number == __NR_newfstatat) {
                if (flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT))
                    return -EINVAL;
                if (a[0] != AT_FDCWD) {
                    long frc = raw_syscall(__NR_fstat, a[0], a[2], 0, 0, 0, 0);
                    if (frc == -EACCES && a[2])
                        frc = vfs_ptmx_fstat_fallback((int)a[0], (void *)a[2], 0);
                    if (frc == 0 && a[2])
                        vfs_vfd_fix_fstat((int)a[0], (void *)a[2]);
                    return frc;
                }
                return raw_syscall(number, AT_FDCWD, (long)".", a[2],
                                   flags & ~AT_EMPTY_PATH, 0, 0);
            }
            if (number == __NR_statx) {
                long sret = raw_syscall(number, a[0], a[1], flags | AT_SYMLINK_NOFOLLOW,
                                        a[3], a[4], a[5]);
                if (sret == -EACCES && a[0] != AT_FDCWD && a[4])
                    sret = vfs_ptmx_fstat_fallback((int)a[0], (void *)a[4], 1);
                if (sret == 0 && a[4])
                    fix_statx_mnt_id(b, (int)a[0], NULL, (void *)a[4]);
                return sret;
            }
            return raw_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
        }
    }
    if (number == __NR_readlinkat && !path[0])
        return raw_syscall(number, a[0], a[1], a[2], a[3], 0, 0);

    /* Fast path for bare/identity root ("/") with no binds, union, or guards:
     * skip per-component host_lookup walk when guest path == host path. */
    if (!origin && identity_fast_path(b, path) &&
        (number == __NR_newfstatat || number == __NR_statx ||
         number == __NR_faccessat || number == __NR_faccessat2 ||
         number == __NR_readlinkat || number == __NR_openat))
        return raw_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);

    bool observed_open = number == __NR_openat && origin &&
        (path[0] == '/' || b->anchor.known);
    size_t length = strnlen(path, PATH_MAX);
    b->defer_final = number == __NR_openat && follow && !(a[2] & O_PATH) &&
        !owners_has_symlinks() && !owners_dac_active() &&
        length && length < PATH_MAX && path[length - 1] != '/';
    bool deferred = b->defer_final;

    if (vdev_enabled() && path[0] == '/') {
        int vd = vdev_match_path(path);
        if (vd != -1) {
            b->defer_final = false;
            return vdev_path_call(number, a, vd);
        }
    }
    if (vpty_enabled() && path[0] == '/' && vpty_match_path(path)) {
        b->defer_final = false;
        return vpty_path_call(number, path, a);
    }
    if (mounts_enabled() && path[0] == '/') {
        int dev = vfs_loop_device(path);
        if (dev != -1) {
            b->defer_final = false;
            return vfs_loop_path_call(number, a, dev);
        }
    }
    if (net_stack_enabled() && path[0] == '/' &&
        (number == __NR_openat || number == __NR_newfstatat || number == __NR_statx ||
         number == __NR_faccessat || number == __NR_faccessat2)) {
        long nrc = net_stack_proc_call(number, a, path);
        if (nrc != -ENOENT) {
            b->defer_final = false;
            if (number == __NR_openat && nrc >= 0)
                vfs_vfd_record((int)nrc, path);
            return nrc;
        }
    }
    char pidns_proc_buf[256];
    if (ns_pid_active()) {
        const char *cur = NULL;
        if (path[0] == '/' && !strncmp(path, "/proc/", 6) && path[6] >= '1' && path[6] <= '9') {
            cur = path + 6;
        } else if ((int)a[0] != AT_FDCWD && path[0] >= '1' && path[0] <= '9' &&
                   vfs_host_fd(b, (int)a[0], b->proc_guest) == 0 &&
                   !strcmp(b->proc_guest, "/proc")) {
            cur = path;
        }
        if (cur) {
            long vpid = 0;
            while (*cur >= '0' && *cur <= '9') {
                vpid = vpid * 10 + (*cur++ - '0');
                if (vpid > 4194304) break;
            }
            if (*cur == '\0' || *cur == '/') {
                int32_t rp = ns_pid_vpid_to_real((int32_t)vpid);
                if (rp <= 0)
                    return -ENOENT;
                if (rp != (int32_t)vpid || path[0] != '/') {
                    char digits[16];
                    int dc = 0;
                    unsigned int v = (unsigned int)rp;
                    do { digits[dc++] = (char)('0' + (v % 10u)); v /= 10u; } while (v);
                    size_t rest_len = strlen(cur);
                    if (6u + (size_t)dc + rest_len < sizeof(pidns_proc_buf)) {
                        memcpy(pidns_proc_buf, "/proc/", 6);
                        for (int k = 0; k < dc; k++)
                            pidns_proc_buf[6 + k] = digits[dc - 1 - k];
                        memcpy(pidns_proc_buf + 6 + dc, cur, rest_len + 1);
                        path = pidns_proc_buf;
                    }
                }
            }
        }
    }
    if (path[0] == '/' && path[1] == 'p' && !strncmp(path, "/proc/", 6)) {
        if (number == __NR_openat && g_payload_config.enforce_dac && is_proc_mem_path(path))
            return -EPERM;
        long hrc = dac_check_proc_hidepid(path);
        if (hrc < 0) return hrc;
    }
    if (g_payload_config.mode == CONFIG_MODE_CONTAINER &&
        path[0] == '/' && path[1] == 'p' && !strncmp(path, "/proc/", 6) &&
        path[6] >= '1' && path[6] <= '9' &&
        (number == __NR_openat || number == __NR_newfstatat || number == __NR_statx ||
         number == __NR_faccessat || number == __NR_faccessat2)) {
        long prc = vfs_proc_peer_call(b, number, a, path);
        if (prc != -ENOENT) {
            b->defer_final = false;
            if (number == __NR_openat && prc >= 0)
                vfs_vfd_record((int)prc, path);
            return prc;
        }
    }
    if ((number == __NR_faccessat || number == __NR_faccessat2 ||
         number == __NR_newfstatat || number == __NR_statx) &&
        ksu_sucompat_match_path(path) && ksu_sucompat_allowed()) {
        b->defer_final = false;
        return ksu_sucompat_stat_access(b, number, a);
    }
    if ((number == __NR_faccessat || number == __NR_faccessat2 ||
         number == __NR_newfstatat || number == __NR_statx) &&
        path[0] == '/' && !strncmp(path, "/proc/", 6)) {
        long nsrc = ns_domain_proc_stat_access_ns(path, number, a);
        if (nsrc != -ENOENT) {
            b->defer_final = false;
            return nsrc;
        }
    }
    if (g_payload_config.emulate_selinux_permissive && path[0] == '/' &&
        path_under_prefix(path, "/sys/fs/selinux")) {
        long lrc = vfs_lsm_selinuxfs_call(path, number, a);
        if (lrc != -ENOENT) {
            b->defer_final = false;
            return lrc;
        }
    }
    if (number == __NR_readlinkat && path[0] == '/' && !strncmp(path, "/proc/", 6)) {
        long nsrc = ns_domain_proc_readlink_ns(path, (char *)a[2], (size_t)a[3]);
        if (nsrc != -ENOENT) {
            b->defer_final = false;
            return nsrc;
        }
    }
    if (number == __NR_openat && path[0] == '/' && !strncmp(path, "/proc/", 6)) {
        uint8_t nsk = 0;
        if (ns_domain_match_proc_file(path, &nsk)) {
            b->defer_final = false;
            long vfd = ns_domain_proc_open(path, (int)a[2], &nsk);
            if (vfd >= 0)
                vfs_vfd_record_ns((int)vfd, path, nsk);
            return vfd;
        }
    }
    if (number == __NR_openat && !(a[2] & (O_ACCMODE | O_PATH | O_CREAT)) &&
        path[0] == '/' && (path[1] == 'p' || path[1] == 's')) {
        if (g_payload_config.cpu_mask &&
            (!strcmp(path, "/proc/cpuinfo") ||
             !strcmp(path, "/sys/devices/system/cpu/online") ||
             !strcmp(path, "/sys/devices/system/cpu/present") ||
             !strcmp(path, "/sys/devices/system/cpu/possible"))) {
            strcpy(b->guest, path);
            b->defer_final = false;
            long vfd = vfs_proc_cpuinfo(b, (int)a[2]);
            if (vfd >= 0) vfs_vfd_record((int)vfd, b->guest);
            return vfd;
        }
        if (g_payload_config.mem_limit_mb && !strcmp(path, "/proc/meminfo")) {
            strcpy(b->guest, path);
            b->defer_final = false;
            long vfd = vfs_proc_meminfo(b, (int)a[2]);
            if (vfd >= 0) vfs_vfd_record((int)vfd, b->guest);
            return vfd;
        }
    }

    if (number == __NR_newfstatat && !(a[3] & AT_SYMLINK_NOFOLLOW) &&
        (int)a[0] >= 0 && path[0] >= '0' && path[0] <= '9') {
        long tfd = 0;
        int all_dig = 1;
        for (const char *q = path; *q; q++) {
            if (*q < '0' || *q > '9' || tfd > 1000000) { all_dig = 0; break; }
            tfd = tfd * 10 + (*q - '0');
        }
        if (all_dig) {
            char fd_link[48], fd_target[CONFIG_MAX_PATH];
            int pfd = (int)a[0];
            memcpy(fd_link, "/proc/self/fd/", 14);
            char num[16];
            int nn = 0;
            unsigned uv = (unsigned)pfd;
            do { num[nn++] = (char)('0' + (uv % 10u)); uv /= 10u; } while (uv && nn < 15);
            size_t lp = 14;
            while (nn > 0) fd_link[lp++] = num[--nn];
            fd_link[lp] = '\0';
            long lr = raw_syscall(__NR_readlinkat, AT_FDCWD, (long)fd_link,
                                  (long)fd_target, (long)(sizeof(fd_target) - 1), 0, 0);
            if (lr >= 9 && lr < (long)sizeof(fd_target)) {
                fd_target[lr] = '\0';
                if (!strncmp(fd_target, "/proc/", 6) && !strcmp(fd_target + lr - 3, "/fd")) {
                    b->defer_final = false;
                    long frc = raw_syscall(__NR_fstat, tfd, a[2], 0, 0, 0, 0);
                    return (frc == -EBADF) ? -ENOENT : frc;
                }
            }
        }
    }

    ret = vfs_resolve(b, (int)a[0], path, follow);
    b->defer_final = false;
    if (ret == -EXDEV && (int)a[0] >= 0 && path[0] != '/') {
        bool is_mut = path_mutation(number, a);
        int drc = resolve_detached_dirfd(b, (int)a[0], path, follow, is_mut);
        if (drc == 0) {
            ret = 0;
            deferred = false;
            observed_open = false;
        }
    }
    if ((ret == -EXDEV || (ret == -ENOENT && number == __NR_newfstatat && !(a[3] & AT_SYMLINK_NOFOLLOW))) &&
        (int)a[0] >= 0 && path[0] != '/' &&
        (number == __NR_openat || number == __NR_newfstatat || number == __NR_statx ||
         number == __NR_faccessat || number == __NR_faccessat2)) {
        /* Linux semantics:
         * 1. An already-opened /proc dirfd held across chroot() remains valid
         *    for read-only relative lookups (Chromium ProcUtil::HasOpenDirectory).
         * 2. stat(/proc/self/fd/N) resolves to fstat(N) even when N refers to an
         *    unlinked memfd/socket/anon_inode (where vfs_resolve or HongMeng
         *    fstatat returns -ENOENT). */
        int ro_ok = (number != __NR_openat) || !((int)a[2] & (O_ACCMODE | O_CREAT | O_TRUNC));
        int has_dotdot = 0;
        for (const char *p = path; *p; p++) {
            if (p[0] == '.' && p[1] == '.' &&
                (p == path || p[-1] == '/') && (p[2] == '\0' || p[2] == '/')) {
                has_dotdot = 1;
                break;
            }
        }
        if (ro_ok && !has_dotdot) {
            char fd_link[48], fd_target[CONFIG_MAX_PATH];
            int pfd = (int)a[0];
            memcpy(fd_link, "/proc/self/fd/", 14);
            char num[16];
            int nn = 0;
            unsigned uv = (unsigned)pfd;
            do { num[nn++] = (char)('0' + (uv % 10u)); uv /= 10u; } while (uv && nn < 15);
            size_t lp = 14;
            while (nn > 0) fd_link[lp++] = num[--nn];
            fd_link[lp] = '\0';
            long lr = raw_syscall(__NR_readlinkat, AT_FDCWD, (long)fd_link,
                                  (long)fd_target, (long)(sizeof(fd_target) - 1), 0, 0);
            if (lr > 0 && lr < (long)sizeof(fd_target)) {
                fd_target[lr] = '\0';
                int is_proc_fd_dir = (lr >= 3 && !strncmp(fd_target, "/proc/", 6) &&
                                      !strcmp(fd_target + lr - 3, "/fd"));
                if (ret == -ENOENT) {
                    if (is_proc_fd_dir && path[0] >= '0' && path[0] <= '9') {
                        long tfd = 0;
                        int all_dig = 1;
                        for (const char *q = path; *q; q++) {
                            if (*q < '0' || *q > '9' || tfd > 1000000) { all_dig = 0; break; }
                            tfd = tfd * 10 + (*q - '0');
                        }
                        if (all_dig)
                            return raw_syscall(__NR_fstat, tfd, a[2], 0, 0, 0, 0);
                    }
                } else if (!strcmp(fd_target, "/proc") || !strncmp(fd_target, "/proc/", 6)) {
                    if (number == __NR_openat && g_payload_config.enforce_dac) {
                        size_t pl = strlen(path);
                        if (!strcmp(path, "mem") || (pl >= 4 && !strcmp(path + pl - 4, "/mem")))
                            return -EPERM;
                    }
                    long rc = raw_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
                    if (rc == -ENOENT && number == __NR_newfstatat &&
                        !(a[3] & AT_SYMLINK_NOFOLLOW) && is_proc_fd_dir &&
                        path[0] >= '0' && path[0] <= '9') {
                        long tfd = 0;
                        int all_dig = 1;
                        for (const char *q = path; *q; q++) {
                            if (*q < '0' || *q > '9' || tfd > 1000000) { all_dig = 0; break; }
                            tfd = tfd * 10 + (*q - '0');
                        }
                        if (all_dig)
                            rc = raw_syscall(__NR_fstat, tfd, a[2], 0, 0, 0, 0);
                    }
                    if (rc >= 0 && number == __NR_openat && origin)
                        *origin = (struct vfs_open_origin){0, true};
                    return rc;
                }
            }
        }
    }
    if (ret < 0)
        return ret;
    if ((number == __NR_faccessat || number == __NR_faccessat2 ||
         number == __NR_newfstatat || number == __NR_statx) &&
        ksu_sucompat_match_path(b->guest) && ksu_sucompat_allowed()) {
        return ksu_sucompat_stat_access(b, number, a);
    }
    if (b->guest[0] == '/' && b->guest[1] == 'p' && !strncmp(b->guest, "/proc/", 6)) {
        if (number == __NR_openat && g_payload_config.enforce_dac && is_proc_mem_path(b->guest))
            return -EPERM;
        long hrc = dac_check_proc_hidepid(b->guest);
        if (hrc < 0) return hrc;
    }
    if (vdev_enabled()) {
        int vd = vdev_match_path(b->guest);
        if (vd != -1) return vdev_path_call(number, a, vd);
    }
    if (vpty_enabled() && vpty_match_path(b->guest))
        return vpty_path_call(number, b->guest, a);
    if (mounts_enabled()) {
        int device = vfs_loop_device(b->guest);
        if (device != -1) return vfs_loop_path_call(number, a, device);
    }
    if (g_payload_config.mode == CONFIG_MODE_CONTAINER && b->guest[0] == '/' && b->guest[1] == 'p') {
        long mfrc = 0;
        if (vfs_proc_map_files_guard(b, number, a, &mfrc))
            return mfrc;
    }
    if (g_payload_config.emulate_selinux_permissive && b->guest[0] == '/' &&
        path_under_prefix(b->guest, "/sys/fs/selinux")) {
        long lrc = vfs_lsm_selinuxfs_call(b->guest, number, a);
        if (lrc != -ENOENT) return lrc;
    }
    if (number == __NR_openat && b->guest[0] == '/' && !strncmp(b->guest, "/proc/", 6)) {
        if (g_payload_config.emulate_selinux_permissive) {
            long arc = vfs_proc_attr(b, (int)a[2]);
            if (arc != -ENOENT) return arc;
        }
        uint8_t nsk = 0;
        if (ns_domain_match_proc_file(b->guest, &nsk)) {
            long vfd = ns_domain_proc_open(b->guest, (int)a[2], &nsk);
            if (vfd >= 0)
                vfs_vfd_record_ns((int)vfd, b->guest, nsk);
            return vfd;
        }
    }
    if (number == __NR_readlinkat) {
        Comparison cg = compare_paths("/proc", b->guest);
        if (cg == PATH1_IS_PREFIX ||
            (mounts_enabled() && compare_paths("/proc", b->host) == PATH1_IS_PREFIX)) {
            if (cg == PATH1_IS_PREFIX) {
                long nsrc = ns_domain_proc_readlink_ns(b->guest, (char *)a[2], (size_t)a[3]);
                if (nsrc != -ENOENT)
                    return nsrc;
            }
            return vfs_proc_readlink(b, a);
        }
    }
    size_t mount_id = 0;
    if (observed_open) {
        ret = binding_table_mount_id(&b->table, b->guest, &mount_id);
        if (ret < 0) return ret;
    }
    if ((number == __NR_newfstatat || number == __NR_statx || number == __NR_faccessat ||
         number == __NR_faccessat2) && vfs_glue_ancestor(b, b->guest)) {
        struct stat probe;
        if (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->host, (long)&probe,
                        AT_SYMLINK_NOFOLLOW, 0, 0) == -ENOENT)
            strcpy(b->host, b->table.root);
    }
    bool fresh = false;
    if (number == __NR_openat && owners_enabled() && ((a[2] & O_CREAT) || (a[2] & O_TMPFILE) == O_TMPFILE)) {
        struct stat probe;
        fresh = (a[2] & O_EXCL) || (a[2] & O_TMPFILE) == O_TMPFILE || host_stat(b->host, true, &probe) == -ENOENT;
    }
    bool is_vfd = false;
    if (number == __NR_openat && path[0] == '/' && !strncmp(path, "/proc/", 6)) {
        uint8_t nsk = 0;
        if (ns_domain_match_proc_file(path, &nsk)) {
            b->defer_final = false;
            long vfd = ns_domain_proc_open(path, (int)a[2], &nsk);
            if (vfd >= 0)
                vfs_vfd_record_ns((int)vfd, path, nsk);
            return vfd;
        }
    }
    if (number == __NR_openat && !(a[2] & (O_ACCMODE | O_PATH | O_CREAT)) &&
        ((b->guest[0] == '/' && (b->guest[1] == 'p' || b->guest[1] == 's')) ||
         (b->host[0] == '/' && b->host[1] == 'p' && mounts_enabled()))) {
        ret = vfs_proc_cmdline(b, (int)a[2]);
        if (ret == -ENOENT && mounts_enabled())
            ret = vfs_proc_mounts(b, (int)a[2]);
        if (ret == -ENOENT && mounts_enabled())
            ret = vfs_proc_fdinfo(b, (int)a[2]);
        if (ret == -ENOENT && mounts_enabled())
            ret = vfs_proc_filesystems(b, (int)a[2]);
        if (ret == -ENOENT && g_payload_config.mode == CONFIG_MODE_CONTAINER)
            ret = vfs_proc_status(b, (int)a[2]);
        if (ret == -ENOENT && g_payload_config.mode == CONFIG_MODE_CONTAINER)
            ret = vfs_proc_cgroup(b, (int)a[2]);
        if (ret == -ENOENT && g_payload_config.mode == CONFIG_MODE_CONTAINER)
            ret = vfs_proc_environ(b, (int)a[2]);
        if (ret == -ENOENT && g_payload_config.mode == CONFIG_MODE_CONTAINER)
            ret = vfs_proc_attr(b, (int)a[2]);
        if (ret == -ENOENT && (g_payload_config.mode == CONFIG_MODE_CONTAINER || g_payload_config.userspace_exec))
            ret = vfs_proc_maps(b, (int)a[2]);
        if (ret == -ENOENT && (vdev_compat32_active() || g_payload_config.userspace_exec))
            ret = vfs_proc_stat(b, (int)a[2]);
        if (ret == -ENOENT && g_payload_config.cpu_mask)
            ret = vfs_proc_cpuinfo(b, (int)a[2]);
        if (ret == -ENOENT && g_payload_config.mem_limit_mb)
            ret = vfs_proc_meminfo(b, (int)a[2]);
        if (ret == -ENOENT && g_payload_config.mode == CONFIG_MODE_CONTAINER)
            ret = vfs_proc_fallback(b, (int)a[2]);
        if (ret >= 0) {
            vfs_vfd_record((int)ret, b->guest);
            is_vfd = true;
        }
    } else ret = -ENOENT;

    if (ret == -ENOENT && number == __NR_newfstatat && follow && b->final_match) {
        struct { const void *base; size_t length; } local = {&b->final_stat, sizeof(b->final_stat)},
            remote = {(void *)a[2], sizeof(b->final_stat)};
        long pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
        long n = raw_syscall(__NR_process_vm_writev, pid, (long)&local, 1, (long)&remote, 1, 0);
        if (n == (long)sizeof(b->final_stat)) return 0;
        if (n == -EFAULT) return n;
    }
    bool ro_map_candidate = (number == __NR_openat) &&
                            g_payload_config.ro_file_map[0] != '\0' &&
                            !(a[2] & (O_ACCMODE | O_PATH | O_CREAT | O_TRUNC | O_DIRECTORY));
    bool ro_mapped = false;
    if (ret == -ENOENT && ro_map_candidate &&
        ro_file_map_lookup(b->guest, b->host, sizeof(b->host))) {
        ro_mapped = true;
        deferred = false;
    }
    if (ret == -ENOENT && owners_dac_active() && !dac_skip_path(b, b->guest)) {
        if (number == __NR_openat && !(a[2] & O_PATH)) {
            int acc = (int)(a[2] & O_ACCMODE);
            bool want_create = (a[2] & O_CREAT) != 0 || (a[2] & O_TMPFILE) == O_TMPFILE;
            unsigned req = 0;
            if (acc == O_RDONLY || acc == O_RDWR) req |= 4u; /* R_OK */
            if (acc == O_WRONLY || acc == O_RDWR || (a[2] & O_TRUNC)) req |= 2u; /* W_OK */
            struct stat ost;
            bool have_st = false;
            if (b->final_valid && !strcmp(b->final_host, b->host)) {
                ost = b->final_stat;
                have_st = true;
            } else if (host_stat(b->host, follow, &ost) == 0) {
                have_st = true;
            }
            if (have_st) {
                if ((a[2] & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL))
                    return -EEXIST;
                if (req) {
                    long drc = owners_check_dac(&ost, req);
                    if (drc < 0) return drc;
                }
            } else if (want_create) {
                long drc = dac_check_parent(b, b->guest, b->host, 3u /* W_OK|X_OK */, false, NULL);
                if (drc < 0) return drc;
            }
        } else if (number == __NR_mknodat) {
            struct stat mst;
            if (!host_stat(b->host, false, &mst)) {
                long drc = dac_check_parent(b, b->guest, b->host, 1u /* X_OK */, false, NULL);
                if (drc < 0) return drc;
                return -EEXIST;
            }
            long drc = dac_check_parent(b, b->guest, b->host, 3u /* W_OK|X_OK */, false, NULL);
            if (drc < 0) return drc;
        }
    }
    if (ret == -ENOENT && deferred) {
        ret = raw_syscall(number, AT_FDCWD, (long)b->host, a[2] | O_NOFOLLOW, a[3], 0, 0);
        /* On Linux/HongMeng, openat(symlink, O_DIRECTORY | O_NOFOLLOW) returns
         * -ENOTDIR instead of -ELOOP; retry full symlink resolution for both. */
        if (ret != -ELOOP && !(ret == -ENOTDIR && (a[2] & O_DIRECTORY))) {
            if (ret == -ENOTDIR && b->dentry_hit) {
                vfs_dentry_invalidate();
                ret = vfs_resolve(b, (int)a[0], path, follow);
                if (ret < 0) return ret;
                if (observed_open) {
                    ret = binding_table_mount_id(&b->table, b->guest, &mount_id);
                    if (ret < 0) return ret;
                }
                ret = -ENOENT;
                goto fallback_open;
            }
            goto opened;
        }
        ret = vfs_resolve(b, (int)a[0], path, follow);
        if (ret < 0) return ret;
        if (observed_open) {
            ret = binding_table_mount_id(&b->table, b->guest, &mount_id);
            if (ret < 0) return ret;
        }
        if (ro_map_candidate &&
            ro_file_map_lookup(b->guest, b->host, sizeof(b->host)))
            ro_mapped = true;
        ret = -ENOENT;
    }
 fallback_open:
    if (ret == -ENOENT) {
        long arg2 = a[2];
        if ((number == __NR_faccessat || number == __NR_faccessat2) &&
            owners_enabled() && (arg2 & 7L)) {
            struct stat ast;
            int follow_acc = (number == __NR_faccessat2) ? !(a[3] & AT_SYMLINK_NOFOLLOW) : 1;
            long sret = host_stat(b->host, follow_acc, &ast);
            if (sret == -EACCES) {
                long pty_rc = vfs_pty_dev_stat_fallback(number, b->host, a);
                if (pty_rc != -EACCES || !strcmp(b->host, "/dev/ptmx") || !strcmp(b->host, "/dev/pts"))
                    return pty_rc;
            }
            if (sret < 0)
                return sret;
            if (owners_dac_active() && !dac_skip_path(b, b->guest))
                return owners_check_dac(&ast, (unsigned)arg2);
            int use_eff = (number == __NR_faccessat2) && (a[3] & AT_EACCESS);
            return owners_check_access(&ast, (unsigned)arg2, use_eff);
        }
        if ((number == __NR_faccessat || number == __NR_faccessat2) &&
            g_payload_config.isolate && b->union_on && b->union_layer > 0 &&
            (arg2 & 2) && b->uv && b->uv->layer[0] && b->uv->layer[0][0]) {
            long up = raw_syscall(__NR_faccessat, AT_FDCWD, (long)b->uv->layer[0], 2, 0, 0, 0);
            if (up < 0)
                return up;
            arg2 &= ~2L;
        }
        if (number == __NR_openat && !follow && !(a[2] & O_PATH) && owners_has_symlinks()) {
            struct stat vst;
            if (host_stat(b->host, false, &vst) == 0 &&
                (vst.st_mode & S_IFMT) == S_IFREG && owners_is_symlink(&vst))
                return ((a[2] & O_CREAT) && (a[2] & O_EXCL)) ? -EEXIST : -ELOOP;
        }
        if (b->secure_nofollow)
            arg2 |= O_NOFOLLOW;
        ret = raw_syscall(number, AT_FDCWD, (long)b->host, arg2, a[3], a[4], a[5]);
        if (ret == -EACCES &&
            (number == __NR_newfstatat || number == __NR_statx ||
             number == __NR_faccessat || number == __NR_faccessat2)) {
            ret = vfs_pty_dev_stat_fallback(number, b->host, a);
        }
        if (number == __NR_fchmodat && (ret == -EACCES || ret == -EPERM)) {
            struct stat pst;
            if (host_stat(b->host, true, &pst) == 0 && is_unix98_pty_slave(&pst))
                ret = 0;
        }
        if (ret == -ENOENT && follow &&
            (number == __NR_newfstatat || number == __NR_statx) &&
            strncmp(b->guest, "/proc/", 6) == 0) {
            ret = vfs_proc_fd_stat_fallback(number, b->host, a);
        }
        if (number == __NR_statx && ret == 0 && a[4])
            fix_statx_mnt_id(b, -1, b->guest, (void *)a[4]);
        if (ret < 0 && b->dentry_hit && (ret == -ENOENT || ret == -ENOTDIR || ret == -ELOOP))
            vfs_dentry_invalidate();
        if (number == __NR_readlinkat && ret == -EINVAL && owners_has_symlinks())
            ret = vfs_host_readlink(b, b->host, (char *)a[2], (size_t)a[3]);
    }
 opened:
    if (number == __NR_openat && ret == -EACCES &&
        platform_has_cap(PLAT_CAP_SANDBOX_BLOCKED_EXT)) {
        long mret = vfs_reopen_memfd_fallback(b->guest, a[2]);
        if (mret != -ENOENT)
            ret = mret;
    }
    if (number == __NR_openat && ret >= 0 && ro_map_candidate && !ro_mapped &&
        g_payload_config.ro_exec_policy > 0) {
        size_t glen = strlen(b->guest);
        if (glen > 3 && b->guest[glen - 3] == '.' &&
            b->guest[glen - 2] == 's' && b->guest[glen - 1] == 'o') {
            int mkind = 0;
            if (ro_file_map_lookup_by_fd((int)ret, b->guest, b->proc_host,
                                         sizeof(b->proc_host), &mkind)) {
                long sfd = raw_syscall(__NR_openat, AT_FDCWD, (long)b->proc_host,
                                       a[2] & ~O_NOFOLLOW, 0, 0, 0);
                if (sfd >= 0) {
                    raw_syscall(__NR_close, ret, 0, 0, 0, 0, 0);
                    ret = sfd;
                    ro_mapped = true;
                }
            }
        }
    }
    if (number == __NR_openat && ret >= 0) {
        if (ro_mapped)
            vfs_vfd_record((int)ret, b->guest);
        else if (!is_vfd)
            vfs_vfd_close((int)ret);
    }
    if (ret >= 0 && b->union_on && b->mutation)
        vfs_upper_note_mutation();
    if (ret >= 0 && observed_open)
        *origin = (struct vfs_open_origin){mount_id, true};
    if (ret >= 0 && fresh) {
        struct stat st;
        if (!raw_syscall(__NR_fstat, ret, (long)&st, 0, 0, 0, 0))
            owners_created(&st);
    }
    if (number == __NR_openat && ret >= 0 && !strcmp(b->host, "/dev/ptmx")) {
        int ptn = -1;
        if (raw_syscall(__NR_ioctl, ret, 0x80045430UL /* TIOCGPTN */,
                        (long)&ptn, 0, 0, 0) == 0 && ptn >= 0) {
            vfs_pty_on_ptmx_open((int)ret, ptn);
            if (owners_enabled()) {
                char spath[32], digs[12];
                int dn = 0;
                unsigned uv = (unsigned)ptn;
                do { digs[dn++] = (char)('0' + (uv % 10u)); uv /= 10u; } while (uv && dn < 12);
                memcpy(spath, "/dev/pts/", 9);
                size_t pos = 9;
                while (dn > 0) spath[pos++] = digs[--dn];
                spath[pos] = '\0';
                struct stat pst;
                if (host_stat(spath, false, &pst) == 0)
                    owners_created(&pst);
            }
        }
    } else if (number == __NR_openat && ret >= 0 && !strncmp(b->host, "/dev/pts/", 9)) {
        vfs_pty_on_pts_open((int)ret, (int)a[2]);
    }
    if (!ret && number == __NR_mknodat)
        owners_new_name(b);
    return ret;
}
