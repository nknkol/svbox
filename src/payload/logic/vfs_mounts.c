/* SPDX-License-Identifier: MIT */
/* PRoot path backend, mounts: the R4 mount table (mount, umount2), tmpfs,
 * R6 overlay and emulated loop devices, /proc/filesystems. */
#include "vfs_bridge_internal.h"
#include "ns_domain.h"
#include "fd_runtime.h"

/* ---- R4: mount, umount2 and the /proc mount tables (docs/OCI.md) ----
 * A mount changes the shared table every process of the container reads
 * into its binding table; nothing is mounted in the kernel. */
#define MS_RDONLY_ 1ul
#define MS_NOSUID_ 2ul
#define MS_NODEV_ 4ul
#define MS_NOEXEC_ 8ul
#define MS_REMOUNT_ 32ul
#define MS_BIND_ 4096ul
#define MS_MOVE_ 8192ul
#define MS_REC_ 16384ul
#define MS_PROPAGATION_ ((1ul << 17) | (1ul << 18) | (1ul << 19) | (1ul << 20))
#define MS_MGC_MSK_ 0xffff0000ul
#define MS_MGC_VAL_ 0xc0ed0000ul

/* Filesystems shown from the host's own directory. */
static const struct { const char *type, *host; } host_filesystems[] = {
    {"proc", "/proc"}, {"sysfs", "/sys"}, {"devpts", "/dev/pts"}, {"devtmpfs", "/dev"},
    {"mqueue", "/dev/mqueue"}, {"cgroup", "/sys/fs/cgroup"}, {"cgroup2", "/sys/fs/cgroup"},
    {"securityfs", "/sys/kernel/security"}, {"debugfs", "/sys/kernel/debug"},
    {"tracefs", "/sys/kernel/tracing"}, {"pstore", "/sys/fs/pstore"}, {"bpf", "/sys/fs/bpf"},
    {"configfs", "/sys/kernel/config"}, {"fusectl", "/sys/fs/fuse/connections"},
    {"hugetlbfs", "/dev/hugepages"},
};

static bool guest_string(const char *s, size_t max)
{
    return s && strnlen(s, max) < max;
}

/* The mount id of a resolved guest path, and its access in the guarded
 * policy ('w' without one). */
static uint32_t mount_access_of(Bridge *b, const char *guest)
{
    size_t id;
    if (!g_payload_config.mount_access_observe[0] || g_payload_config.guard < GUARD_PATHS ||
        binding_table_mount_id(&b->table, guest, &id) < 0)
        return 'w';
    if (id <= (size_t)g_payload_config.bind_count) {
        char c = g_payload_config.mount_access_observe[id];
        return c == 'r' || c == 'd' ? (uint32_t)c : 'w';
    }
    size_t slot = id - 1 - (size_t)g_payload_config.bind_count;
    return slot < (size_t)b->mount_count && b->mounts[slot].access ? b->mounts[slot].access : 'd';
}

static uint32_t cap_access(uint32_t access, unsigned long flags)
{
    return (flags & MS_RDONLY_) && access == 'w' ? 'r' : access;
}

/* Reap orphaned private-namespace tmpfs-ns-<pid>-* scratch dirs and
 * .pid_ids/<pid> files whose owner process (and process group, for tmpfs)
 * has exited. Never touches shared-table tmpfs-<pid>-* dirs. Rate-limited. */
static void reap_dead_scratch(const char *base, long self_pid)
{
    if (g_payload_config.isolate)
        return;
    long dfd = raw_syscall(__NR_openat, AT_FDCWD, (long)base,
                           O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0, 0, 0);
    if (dfd >= 0) {
        char buf[2048];
        size_t blen = strlen(base);
        int reaped = 0;
        for (;;) {
            long n = raw_syscall(__NR_getdents64, dfd, (long)buf, sizeof(buf), 0, 0, 0);
            if (n <= 0)
                break;
            for (long off = 0; off < n && reaped < 32;) {
                uint16_t reclen;
                memcpy(&reclen, buf + off + 16, 2);
                if (reclen < 19 || off + reclen > n)
                    break;
                const char *name = buf + off + 19;
                off += reclen;
                if (strncmp(name, "tmpfs-ns-", 9) != 0)
                    continue;
                const char *p = name + 9;
                if (*p < '1' || *p > '9')
                    continue;
                long opid = 0;
                while (*p >= '0' && *p <= '9') {
                    opid = opid * 10 + (*p++ - '0');
                    if (opid > 4194304) break;
                }
                if (*p != '-' || opid <= 1 || opid == self_pid)
                    continue;
                if (raw_syscall(__NR_kill, opid, 0, 0, 0, 0, 0) != -ESRCH)
                    continue;
                if (raw_syscall(__NR_kill, -opid, 0, 0, 0, 0, 0) != -ESRCH)
                    continue;
                size_t nlen = strlen(name);
                if (blen + 1 + nlen >= CONFIG_MAX_PATH)
                    continue;
                char full[CONFIG_MAX_PATH];
                memcpy(full, base, blen);
                full[blen] = '/';
                memcpy(full + blen + 1, name, nlen + 1);
                if (mounts_host_is_mounted(full))
                    continue;
                mounts_rm_rf_scratch(full);
                reaped++;
            }
            if (reaped >= 32)
                break;
        }
        raw_syscall(__NR_close, dfd, 0, 0, 0, 0, 0);
    }
    /* Also prune dead .pid_ids/<pid> files so the scratch directory stays lean. */
    size_t blen = strlen(base);
    if (blen + 12 < CONFIG_MAX_PATH) {
        char pdir[CONFIG_MAX_PATH];
        memcpy(pdir, base, blen);
        memcpy(pdir + blen, "/.pid_ids", 10);
        long pfd = raw_syscall(__NR_openat, AT_FDCWD, (long)pdir,
                               O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0, 0, 0);
        if (pfd >= 0) {
            char buf[2048];
            int pruned = 0;
            for (;;) {
                long n = raw_syscall(__NR_getdents64, pfd, (long)buf, sizeof(buf), 0, 0, 0);
                if (n <= 0)
                    break;
                for (long off = 0; off < n && pruned < 64;) {
                    uint16_t reclen;
                    memcpy(&reclen, buf + off + 16, 2);
                    if (reclen < 19 || off + reclen > n)
                        break;
                    const char *name = buf + off + 19;
                    off += reclen;
                    if (name[0] < '1' || name[0] > '9')
                        continue;
                    const char *p = name;
                    long opid = 0;
                    while (*p >= '0' && *p <= '9') {
                        opid = opid * 10 + (*p++ - '0');
                        if (opid > 4194304) break;
                    }
                    if (*p != '\0' || opid <= 1 || opid == self_pid)
                        continue;
                    if (raw_syscall(__NR_kill, opid, 0, 0, 0, 0, 0) != -ESRCH)
                        continue;
                    raw_syscall(__NR_unlinkat, pfd, (long)name, 0, 0, 0, 0);
                    pruned++;
                }
                if (pruned >= 64)
                    break;
            }
            raw_syscall(__NR_close, pfd, 0, 0, 0, 0, 0);
        }
    }
}

/* A directory of its own under the mount scratch (never reused, so a
 * remount cannot show an old tmpfs). */
static long scratch_dir(Bridge *b, char *host, unsigned mode)
{
    const char *base = g_payload_config.mount_scratch;
    if (!base[0])
        return -EPERM;
    static unsigned long serial;
    long pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    if ((__atomic_load_n(&serial, __ATOMIC_RELAXED) & 31ul) == 0ul)
        reap_dead_scratch(base, pid);
    int priv_ns = (g_payload_config.ns.active_mask & SV_CLONE_NEWNS) != 0;
    for (int attempt = 0; attempt < 64; attempt++) {
        unsigned long n = __atomic_add_fetch(&serial, 1, __ATOMIC_RELAXED);
        char name[48];
        strcpy(name, priv_ns ? "/tmpfs-ns-" : "/tmpfs-");
        size_t at = strlen(name);
        char digits[24];
        int count = 0;
        unsigned long v = (unsigned long)pid;
        do { digits[count++] = '0' + v % 10; v /= 10; } while (v);
        while (count) name[at++] = digits[--count];
        name[at++] = '-';
        v = n;
        do { digits[count++] = '0' + v % 10; v /= 10; } while (v);
        while (count) name[at++] = digits[--count];
        name[at] = 0;
        if (strlen(base) + at >= CONFIG_MAX_PATH)
            return -ENAMETOOLONG;
        strcpy(host, base);
        strcat(host, name);
        long rc = raw_syscall(__NR_mkdirat, AT_FDCWD, (long)host, 0700, 0, 0, 0);
        if (rc == -EEXIST)
            continue;
        if (rc < 0)
            return rc;
        raw_syscall(__NR_fchmodat, AT_FDCWD, (long)host, (mode & 07777) | 0700, 0, 0, 0);
        if (owners_enabled()) {
            struct stat st;
            if (!raw_syscall(__NR_newfstatat, AT_FDCWD, (long)host, (long)&st, 0, 0, 0))
                owners_chmod_done(&st, mode, (mode & 07777) | 0700);
        }
        (void)b;
        return 0;
    }
    return -EEXIST;
}

/* "mode=1777,uid=0,size=64m": the options a tmpfs keeps. */
static void tmpfs_options(const char *data, unsigned *mode, long *uid, long *gid)
{
    for (const char *p = data; p && *p;) {
        const char *end = strchr(p, ',');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        long value = 0;
        int base = !strncmp(p, "mode=", 5) ? 8 : 10;
        const char *v = !strncmp(p, "mode=", 5) ? p + 5 : !strncmp(p, "uid=", 4) ? p + 4 :
            !strncmp(p, "gid=", 4) ? p + 4 : NULL;
        if (v) {
            for (; v < p + len && *v >= '0' && *v <= (base == 8 ? '7' : '9'); v++)
                value = value * base + (*v - '0');
            if (p[0] == 'm') *mode = (unsigned)value & 07777;
            else if (p[0] == 'u') *uid = value;
            else *gid = value;
        }
        p = end ? end + 1 : NULL;
    }
}

/* ---- R6 loop devices (container_state.h): /dev/loop-control and
 * /dev/loop0..7 are the payload's own. Opening one gives a memfd named
 * after it ("elf-loop3"), so the ioctls tell the device from the FD's own
 * link, through fork and dup alike; stat shows the block or character
 * device. A loop mount of an erofs image is a read-only merged view whose
 * only lower is a cache of the image (lazy_layer.h). */
#define LOOP_CONTROL (-2)
#define LO_FLAGS_READ_ONLY_ 1u
#define LO_FLAGS_AUTOCLEAR_ 4u
#define LO_FLAGS_SETTABLE_ (4u | 8u | 16u) /* AUTOCLEAR, PARTSCAN, DIRECT_IO */
#define EROFS_MAGIC_ 0xE0F5E1E2u

/* LOOP_CONTROL, a loop number, or -1 for any other guest path. */
int vfs_loop_device(const char *guest)
{
    if (strncmp(guest, "/dev/loop", 9)) return -1;
    const char *p = guest + 9;
    if (!strcmp(p, "-control")) return LOOP_CONTROL;
    if (p[0] >= '0' && p[0] < '0' + MOUNT_LOOPS && !p[1]) return p[0] - '0';
    return -1;
}

/* The device a FD of loop_open is, as vfs_loop_device; -1 for another FD. */
static int loop_fd(int fd)
{
    char link[32] = "/proc/self/fd/", target[64], digits[12];
    unsigned v = (unsigned)fd;
    size_t at = strlen(link);
    int nd = 0;
    if (fd < 0) return -1;
    do { digits[nd++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (nd) link[at++] = digits[--nd];
    link[at] = 0;
    long n = raw_syscall(__NR_readlinkat, AT_FDCWD, (long)link, (long)target, sizeof(target) - 1, 0, 0);
    if (n < 0) return -1;
    target[n] = 0;
    static const char prefix[] = "/memfd:elf-loop";
    if (strncmp(target, prefix, sizeof(prefix) - 1)) return -1;
    const char *p = target + sizeof(prefix) - 1;
    if (!strncmp(p, "-control", 8) && (p[8] == 0 || p[8] == ' ')) return LOOP_CONTROL;
    if (p[0] >= '0' && p[0] < '0' + MOUNT_LOOPS && (p[1] == 0 || p[1] == ' ')) return p[0] - '0';
    return -1;
}

/* ioctl and stat buffers of the guest: copied directly, as the stat
 * post-processing does (process_vm_* is refused with --isolate). */
static long guest_copy_out(void *to, const void *from, size_t n)
{
    if (!to) return -EFAULT;
    memcpy(to, from, n);
    return 0;
}

static long guest_copy_in(void *to, const void *from, size_t n)
{
    if (!from) return -EFAULT;
    memcpy(to, from, n);
    return 0;
}

/* A path call on a loop device of the guest. */
long vfs_loop_path_call(long number, long a[6], int device)
{
    unsigned mode = device == LOOP_CONTROL ? 0020660 : 0060660;
    unsigned major = device == LOOP_CONTROL ? 10 : 7, minor = device == LOOP_CONTROL ? 237 : (unsigned)device;
    switch (number) {
    case __NR_openat: {
        if ((a[2] & O_CREAT) && (a[2] & O_EXCL)) return -EEXIST;
        if (a[2] & O_DIRECTORY) return -ENOTDIR;
        char name[24] = "elf-loop";
        if (device == LOOP_CONTROL) strcat(name, "-control");
        else { name[8] = (char)('0' + device); name[9] = 0; }
        return raw_syscall(__NR_memfd_create, (long)name, (a[2] & O_CLOEXEC) ? 1 /* MFD_CLOEXEC */ : 0,
                           0, 0, 0, 0);
    }
    case __NR_newfstatat: {
        struct stat st;
        memset(&st, 0, sizeof(st));
        st.st_mode = mode;
        st.st_nlink = 1;
        st.st_rdev = (major << 8) | minor;
        st.st_blksize = 4096;
        return guest_copy_out((void *)a[2], &st, sizeof(st));
    }
    case __NR_statx: {
        unsigned char sx[256];
        memset(sx, 0, sizeof(sx));
        uint32_t mask = 0x7ff, blksize = 4096, nlink = 1;  /* STATX_BASIC_STATS */
        uint16_t m = (uint16_t)mode;
        memcpy(sx, &mask, 4);
        memcpy(sx + 4, &blksize, 4);
        memcpy(sx + 16, &nlink, 4);
        memcpy(sx + 28, &m, 2);
        memcpy(sx + 128, &major, 4);
        memcpy(sx + 132, &minor, 4);
        return guest_copy_out((void *)a[4], sx, sizeof(sx));
    }
    case __NR_faccessat: case __NR_faccessat2:
        return 0;
    case __NR_readlinkat:
        return -EINVAL;
    case __NR_mknodat:
        return -EEXIST;
    default:
        return -EPERM;
    }
}

/* Whether a live mount shows loop device n (its source is /dev/loopN). */
static bool loop_mounted(int n)
{
    struct mount_entry *mounts = (struct mount_entry *)vfs_scratch_alloc(sizeof(struct mount_entry) * CONFIG_MAX_MOUNTS);
    if ((unsigned long)mounts >= (unsigned long)-4095) return true; /* (keep it bound) */
    int count = mounts_snapshot(mounts, CONFIG_MAX_MOUNTS);
    char name[16] = "/dev/loop";
    name[9] = (char)('0' + n);
    name[10] = 0;
    bool found = false;
    for (int i = 0; i < count && !found; i++)
        found = mounts[i].guest[0] && !strcmp(mounts[i].source, name);
    vfs_scratch_free(mounts, sizeof(struct mount_entry) * CONFIG_MAX_MOUNTS);
    return found;
}

/* struct loop_info64: offset 24, sizelimit 32, number 40, flags 52,
 * file name 56 (64 bytes); 232 bytes. */
static void loop_info_out(unsigned char *info, int n, const struct mount_loop *l)
{
    memset(info, 0, 232);
    memcpy(info + 8, &l->ino, 8);
    memcpy(info + 16, &l->dev, 8);
    memcpy(info + 24, &l->offset, 8);
    memcpy(info + 32, &l->sizelimit, 8);
    uint32_t number = (uint32_t)n;
    memcpy(info + 40, &number, 4);
    memcpy(info + 52, &l->flags, 4);
    memcpy(info + 56, l->name, 63);
}

static long loop_set_status(int n, const unsigned char *info)
{
    struct mount_loop l;
    long rc = mounts_loop_get(n, &l);
    if (rc < 0) return rc;
    uint32_t flags;
    memcpy(&l.offset, info + 24, 8);
    memcpy(&l.sizelimit, info + 32, 8);
    memcpy(&flags, info + 52, 4);
    l.flags = (l.flags & ~LO_FLAGS_SETTABLE_) | (flags & LO_FLAGS_SETTABLE_);
    memcpy(l.name, info + 56, 63);
    l.name[63] = 0;
    return mounts_loop_status(n, &l);
}

static long loop_set_fd(int n, int file)
{
    struct mount_loop l;
    memset(&l, 0, sizeof(l));
    struct stat st;
    long rc = raw_syscall(__NR_fstat, file, (long)&st, 0, 0, 0, 0);
    if (rc < 0) return -EBADF;
    if ((st.st_mode & S_IFMT) != S_IFREG) return -EINVAL;
    char link[32] = "/proc/self/fd/", digits[12], host[PATH_MAX];
    unsigned v = (unsigned)file;
    size_t at = strlen(link);
    int nd = 0;
    do { digits[nd++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (nd) link[at++] = digits[--nd];
    link[at] = 0;
    long len = raw_syscall(__NR_readlinkat, AT_FDCWD, (long)link, (long)host, sizeof(host) - 1, 0, 0);
    if (len < 0) return len;
    if (len >= CONFIG_MAX_PATH || host[0] != '/') return -ENAMETOOLONG;
    host[len] = 0;
    strcpy(l.file, host);
    l.dev = st.st_dev;
    l.ino = st.st_ino;
    l.size = (uint64_t)st.st_size;
    long fl = raw_syscall(__NR_fcntl, file, 3 /* F_GETFL */, 0, 0, 0, 0);
    if (fl >= 0 && (fl & O_ACCMODE) == O_RDONLY) l.flags |= LO_FLAGS_READ_ONLY_;
    return mounts_loop_bind(n, &l);
}

int vfs_loop_ioctl(long fd, unsigned long cmd, long arg, long *result)
{
    bool loop_cmd = (cmd & 0xff00) == 0x4c00;
    bool block_cmd = cmd == 0x80081272 /* BLKGETSIZE64 */ || cmd == 0x1260 /* BLKGETSIZE */ ||
        cmd == 0x1268 /* BLKSSZGET */ || cmd == 0x125e /* BLKROGET */ || cmd == 0x1261 /* BLKFLSBUF */;
    if (!loop_cmd && !block_cmd) return 0;
    int device = loop_fd((int)fd);
    if (device == -1) return 0;
    long rc = -ENOTTY;
    struct mount_loop l;
    if (device == LOOP_CONTROL) {
        if (cmd == 0x4c82) rc = mounts_loop_free();              /* LOOP_CTL_GET_FREE */
        else if (cmd == 0x4c80) rc = arg >= 0 && arg < MOUNT_LOOPS ? -EEXIST : -ENOSPC; /* ADD */
        else if (cmd == 0x4c81) rc = mounts_loop_get((int)arg, &l) == 0 ? -EBUSY : -EPERM; /* REMOVE */
        *result = rc;
        return 1;
    }
    unsigned char info[232];
    switch (cmd) {
    case 0x4c00: /* LOOP_SET_FD */
        rc = loop_set_fd(device, (int)arg);
        break;
    case 0x4c0a: { /* LOOP_CONFIGURE: fd, block_size, loop_info64, reserved */
        unsigned char config[8 + 232];
        rc = guest_copy_in(config, (void *)arg, sizeof(config));
        if (rc < 0) break;
        uint32_t file;
        memcpy(&file, config, 4);
        rc = loop_set_fd(device, (int)file);
        if (rc == 0) rc = loop_set_status(device, config + 8);
        if (rc < 0 && rc != -EBUSY) mounts_loop_bind(device, NULL);
        break;
    }
    case 0x4c01: /* LOOP_CLR_FD: while mounted, at the umount */
        rc = mounts_loop_get(device, &l);
        if (rc < 0) break;
        if (loop_mounted(device)) {
            l.flags |= LO_FLAGS_AUTOCLEAR_;
            rc = mounts_loop_status(device, &l);
        } else {
            rc = mounts_loop_bind(device, NULL);
        }
        break;
    case 0x4c04: /* LOOP_SET_STATUS64 */
        rc = guest_copy_in(info, (void *)arg, sizeof(info));
        if (rc == 0) rc = loop_set_status(device, info);
        break;
    case 0x4c05: /* LOOP_GET_STATUS64 */
        rc = mounts_loop_get(device, &l);
        if (rc == 0) {
            loop_info_out(info, device, &l);
            rc = guest_copy_out((void *)arg, info, sizeof(info));
        }
        break;
    case 0x4c02: case 0x4c03: /* the old loop_info: unbound tells ENXIO */
        rc = mounts_loop_get(device, &l);
        if (rc == 0) rc = -EINVAL;
        break;
    case 0x4c07: case 0x4c08: case 0x4c09: /* SET_CAPACITY, DIRECT_IO, BLOCK_SIZE */
        rc = mounts_loop_get(device, &l);
        break;
    case 0x80081272: case 0x1260: { /* BLKGETSIZE64, BLKGETSIZE */
        rc = mounts_loop_get(device, &l);
        uint64_t size = rc < 0 ? 0 : l.size > l.offset ? l.size - l.offset : 0;
        if (l.sizelimit && size > l.sizelimit) size = l.sizelimit;
        if (cmd == 0x1260) size >>= 9;
        rc = guest_copy_out((void *)arg, &size, 8);
        break;
    }
    case 0x1268: { /* BLKSSZGET */
        int sector = 512;
        rc = guest_copy_out((void *)arg, &sector, 4);
        break;
    }
    case 0x125e: { /* BLKROGET */
        int ro = mounts_loop_get(device, &l) == 0 && (l.flags & LO_FLAGS_READ_ONLY_);
        rc = guest_copy_out((void *)arg, &ro, 4);
        break;
    }
    case 0x1261: /* BLKFLSBUF */
        rc = 0;
        break;
    }
    *result = rc;
    return 1;
}

/* Whether host is an erofs image the payload can expand (an image of an
 * uncompressed layout is checked as it is expanded). */
static long erofs_image(const char *host)
{
    long fd = raw_syscall(__NR_openat, AT_FDCWD, (long)host, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return fd;
    uint32_t magic = 0;
    long n = raw_syscall(__NR_pread64, fd, (long)&magic, 4, 1024, 0, 0);
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    return n == 4 && magic == EROFS_MAGIC_ ? 0 : -EINVAL;
}

/* Filesystems a block device could hold: a loop mount of another type is
 * "wrong fs type" (busybox tries the next one) rather than ENODEV. */
static bool block_filesystem(const char *type)
{
    static const char *const types[] = {"ext2", "ext3", "ext4", "vfat", "msdos", "exfat", "squashfs",
                                        "iso9660", "udf", "xfs", "btrfs", "f2fs", "ntfs", "ntfs3",
                                        "cramfs", "romfs", "minix", "hfsplus", "jfs", "reiserfs"};
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++)
        if (!strcmp(type, types[i])) return true;
    return false;
}

/* mount of a loop device or (erofs, as Linux 6.12 can) of an image file. 1
 * with *result when the source is one; 0: not a loop mount. */
static int loop_mount(Bridge *b, const char *guest, const char *source, const char *type,
                      unsigned long flags, unsigned long per_mount, struct mount_entry *e, long *result)
{
    if (!source || !*source) return 0;
    long ret = vfs_resolve(b, AT_FDCWD, source, true);
    if (ret < 0) return 0;
    int device = vfs_loop_device(b->guest);
    char image[CONFIG_MAX_PATH], label[64];
    struct mount_loop l;
    if (device >= 0) {
        if (mounts_loop_get(device, &l) < 0) { *result = -ENXIO; return 1; }
        if (l.offset) { *result = -EINVAL; return 1; } /* (an image at offset 0 only) */
        strcpy(image, l.file);
        strcpy(label, "/dev/loop0");
        label[9] = (char)('0' + device);
    } else {
        struct stat st;
        if (device == LOOP_CONTROL || strcmp(type, "erofs") ||
            raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->host, (long)&st, 0, 0, 0) < 0 ||
            (st.st_mode & S_IFMT) != S_IFREG)
            return 0;
        if (strlen(b->host) >= CONFIG_MAX_PATH) { *result = -ENAMETOOLONG; return 1; }
        strcpy(image, b->host);
        memset(label, 0, sizeof(label));
        strncpy(label, b->guest, sizeof(label) - 1);
    }
    if (strcmp(type, "erofs")) {
        *result = block_filesystem(type) ? -EINVAL : -ENODEV;
        return 1;
    }
    if ((ret = erofs_image(image)) < 0) { *result = ret; return 1; }
    char cache[1][CONFIG_MAX_PATH];
    memset(e, 0, sizeof(*e)); /* (resolution may use the same scratch) */
    if ((ret = scratch_dir(b, e->host, 0755)) < 0 || (ret = scratch_dir(b, cache[0], 0755)) < 0) {
        *result = ret;
        return 1;
    }
    strcpy(e->guest, guest);
    strcpy(e->fstype, "erofs");
    memcpy(e->source, label, sizeof(e->source));
    e->flags = (uint32_t)(per_mount | MS_RDONLY_);
    e->access = cap_access(mount_access_of(b, guest) == 'd' ? 'd' : 'w', flags | MS_RDONLY_);
    *result = mounts_add_overlay(e, (const char (*)[CONFIG_MAX_PATH])cache, 1, image);
    return 1;
}

/* After the umount of a loop mount: an auto-clearing device it was the
 * last mount of is freed. */
static void loop_unmounted(const char *source)
{
    int device = vfs_loop_device(source);
    struct mount_loop l;
    if (device < 0 || mounts_loop_get(device, &l) < 0 || !(l.flags & LO_FLAGS_AUTOCLEAR_) ||
        loop_mounted(device))
        return;
    mounts_loop_bind(device, NULL);
}

/* R6: mount -t overlay -o lowerdir=A[:B...],upperdir=U,workdir=W: a merged
 * view (union_view.h) at the target. Without upperdir it is read-only (the
 * topmost lowerdir stands in as the upper; the guarded build refuses
 * writes). workdir is accepted and not used. */
static long overlay_mount(Bridge *b, const char *guest, const char *source, const char *data,
                          unsigned long flags, unsigned long per_mount, struct mount_entry *e)
{
    char lowers[CONFIG_MAX_LOWERS + 1][CONFIG_MAX_PATH];
    char upper[CONFIG_MAX_PATH] = "";
    char option[PATH_MAX];
    int count = 0;
    const char *p = data ? data : "";
    while (*p) {
        size_t n = 0;
        while (p[n] && p[n] != ',') n++;
        if (n >= sizeof(option)) return -EINVAL;
        memcpy(option, p, n);
        option[n] = 0;
        p += n + (p[n] == ',');
        bool lower = !strncmp(option, "lowerdir=", 9), up = !strncmp(option, "upperdir=", 9);
        if (!lower && !up) continue; /* workdir, index, redirect_dir... */
        char *value = option + 9;
        while (*value) {
            char *end = value;
            while (*end && (!lower || *end != ':')) end++;
            char saved = *end;
            *end = 0;
            if (lower && count > CONFIG_MAX_LOWERS) return -EINVAL;
            /* An upperdir in the root's lower layer is copied up first. */
            b->union_op = up ? UOP_COPY : UOP_READ;
            long ret = vfs_resolve(b, AT_FDCWD, value, true);
            b->union_op = UOP_READ;
            if (ret < 0) return ret;
            struct stat st;
            ret = raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->host, (long)&st, 0, 0, 0);
            if (ret < 0) return ret;
            if ((st.st_mode & S_IFMT) != S_IFDIR) return -ENOTDIR;
            if (strlen(b->host) >= CONFIG_MAX_PATH) return -ENAMETOOLONG;
            if (!up && b->union_on && b->root_union && b->view_count > 0 &&
                b->final_view == &b->views[0] && b->guest[0] == '/') {
                const char *sub = !strcmp(b->guest, "/") ? "" : b->guest;
                size_t sublen = strlen(sub);
                int added = 0;
                for (int k = 0; k < b->views[0].count && count <= CONFIG_MAX_LOWERS; k++) {
                    const char *lh = b->views[0].layer[k];
                    size_t ll = strlen(lh);
                    while (ll > 1 && lh[ll - 1] == '/') ll--;
                    if (ll + sublen < CONFIG_MAX_PATH) {
                        char cand[CONFIG_MAX_PATH];
                        memcpy(cand, lh, ll);
                        memcpy(cand + ll, sub, sublen + 1);
                        struct stat dst;
                        if (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)cand, (long)&dst, 0, 0, 0) == 0 &&
                            (dst.st_mode & S_IFMT) == S_IFDIR) {
                            strcpy(lowers[count++], cand);
                            added++;
                        }
                    }
                }
                if (!added)
                    strcpy(lowers[count++], b->host);
            } else {
                strcpy(up ? upper : lowers[count++], b->host);
            }
            *end = saved;
            value = *end ? end + 1 : end;
            if (up) break;
        }
    }
    if (!count) return -EINVAL;
    memset(e, 0, sizeof(*e));
    int first = 0;
    if (!upper[0]) {
        strcpy(upper, lowers[0]);
        first = 1;
        per_mount |= MS_RDONLY_;
    }
    if (count - first > CONFIG_MAX_LOWERS) return -EINVAL;
    strcpy(e->host, upper);
    strcpy(e->guest, guest);
    strcpy(e->fstype, "overlay");
    strncpy(e->source, source && *source ? source : "overlay", sizeof(e->source) - 1);
    e->flags = (uint32_t)per_mount;
    e->access = cap_access(mount_access_of(b, guest) == 'd' ? 'd' : 'w', flags | per_mount);
    if (count == first) { /* a single lowerdir, read-only: a plain bind does */
        e->kind = MOUNT_BIND;
        return mounts_add(e);
    }
    return mounts_add_overlay(e, (const char (*)[CONFIG_MAX_PATH])lowers[first], count - first, NULL);
}

struct bind_overlay_scratch {
    char orig_lowers[CONFIG_MAX_LOWERS][CONFIG_MAX_PATH];
    char sub_lowers[CONFIG_MAX_LOWERS][CONFIG_MAX_PATH];
    char img[CONFIG_MAX_PATH];
    char cand[CONFIG_MAX_PATH];
};

static long add_bind_entry(Bridge *b, struct mount_entry *e, int from, const char *source_guest,
                           bool is_dir)
{
    bool from_overlay = (from >= 0 && from < b->mount_count && b->mounts[from].kind == MOUNT_OVERLAY);
    bool from_root_union = (from < 0 && b->union_on && b->root_union && b->view_count > 0 &&
                            b->final_view == &b->views[0]);
    if (is_dir && (from_overlay || from_root_union)) {
        const char *m_guest = from_overlay ? b->mounts[from].guest : "/";
        const char *m_host = from_overlay ? b->mounts[from].host : b->views[0].layer[0];
        size_t mlen = strlen(m_guest);
        if (from_overlay && !strcmp(m_guest, source_guest)) {
            strcpy(e->host, m_host);
            e->id = b->mounts[from].id;
            long rc = mounts_add_overlay(e, NULL, 0, NULL);
            if (rc == 0)
                return 0;
            /* Fallback to plain bind if overlay slots are exhausted. */
            e->id = 0;
            e->kind = MOUNT_BIND;
            return mounts_add(e);
        }
        const char *sub = NULL;
        if (!from_overlay) {
            sub = (!strcmp(source_guest, "/")) ? "" : source_guest;
        } else if (mlen < strlen(source_guest) && source_guest[mlen] == '/') {
            sub = source_guest + mlen;
        }
        if (sub) {
            size_t sublen = strlen(sub);
            struct bind_overlay_scratch *sc =
                (struct bind_overlay_scratch *)vfs_scratch_alloc(sizeof(*sc));
            if ((unsigned long)sc < (unsigned long)-4095) {
                int nl = 0;
                if (from_overlay) {
                    nl = mounts_overlay_lowers(b->mounts[from].id, sc->orig_lowers,
                                               CONFIG_MAX_LOWERS, sc->img);
                } else {
                    for (int k = 1; k < b->views[0].count && nl < CONFIG_MAX_LOWERS; k++)
                        strcpy(sc->orig_lowers[nl++], b->views[0].layer[k]);
                }
                int sub_cnt = 0;
                struct stat dst;
                bool has_upper = false;
                size_t ulen = strlen(m_host);
                while (ulen > 1 && m_host[ulen - 1] == '/') ulen--;
                if (ulen + sublen < CONFIG_MAX_PATH) {
                    memcpy(sc->cand, m_host, ulen);
                    memcpy(sc->cand + ulen, sub, sublen + 1);
                    if (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)sc->cand, (long)&dst, 0, 0, 0) == 0 &&
                        (dst.st_mode & S_IFMT) == S_IFDIR)
                        has_upper = true;
                }
                for (int k = 0; k < nl && sub_cnt < CONFIG_MAX_LOWERS; k++) {
                    size_t ll = strlen(sc->orig_lowers[k]);
                    while (ll > 1 && sc->orig_lowers[k][ll - 1] == '/') ll--;
                    if (ll + sublen < CONFIG_MAX_PATH) {
                        char lcand[CONFIG_MAX_PATH];
                        memcpy(lcand, sc->orig_lowers[k], ll);
                        memcpy(lcand + ll, sub, sublen + 1);
                        if (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)lcand, (long)&dst, 0, 0, 0) == 0 &&
                            (dst.st_mode & S_IFMT) == S_IFDIR)
                            strcpy(sc->sub_lowers[sub_cnt++], lcand);
                    }
                }
                long rc = -1;
                if (has_upper && sub_cnt > 0) {
                    strcpy(e->host, sc->cand);
                    rc = mounts_add_overlay(e, (const char (*)[CONFIG_MAX_PATH])sc->sub_lowers, sub_cnt, NULL);
                } else if (!has_upper && sub_cnt >= 2) {
                    strcpy(e->host, sc->sub_lowers[0]);
                    rc = mounts_add_overlay(e, (const char (*)[CONFIG_MAX_PATH])(sc->sub_lowers + 1),
                                            sub_cnt - 1, NULL);
                } else if (!has_upper && sub_cnt == 1) {
                    /* Subdirectory exists solely in one lower layer: bind that real host
                     * directory directly instead of the non-existent upper alias path. */
                    strcpy(e->host, sc->sub_lowers[0]);
                } else if (has_upper) {
                    strcpy(e->host, sc->cand);
                }
                vfs_scratch_free(sc, sizeof(*sc));
                if (rc == 0)
                    return 0;
            }
        }
    }
    e->kind = MOUNT_BIND;
    return mounts_add(e);
}

long vfs_mount_call(Bridge *b, long a[6])
{
    const char *source = (const char *)a[0], *target = (const char *)a[1];
    const char *type = (const char *)a[2], *data = (const char *)a[4];
    unsigned long flags = (unsigned long)a[3];
    if ((flags & MS_MGC_MSK_) == MS_MGC_VAL_)
        flags &= ~MS_MGC_MSK_;
    if (!guest_string(target, PATH_MAX) || (type && !guest_string(type, 64)) ||
        (source && !guest_string(source, PATH_MAX)) || (data && !guest_string(data, 4096)))
        return -EFAULT;
    b->optimistic_allowed = false;
    b->resolve_proc_fd = true;
    long ret = vfs_resolve(b, AT_FDCWD, target, true);
    if (ret < 0)
        return ret;
    struct stat target_st;
    ret = raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->host, (long)&target_st, 0, 0, 0);
    if (ret < 0)
        return ret;
    char *guest = b->first_guest;
    strcpy(guest, b->guest);
    if (strlen(guest) >= CONFIG_MAX_PATH)
        return -ENAMETOOLONG;
    struct mount_entry *e = (struct mount_entry *)b->proc_data;
    _Static_assert(sizeof(struct mount_entry) <= sizeof(((Bridge *)0)->proc_data), "scratch");
    memset(e, 0, sizeof(*e));
    unsigned long per_mount = flags & (MS_RDONLY_ | MS_NOSUID_ | MS_NODEV_ | MS_NOEXEC_);

    if (flags & MS_REMOUNT_) {
        int slot = mounts_find(b->mounts, b->mount_count, guest);
        if (slot < 0) {
            /* Monotonic tightening on '/' or configured binds is allowed
             * (needed by bwrap --ro-bind / / and --remount-ro); escalating
             * from read-only to read-write remains forbidden. */
            size_t id;
            if (binding_table_mount_id(&b->table, guest, &id) < 0) return -EINVAL;
            const char *at = id ? b->table.entries[id - 1].guest : "/";
            if (strcmp(at, guest)) return -EINVAL;
            if (id <= (size_t)g_payload_config.bind_count &&
                g_payload_config.mount_access_observe[0] &&
                g_payload_config.guard >= GUARD_PATHS) {
                char cur = g_payload_config.mount_access_observe[id];
                if (per_mount & MS_RDONLY_) {
                    if (cur == 'w') {
                        g_payload_config.mount_access_observe[id] = 'r';
                        mounts_bump_gen();
                        vfs_dentry_invalidate();
                    }
                    return 0;
                }
                return (cur == 'r' || cur == 'd') ? -EPERM : 0;
            }
            return 0;
        }
        uint32_t access = b->mounts[slot].access;
        /* Read-only can always be added; taking it away needs the source's
         * own access again (for a bind, the mount it came from). */
        if (per_mount & MS_RDONLY_) access = cap_access(access, MS_RDONLY_);
        else if (access == 'r' && !(b->mounts[slot].flags & MS_RDONLY_)) access = 'r';
        else if (access == 'r') access = b->mounts[slot].kind == MOUNT_BIND ? access : 'w';
        ret = mounts_set_flags(guest, (uint32_t)per_mount, access);
        if (ret == 0) vfs_dentry_invalidate();
        return ret;
    }
    if (flags & MS_MOVE_) {
        if (!source) return -EFAULT;
        ret = vfs_resolve(b, AT_FDCWD, source, true);
        if (ret < 0) return ret;
        if (!strcmp(guest, "/") || !strcmp(b->guest, "/")) return -EINVAL;
        if (mounts_find(b->mounts, b->mount_count, b->guest) < 0) return -EINVAL;
        if (!strcmp(b->guest, guest)) return 0;
        Comparison c = compare_paths(b->guest, guest);
        if (c == PATH1_IS_PREFIX) return -ELOOP;
        ret = mounts_move(b->guest, guest);
        if (ret == 0) vfs_dentry_invalidate();
        return ret;
    }
    if (flags & MS_BIND_) {
        if (!source) return -EFAULT;
        if (!strcmp(guest, "/")) return -EINVAL; /* the root stays the root */
        ret = vfs_resolve(b, AT_FDCWD, source, true);
        if (ret < 0) return ret;
        struct stat st;
        ret = raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->host, (long)&st, 0, 0, 0);
        if (ret < 0) return ret;
        memset(e, 0, sizeof(*e)); /* resolution may use the same scratch */
        bool is_dir = (st.st_mode & S_IFMT) == S_IFDIR;
        if (is_dir != ((target_st.st_mode & S_IFMT) == S_IFDIR))
            return -ENOTDIR;
        /* R6: a bind of a merged directory is merged too (named by the upper);
         * a single file bind must keep its real lower host path directly. */
        if (is_dir && b->union_on && vfs_bridge_alias(b, b->host, b->union_named)) strcpy(b->host, b->union_named);
        if (strlen(b->host) >= CONFIG_MAX_PATH) return -ENAMETOOLONG;
        strcpy(e->host, b->host);
        strcpy(e->guest, guest);
        e->kind = MOUNT_BIND;
        e->flags = (uint32_t)per_mount;
        e->access = cap_access(mount_access_of(b, b->guest), flags);
        /* Shown as the source's filesystem, like the kernel does. */
        int from = -1;
        uint32_t src_nodac = 0;
        size_t id;
        if (binding_table_mount_id(&b->table, b->guest, &id) >= 0) {
            if (id > (size_t)g_payload_config.bind_count) {
                from = (int)(id - 1 - (size_t)g_payload_config.bind_count);
                if (from >= 0 && from < b->mount_count && (b->mounts[from].flags & MOUNT_FLAG_NODAC))
                    src_nodac = MOUNT_FLAG_NODAC;
            } else if (id >= 1 && (g_payload_config.binds[id - 1].flags & BIND_FLAG_NODAC)) {
                src_nodac = MOUNT_FLAG_NODAC;
            }
        }
        e->flags |= src_nodac;
        if (from >= 0 && from < b->mount_count) {
            memcpy(e->source, b->mounts[from].source, sizeof(e->source));
            memcpy(e->fstype, b->mounts[from].fstype, sizeof(e->fstype));
        } else {
            const char *name = mounts_fs_name(b->host);
            strncpy(e->fstype, name, sizeof(e->fstype) - 1);
            strncpy(e->source, strcmp(name, "proc") && strcmp(name, "sysfs") && strcmp(name, "devpts") &&
                    strcmp(name, "tmpfs") ? "/dev/root" : name, sizeof(e->source) - 1);
        }
        char *source_guest = b->first_host; /* the source, canonical */
        strcpy(source_guest, b->guest);
        ret = add_bind_entry(b, e, from, source_guest, is_dir);
        if (ret < 0 || !(flags & MS_REC_)) {
            if (ret == 0) vfs_dentry_invalidate();
            return ret;
        }
        /* --rbind: the mounts below the source appear below the target.
         * Add configured binds in ascending path-length order (parents before
         * children regardless of CLI -v order so parent binds never shadow
         * nested child binds in mounts_hidden()), then dynamic mounts in
         * ascending id order. */
        size_t slen = strlen(source_guest), glen = strlen(guest);
        size_t bc = (size_t)g_payload_config.bind_count;
        uint8_t added_bind[CONFIG_MAX_BINDS];
        memset(added_bind, 0, sizeof(added_bind));
        for (;;) {
            int best_b = -1;
            size_t best_len = (size_t)-1;
            for (size_t i = 0; i < bc && i < b->table.count; i++) {
                if (added_bind[i]) continue;
                const PathBinding *p = &b->table.entries[i];
                if (p->guest == UNMOUNTED || compare_paths(source_guest, p->guest) != PATH1_IS_PREFIX)
                    continue;
                size_t pl = strlen(p->guest);
                if (best_b < 0 || pl < best_len) {
                    best_b = (int)i;
                    best_len = pl;
                }
            }
            if (best_b < 0)
                break;
            added_bind[best_b] = 1;
            const PathBinding *p = &b->table.entries[best_b];
            const char *rest = p->guest + (slen == 1 ? 0 : slen);
            if (glen + strlen(rest) >= CONFIG_MAX_PATH || strlen(p->host) >= CONFIG_MAX_PATH)
                return -ENAMETOOLONG;
            struct mount_entry *sub = e;
            memset(sub, 0, sizeof(*sub));
            strcpy(sub->guest, guest);
            strcat(sub->guest, rest);
            strcpy(sub->host, p->host);
            sub->kind = MOUNT_BIND;
            sub->flags = (uint32_t)per_mount |
                ((g_payload_config.binds[best_b].flags & BIND_FLAG_NODAC) ? MOUNT_FLAG_NODAC : 0u);
            sub->access = cap_access(mount_access_of(b, p->guest), flags);
            const char *name = mounts_fs_name(p->host);
            strncpy(sub->fstype, name, sizeof(sub->fstype) - 1);
            strncpy(sub->source, name, sizeof(sub->source) - 1);
            ret = mounts_add(sub);
            if (ret < 0) return ret;
        }
        uint32_t last_id = 0;
        for (;;) {
            int best = -1;
            uint32_t best_id = 0;
            for (size_t i = bc; i < b->table.count; i++) {
                const PathBinding *p = &b->table.entries[i];
                if (p->guest == UNMOUNTED || compare_paths(source_guest, p->guest) != PATH1_IS_PREFIX)
                    continue;
                const struct mount_entry *m = &b->mounts[i - bc];
                if (m->id <= last_id)
                    continue;
                if (best < 0 || m->id < best_id) {
                    best = (int)i;
                    best_id = m->id;
                }
            }
            if (best < 0)
                break;
            last_id = best_id;
            const PathBinding *p = &b->table.entries[best];
            const struct mount_entry *m = &b->mounts[(size_t)best - bc];
            const char *rest = p->guest + (slen == 1 ? 0 : slen);
            if (glen + strlen(rest) >= CONFIG_MAX_PATH || strlen(p->host) >= CONFIG_MAX_PATH)
                return -ENAMETOOLONG;
            struct mount_entry *sub = e;
            memset(sub, 0, sizeof(*sub));
            strcpy(sub->guest, guest);
            strcat(sub->guest, rest);
            strcpy(sub->host, m->kind == MOUNT_OVERLAY ? m->host : p->host);
            sub->kind = MOUNT_BIND;
            sub->access = cap_access(mount_access_of(b, p->guest), flags);
            memcpy(sub->source, m->source, sizeof(sub->source));
            memcpy(sub->fstype, m->fstype, sizeof(sub->fstype));
            sub->flags = m->flags | (uint32_t)per_mount;
            if (m->kind == MOUNT_OVERLAY) {
                sub->id = m->id;
                ret = mounts_add_overlay(sub, NULL, 0, NULL);
                if (ret < 0) {
                    sub->id = 0;
                    sub->kind = MOUNT_BIND;
                    ret = mounts_add(sub);
                }
            } else {
                ret = mounts_add(sub);
            }
            if (ret < 0) return ret;
        }
        vfs_dentry_invalidate();
        return 0;
    }
    if (flags & MS_PROPAGATION_)
        return 0; /* --make-private and the like: nothing propagates anyway */
    if (!type) return -EFAULT;
    if (!strcmp(guest, "/")) return -EBUSY;
    if ((target_st.st_mode & S_IFMT) != S_IFDIR) return -ENOTDIR;
    if (!strcmp(type, "overlay"))
        return overlay_mount(b, guest, source, data, flags, per_mount, e);
    long loop_result;
    if (loop_mount(b, guest, source, type, flags, per_mount, e, &loop_result))
        return loop_result;
    const char *host = NULL;
    for (size_t i = 0; i < sizeof(host_filesystems) / sizeof(host_filesystems[0]); i++)
        if (!strcmp(type, host_filesystems[i].type))
            host = host_filesystems[i].host;
    bool tmpfs = !strcmp(type, "tmpfs") || !strcmp(type, "ramfs");
    if (!host && !tmpfs)
        return -ENODEV; /* overlay, block devices, network filesystems, FUSE */
    struct stat st;
    if (host && (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)host, (long)&st, 0, 0, 0) < 0 ||
                 (st.st_mode & S_IFMT) != S_IFDIR))
        host = NULL, tmpfs = true; /* missing on this host: an empty directory */
    e->kind = host ? MOUNT_HOST : MOUNT_TMPFS;
    if (host) {
        strcpy(e->host, host);
    } else {
        unsigned mode = 01777;
        long uid = -1, gid = -1;
        tmpfs_options(data, &mode, &uid, &gid);
        ret = scratch_dir(b, e->host, mode);
        if (ret < 0) return ret;
        if (owners_enabled() && (uid > 0 || gid > 0) &&
            !raw_syscall(__NR_newfstatat, AT_FDCWD, (long)e->host, (long)&st, 0, 0, 0))
            owners_chown(&st, uid, gid);
    }
    strcpy(e->guest, guest);
    strncpy(e->fstype, type, sizeof(e->fstype) - 1);
    strncpy(e->source, source && *source ? source : type, sizeof(e->source) - 1);
    e->flags = (uint32_t)per_mount;
    e->access = cap_access(mount_access_of(b, guest) == 'd' ? 'd' : host ? mount_access_of(b, guest) : 'w',
                           flags);
    ret = mounts_add(e);
    if (ret == 0) vfs_dentry_invalidate();
    return ret;
}

long vfs_umount_call(Bridge *b, long a[6])
{
    const char *target = (const char *)a[0];
    long flags = (int)a[1];
    if (flags & ~(1 | 2 | 4 | 8)) /* MNT_FORCE, MNT_DETACH, MNT_EXPIRE, UMOUNT_NOFOLLOW */
        return -EINVAL;
    if (!guest_string(target, PATH_MAX))
        return -EFAULT;
    b->optimistic_allowed = false;
    b->resolve_proc_fd = true;
    long ret = vfs_resolve(b, AT_FDCWD, target, !(flags & 8));
    if (ret < 0) {
        /* Detaching a configured CLI bind that was already shadowed by an
         * overmount (e.g. UnmountTree("/storage") after tmpfs over /storage):
         * match canonical absolute target directly against configured binds. */
        if ((ret == -ENOENT || ret == -ENOTDIR) && (flags & 2) && target[0] == '/') {
            long brc = mounts_unmount_bind(target, 1);
            if (brc == 0) {
                vfs_dentry_invalidate();
                return 0;
            }
        }
        return ret;
    }
    if (mounts_find(b->mounts, b->mount_count, b->guest) < 0) {
        if (ns_domain_consume_pivot_old_root(b->guest, (flags & 2) != 0)) {
            vfs_dentry_invalidate();
            return 0;
        }
        if ((flags & 2) || (g_payload_config.ns.active_mask & SV_CLONE_NEWNS)) {
            long brc = mounts_unmount_bind(b->guest, (flags & 2) != 0);
            if (brc == 0) {
                vfs_dentry_invalidate();
                return 0;
            }
            if (brc == -EBUSY)
                return -EBUSY;
        }
        size_t id;
        if (binding_table_mount_id(&b->table, b->guest, &id) < 0) return -EINVAL;
        const char *at = id ? b->table.entries[id - 1].guest : "/";
        return strcmp(at, b->guest) ? -EINVAL : -EBUSY;
    }
    int slot = mounts_find(b->mounts, b->mount_count, b->guest);
    char source[sizeof(b->mounts[0].source)] = "";
    if (slot >= 0) memcpy(source, b->mounts[slot].source, sizeof(source));
    source[sizeof(source) - 1] = 0;
    ret = mounts_remove(b->guest, (flags & 2) != 0);
    if (!ret) {
        loop_unmounted(source);
        vfs_dentry_invalidate();
    }
    return ret;
}

/* /proc/filesystems with emulated mounts: the types mount(2) takes here
 * (HongMeng has no such file; mount -o loop without -t reads it). */
long vfs_proc_filesystems(Bridge *b, int flags)
{
    if (strcmp(b->guest, "/proc/filesystems")) return -ENOENT;
    long fd = raw_syscall(__NR_memfd_create, (long)"filesystems", (flags & O_CLOEXEC) ? 1 : 0, 0, 0, 0, 0);
    if (fd < 0) return fd;
    char text[1024];
    size_t at = 0;
    static const char *const nodev[] = {"tmpfs", "ramfs", "overlay"};
    for (size_t i = 0; i < sizeof(host_filesystems) / sizeof(host_filesystems[0]) + 3; i++) {
        const char *name = i < 3 ? nodev[i] : host_filesystems[i - 3].type;
        size_t n = strlen(name);
        if (at + 7 + n > sizeof(text)) break;
        memcpy(text + at, "nodev\t", 6);
        memcpy(text + at + 6, name, n);
        text[at + 6 + n] = '\n';
        at += 7 + n;
    }
    if (g_payload_config.emulate_selinux_permissive && at + 16 < sizeof(text)) {
        memcpy(text + at, "nodev\tselinuxfs\n", 16);
        at += 16;
    }
    memcpy(text + at, "\terofs\n", 7);
    at += 7;
    long rc = raw_syscall(__NR_write, fd, (long)text, (long)at, 0, 0, 0);
    if (rc >= 0) rc = raw_syscall(__NR_lseek, fd, 0, 0, 0, 0, 0);
    if (rc < 0) {
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        return rc;
    }
    return fd;
}

static void strip_trailing_dot_slash(char *p)
{
    size_t n = strlen(p);
    for (;;) {
        while (n > 1 && p[n - 1] == '/')
            p[--n] = '\0';
        if (n >= 2 && p[n - 2] == '/' && p[n - 1] == '.') {
            n -= (n == 2) ? 1 : 2;
            p[n] = '\0';
            continue;
        }
        break;
    }
}

static long rebase_vfs_root(Bridge *b, const char *new_guest_in, const char *new_host_in,
                            const char *put_old_rel)
{
    if (!new_guest_in || !new_host_in || !new_host_in[0])
        return -EINVAL;
    if (strlen(new_guest_in) >= CONFIG_MAX_PATH || strlen(new_host_in) >= CONFIG_MAX_PATH)
        return -ENAMETOOLONG;
    char new_guest[CONFIG_MAX_PATH], new_host[CONFIG_MAX_PATH];
    strcpy(new_guest, new_guest_in);
    strcpy(new_host, new_host_in);
    strip_trailing_dot_slash(new_guest);
    strip_trailing_dot_slash(new_host);
    if (!strcmp(new_guest, "/"))
        return 0;

    payload_config_t *cfg = &g_payload_config;
    size_t rlen = strlen(new_guest);
    while (rlen > 1 && new_guest[rlen - 1] == '/')
        rlen--;

    /* Capture the effective access mode of the new root BEFORE mutating binds/mounts. */
    uint32_t new_root_acc = mount_access_of(b, new_guest);
    int nr_slot = mounts_find(b->mounts, b->mount_count, new_guest);
    size_t mid = 0;
    int from_bind_or_mount = (binding_table_mount_id(&b->table, new_guest, &mid) == 0 && mid > 0);

    if (nr_slot >= 0 && b->mounts[nr_slot].kind == MOUNT_OVERLAY) {
        char img[CONFIG_MAX_PATH];
        strcpy(cfg->root, b->mounts[nr_slot].host);
        int nl = mounts_overlay_lowers(b->mounts[nr_slot].id, cfg->lower, CONFIG_MAX_LOWERS, img);
        cfg->lower_count = nl;
        for (int i = 0; i < CONFIG_MAX_LOWERS; i++)
            cfg->lower_image[i][0] = '\0';
        if (img[0] && nl > 0)
            strcpy(cfg->lower_image[nl - 1], img);
    } else if (cfg->lower_count > 0 && cfg->root[0] && !from_bind_or_mount) {
        char cand[CONFIG_MAX_PATH];
        size_t o_len = strlen(cfg->root);
        while (o_len > 1 && cfg->root[o_len - 1] == '/') o_len--;
        struct stat st;
        if (o_len + rlen < CONFIG_MAX_PATH) {
            memcpy(cand, cfg->root, o_len);
            memcpy(cand + o_len, new_guest, rlen);
            cand[o_len + rlen] = '\0';
            if (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)cand, (long)&st, 0, 0, 0) == 0 &&
                (st.st_mode & S_IFMT) == S_IFDIR)
                strcpy(cfg->root, cand);
            else
                strcpy(cfg->root, new_host);
        } else {
            strcpy(cfg->root, new_host);
        }
        int kept = 0;
        for (int i = 0; i < cfg->lower_count && i < CONFIG_MAX_LOWERS; i++) {
            size_t ll = strlen(cfg->lower[i]);
            while (ll > 1 && cfg->lower[i][ll - 1] == '/') ll--;
            if (ll + rlen < CONFIG_MAX_PATH) {
                memcpy(cand, cfg->lower[i], ll);
                memcpy(cand + ll, new_guest, rlen);
                cand[ll + rlen] = '\0';
                if (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)cand, (long)&st, 0, 0, 0) == 0 &&
                    (st.st_mode & S_IFMT) == S_IFDIR) {
                    strcpy(cfg->lower[kept], cand);
                    if (kept != i)
                        memcpy(cfg->lower_image[kept], cfg->lower_image[i], CONFIG_MAX_PATH);
                    kept++;
                }
            }
        }
        cfg->lower_count = kept;
    } else {
        strcpy(cfg->root, new_host);
        cfg->lower_count = 0;
    }

    int kept_binds = 0;
    int has_obs = cfg->mount_access_observe[0] != '\0';
    int nr_is_dyn = (mounts_find(b->mounts, b->mount_count, new_guest) >= 0);
    char new_obs[CONFIG_MAX_BINDS + 2];
    if (has_obs)
        new_obs[0] = (char)new_root_acc;
    for (int i = 0; i < cfg->bind_count && i < CONFIG_MAX_BINDS; i++) {
        const char *g = cfg->binds[i].src;
        if (!nr_is_dyn && !strncmp(g, new_guest, rlen) && g[rlen] == '/') {
            if (kept_binds != i)
                cfg->binds[kept_binds] = cfg->binds[i];
            size_t rest_len = strlen(g + rlen);
            memmove(cfg->binds[kept_binds].src, g + rlen, rest_len + 1);
            cfg->binds[kept_binds].fold = 0;
            if (has_obs)
                new_obs[kept_binds + 1] = cfg->mount_access_observe[i + 1];
            kept_binds++;
        }
    }
    cfg->bind_count = kept_binds;
    if (has_obs) {
        new_obs[kept_binds + 1] = '\0';
        memcpy(cfg->mount_access_observe, new_obs, (size_t)kept_binds + 2);
    }

    if (mounts_enabled())
        mounts_pivot_root(new_guest, put_old_rel);
    cfg->mode = CONFIG_MODE_CONTAINER;
    mounts_bump_gen();
    vfs_dentry_invalidate();
    fd_runtime_on_root_rebase();
    return 0;
}

long vfs_chroot_call(Bridge *b, long a[6])
{
    const char *path = (const char *)a[0];
    if (!guest_string(path, PATH_MAX))
        return -EFAULT;
    if (!fake_ids_capable(18 /* CAP_SYS_CHROOT */) && !g_payload_config.ns.user_caps_granted)
        return -EPERM;
    b->optimistic_allowed = false;
    long ret = vfs_resolve(b, AT_FDCWD, path, true);
    if (ret < 0)
        return ret;
    struct stat st;
    ret = raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->host, (long)&st, 0, 0, 0);
    if (ret < 0)
        return ret;
    if ((st.st_mode & S_IFMT) != S_IFDIR)
        return -ENOTDIR;
    char nr_guest[CONFIG_MAX_PATH], nr_host[CONFIG_MAX_PATH];
    if (strlen(b->guest) >= CONFIG_MAX_PATH || strlen(b->host) >= CONFIG_MAX_PATH)
        return -ENAMETOOLONG;
    strcpy(nr_guest, b->guest);
    strcpy(nr_host, b->host);
    return rebase_vfs_root(b, nr_guest, nr_host, NULL);
}

struct pivot_saved {
    char old_root_host[CONFIG_MAX_PATH];
    uint32_t old_root_acc;
    int old_lower_count;
    char old_lowers[CONFIG_MAX_LOWERS][CONFIG_MAX_PATH];
    int old_bind_count;
    struct {
        char guest[CONFIG_MAX_PATH];
        char host[CONFIG_MAX_PATH];
        uint32_t access;
    } old_binds[CONFIG_MAX_BINDS];
};

long vfs_pivot_root_call(Bridge *b, long a[6])
{
    const char *new_root = (const char *)a[0];
    const char *put_old = (const char *)a[1];
    if (!guest_string(new_root, PATH_MAX) || !guest_string(put_old, PATH_MAX))
        return -EFAULT;
    if (!fake_ids_capable(21 /* CAP_SYS_ADMIN */) &&
        !g_payload_config.ns.user_caps_granted &&
        !(g_payload_config.ns.active_mask & SV_CLONE_NEWNS))
        return -EPERM;

    b->optimistic_allowed = false;
    long ret = vfs_resolve(b, AT_FDCWD, new_root, true);
    if (ret < 0)
        return ret;
    struct stat st;
    ret = raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->host, (long)&st, 0, 0, 0);
    if (ret < 0)
        return ret;
    if ((st.st_mode & S_IFMT) != S_IFDIR)
        return -ENOTDIR;
    if (strlen(b->guest) >= CONFIG_MAX_PATH || strlen(b->host) >= CONFIG_MAX_PATH)
        return -ENAMETOOLONG;
    char nr_guest[CONFIG_MAX_PATH], nr_host[CONFIG_MAX_PATH];
    strcpy(nr_guest, b->guest);
    strcpy(nr_host, b->host);

    ret = vfs_resolve(b, AT_FDCWD, put_old, true);
    if (ret < 0)
        return ret;
    ret = raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->host, (long)&st, 0, 0, 0);
    if (ret < 0)
        return ret;
    if ((st.st_mode & S_IFMT) != S_IFDIR)
        return -ENOTDIR;
    if (strlen(b->guest) >= CONFIG_MAX_PATH)
        return -ENAMETOOLONG;
    char po_guest[CONFIG_MAX_PATH];
    strcpy(po_guest, b->guest);

    /* Idiom 1: pivot_root(".", ".") -> rebase root and mark virtual old root pending detach. */
    if (!strcmp(nr_guest, po_guest)) {
        ret = rebase_vfs_root(b, nr_guest, nr_host, NULL);
        if (ret < 0)
            return ret;
        ns_domain_set_pivot_old_root();
        raw_syscall(__NR_chdir, (long)g_payload_config.root, 0, 0, 0, 0, 0);
        return 0;
    }

    /* Idiom 2: pivot_root(new_root, put_old) with put_old strictly inside new_root. */
    size_t nr_len = strlen(nr_guest);
    while (nr_len > 1 && nr_guest[nr_len - 1] == '/') nr_len--;
    const char *rel_put_old = NULL;
    if (nr_len == 1 && nr_guest[0] == '/') {
        rel_put_old = po_guest;
    } else if (!strncmp(po_guest, nr_guest, nr_len) && po_guest[nr_len] == '/') {
        rel_put_old = po_guest + nr_len;
    } else {
        return -EINVAL;
    }
    size_t po_len = strlen(rel_put_old);
    while (po_len > 1 && rel_put_old[po_len - 1] == '/') po_len--;

    struct pivot_saved *sv = (struct pivot_saved *)vfs_scratch_alloc(sizeof(*sv));
    if ((unsigned long)sv >= (unsigned long)-4095)
        return -ENOMEM;
    memset(sv, 0, sizeof(*sv));
    payload_config_t *cfg = &g_payload_config;
    strcpy(sv->old_root_host, cfg->root[0] ? cfg->root : "/");
    sv->old_root_acc = mount_access_of(b, "/");
    sv->old_lower_count = cfg->lower_count;
    for (int i = 0; i < cfg->lower_count && i < CONFIG_MAX_LOWERS; i++)
        strcpy(sv->old_lowers[i], cfg->lower[i]);

    /* Capture old-root configured binds so they can be promoted as dynamic
     * mounts under rel_put_old. When nr_guest is itself a dynamic mount
     * (e.g. bwrap mounting a staging tmpfs on /tmp before pivot_root), any
     * configured bind at/under nr_guest was stacked underneath it and belongs
     * to the old root — detaching nr_dyn_slot uncovers it at rel_put_old. */
    int nr_dyn_slot = mounts_find(b->mounts, b->mount_count, nr_guest);
    int has_obs = (cfg->mount_access_observe[0] != '\0' && cfg->guard >= GUARD_PATHS);
    for (int i = 0; i < cfg->bind_count && i < CONFIG_MAX_BINDS; i++) {
        const char *g = cfg->binds[i].src;
        if (nr_dyn_slot < 0 && !strncmp(g, nr_guest, nr_len) &&
            (g[nr_len] == '/' || g[nr_len] == '\0'))
            continue;
        int hidden = 0;
        for (int j = 0; j < b->mount_count; j++) {
            if (j == nr_dyn_slot || !b->mounts[j].guest[0])
                continue;
            if (compare_paths(b->mounts[j].guest, g) == PATH1_IS_PREFIX ||
                !strcmp(b->mounts[j].guest, g)) {
                hidden = 1;
                break;
            }
        }
        if (hidden)
            continue;
        size_t glen = strlen(g);
        if (po_len + glen >= CONFIG_MAX_PATH)
            continue;
        int k = sv->old_bind_count++;
        memcpy(sv->old_binds[k].guest, rel_put_old, po_len);
        memcpy(sv->old_binds[k].guest + po_len, g, glen + 1);
        strcpy(sv->old_binds[k].host, cfg->binds[i].dst);
        if (has_obs) {
            char c = cfg->mount_access_observe[i + 1];
            sv->old_binds[k].access = (c == 'r' || c == 'd') ? (uint32_t)c : 'w';
        } else {
            sv->old_binds[k].access = 'w';
        }
    }

    ret = rebase_vfs_root(b, nr_guest, nr_host, rel_put_old);
    if (ret < 0) {
        vfs_scratch_free(sv, sizeof(*sv));
        return ret;
    }
    ret = mounts_ensure_writable();
    if (ret < 0) {
        vfs_scratch_free(sv, sizeof(*sv));
        return ret;
    }
    struct mount_entry e;
    memset(&e, 0, sizeof(e));
    strcpy(e.guest, rel_put_old);
    strcpy(e.host, sv->old_root_host);
    const char *fsn = mounts_fs_name(sv->old_root_host);
    strncpy(e.fstype, fsn, sizeof(e.fstype) - 1);
    strncpy(e.source, "/dev/root", sizeof(e.source) - 1);
    e.kind = MOUNT_BIND;
    e.flags = (sv->old_root_acc == 'r') ? (uint32_t)MS_RDONLY_ : 0u;
    e.access = sv->old_root_acc;
    if (sv->old_lower_count > 0)
        ret = mounts_add_overlay(&e, (const char (*)[CONFIG_MAX_PATH])sv->old_lowers,
                                 sv->old_lower_count, NULL);
    else
        ret = mounts_add(&e);
    if (ret < 0) {
        vfs_scratch_free(sv, sizeof(*sv));
        return ret;
    }

    /* Mount promoted old binds above rel_put_old in ascending guest path-length
     * order (parents before children regardless of CLI -v order so a parent
     * bind like /home/user never gets a higher mount id than /home/user/Host),
     * then bump moved dynamic mounts above them for exact stacking & MNT_DETACH. */
    uint8_t added_old[CONFIG_MAX_BINDS];
    memset(added_old, 0, sizeof(added_old));
    for (;;) {
        int best_i = -1;
        size_t best_len = (size_t)-1;
        for (int i = 0; i < sv->old_bind_count; i++) {
            if (added_old[i]) continue;
            size_t gl = strlen(sv->old_binds[i].guest);
            if (best_i < 0 || gl < best_len) {
                best_i = i;
                best_len = gl;
            }
        }
        if (best_i < 0)
            break;
        added_old[best_i] = 1;
        memset(&e, 0, sizeof(e));
        strcpy(e.guest, sv->old_binds[best_i].guest);
        strcpy(e.host, sv->old_binds[best_i].host);
        const char *bfsn = mounts_fs_name(e.host);
        strncpy(e.fstype, bfsn, sizeof(e.fstype) - 1);
        strncpy(e.source, bfsn, sizeof(e.source) - 1);
        e.kind = MOUNT_BIND;
        e.flags = (sv->old_binds[best_i].access == 'r') ? (uint32_t)MS_RDONLY_ : 0u;
        e.access = sv->old_binds[best_i].access;
        long brc = mounts_add(&e);
        if (brc < 0)
            break;
    }
    mounts_bump_subtree_ids(rel_put_old);
    vfs_scratch_free(sv, sizeof(*sv));

    raw_syscall(__NR_chdir, (long)g_payload_config.root, 0, 0, 0, 0, 0);
    vfs_dentry_invalidate();
    return 0;
}
