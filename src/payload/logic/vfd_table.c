/* SPDX-License-Identifier: MIT */
/* Virtualized procfs/sysfs/ro-map FD guest-path tracking table. */
#include "vfs_procfs_internal.h"
#include "ns_domain.h"
#include "vpty.h"

static long current_id(long number)
{
    return raw_syscall(number, 0, 0, 0, 0, 0, 0);
}

/* ---- Virtualized procfs/sysfs/ro-map FD guest-path tracking ---- */
#define VFD_MAX 512u
#define VFD_PATH_MAX 256u
struct vfd_slot {
    int fd;
    uint8_t is_procfs;
    uint8_t ns_kind;
    uint8_t ksu_kind;
    uint8_t _pad;
    int16_t ptmx_ptn;
    char path[VFD_PATH_MAX];
};
static struct vfd_slot *g_vfds;
static unsigned g_vfd_active;
static unsigned g_vfd_ptmx_active;
static unsigned g_vfd_ksu_active;
static struct svbox_sigsafe_lock g_vfd_lock;

static inline void vfd_lock(void)
{
    svbox_sigsafe_lock(&g_vfd_lock);
}
static inline void vfd_unlock(void)
{
    svbox_sigsafe_unlock(&g_vfd_lock);
}

static struct vfd_slot *vfd_ensure_table(void)
{
    struct vfd_slot *tbl = __atomic_load_n(&g_vfds, __ATOMIC_ACQUIRE);
    if (tbl)
        return tbl;
    size_t bytes = VFD_MAX * sizeof(struct vfd_slot);
    long addr = svbox_internal_mmap(bytes, SV_PROT_READ | SV_PROT_WRITE,
                                    SV_MAP_PRIVATE | SV_MAP_ANONYMOUS, -1, 0);
    if (addr < 0 && addr >= -4095)
        return NULL;
    struct vfd_slot *cand = (struct vfd_slot *)(uintptr_t)addr;
    struct vfd_slot *expected = NULL;
    if (!__atomic_compare_exchange_n(&g_vfds, &expected, cand, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        svbox_internal_munmap(cand, bytes);
        return expected;
    }
    hook_note_internal((uintptr_t)cand, bytes);
    return cand;
}

static void vfs_vfd_record_full(int fd, const char *guest_path, uint8_t ns_kind,
                                uint8_t ksu_kind, int16_t ptmx_ptn)
{
    if (fd < 0 || !guest_path || !guest_path[0])
        return;
    struct vfd_slot *vfds = vfd_ensure_table();
    if (!vfds)
        return;
    char norm[VFD_PATH_MAX];
    if (!strncmp(guest_path, "/proc/self/", 11)) {
        vfs_proc_format_path(norm, current_id(__NR_getpid), 0);
        size_t bl = strlen(norm);
        size_t tl = strlen(guest_path + 10);
        if (bl + tl < sizeof(norm))
            memcpy(norm + bl, guest_path + 10, tl + 1);
    } else if (!strncmp(guest_path, "/proc/thread-self/", 18)) {
        vfs_proc_format_path(norm, current_id(__NR_getpid), current_id(__NR_gettid));
        size_t bl = strlen(norm);
        size_t tl = strlen(guest_path + 17);
        if (bl + tl < sizeof(norm))
            memcpy(norm + bl, guest_path + 17, tl + 1);
    } else {
        size_t l = strlen(guest_path);
        if (l >= sizeof(norm)) l = sizeof(norm) - 1;
        memcpy(norm, guest_path, l);
        norm[l] = '\0';
    }
    uint8_t is_proc = (!strncmp(norm, "/proc/", 6)) ? 1 : 0;

    vfd_lock();
    int free_idx = -1;
    for (unsigned i = 0; i < VFD_MAX; i++) {
        if (vfds[i].path[0] && vfds[i].fd == fd) {
            int was_ptmx = vfds[i].ptmx_ptn >= 0;
            int now_ptmx = ptmx_ptn >= 0;
            int was_ksu = vfds[i].ksu_kind != 0;
            int now_ksu = ksu_kind != 0;
            vfds[i].is_procfs = is_proc;
            vfds[i].ns_kind = ns_kind;
            vfds[i].ksu_kind = ksu_kind;
            vfds[i].ptmx_ptn = ptmx_ptn;
            strcpy(vfds[i].path, norm);
            if (was_ptmx && !now_ptmx)
                __atomic_fetch_sub(&g_vfd_ptmx_active, 1u, __ATOMIC_RELEASE);
            else if (!was_ptmx && now_ptmx)
                __atomic_fetch_add(&g_vfd_ptmx_active, 1u, __ATOMIC_RELEASE);
            if (was_ksu && !now_ksu)
                __atomic_fetch_sub(&g_vfd_ksu_active, 1u, __ATOMIC_RELEASE);
            else if (!was_ksu && now_ksu)
                __atomic_fetch_add(&g_vfd_ksu_active, 1u, __ATOMIC_RELEASE);
            vfd_unlock();
            return;
        }
        if (!vfds[i].path[0] && free_idx < 0)
            free_idx = (int)i;
    }
    if (free_idx >= 0) {
        vfds[free_idx].fd = fd;
        vfds[free_idx].is_procfs = is_proc;
        vfds[free_idx].ns_kind = ns_kind;
        vfds[free_idx].ksu_kind = ksu_kind;
        vfds[free_idx].ptmx_ptn = ptmx_ptn;
        strcpy(vfds[free_idx].path, norm);
        __atomic_fetch_add(&g_vfd_active, 1u, __ATOMIC_RELEASE);
        if (ptmx_ptn >= 0)
            __atomic_fetch_add(&g_vfd_ptmx_active, 1u, __ATOMIC_RELEASE);
        if (ksu_kind != 0)
            __atomic_fetch_add(&g_vfd_ksu_active, 1u, __ATOMIC_RELEASE);
    }
    vfd_unlock();
}

static void vfs_vfd_record_ex(int fd, const char *guest_path, uint8_t ns_kind)
{
    vfs_vfd_record_full(fd, guest_path, ns_kind, 0, -1);
}

void vfs_vfd_record_ksu(int fd, uint8_t ksu_kind)
{
    const char *name = (ksu_kind == 2u) ? "anon_inode:[ksu_driver_su]" : "anon_inode:[ksu_driver]";
    vfs_vfd_record_full(fd, name, 0, ksu_kind, -1);
}

void vfs_vfd_record(int fd, const char *guest_path)
{
    vfs_vfd_record_ex(fd, guest_path, 0);
}

void vfs_vfd_record_ns(int fd, const char *guest_path, uint8_t ns_kind)
{
    vfs_vfd_record_ex(fd, guest_path, ns_kind);
}

void vfs_vfd_close(int fd)
{
    if (fd < 0)
        return;
    ns_net_on_close(fd);
    vpty_on_close(fd);
    if (!__atomic_load_n(&g_vfd_active, __ATOMIC_ACQUIRE))
        return;
    vfd_lock();
    for (unsigned i = 0; i < VFD_MAX; i++) {
        if (g_vfds[i].path[0] && g_vfds[i].fd == fd) {
            if (g_vfds[i].ptmx_ptn >= 0)
                __atomic_fetch_sub(&g_vfd_ptmx_active, 1u, __ATOMIC_RELEASE);
            if (g_vfds[i].ksu_kind != 0)
                __atomic_fetch_sub(&g_vfd_ksu_active, 1u, __ATOMIC_RELEASE);
            g_vfds[i].path[0] = '\0';
            g_vfds[i].fd = -1;
            g_vfds[i].ksu_kind = 0;
            g_vfds[i].ptmx_ptn = -1;
            __atomic_fetch_sub(&g_vfd_active, 1u, __ATOMIC_RELEASE);
            break;
        }
    }
    vfd_unlock();
}

void vfs_vfd_close_range(unsigned first, unsigned last)
{
    vpty_on_close_range(first, last);
    if (first > last || !__atomic_load_n(&g_vfd_active, __ATOMIC_ACQUIRE))
        return;
    vfd_lock();
    for (unsigned i = 0; i < VFD_MAX; i++) {
        if (g_vfds[i].path[0] && g_vfds[i].fd >= 0 &&
            (unsigned)g_vfds[i].fd >= first && (unsigned)g_vfds[i].fd <= last) {
            if (g_vfds[i].ptmx_ptn >= 0)
                __atomic_fetch_sub(&g_vfd_ptmx_active, 1u, __ATOMIC_RELEASE);
            if (g_vfds[i].ksu_kind != 0)
                __atomic_fetch_sub(&g_vfd_ksu_active, 1u, __ATOMIC_RELEASE);
            g_vfds[i].path[0] = '\0';
            g_vfds[i].fd = -1;
            g_vfds[i].ksu_kind = 0;
            g_vfds[i].ptmx_ptn = -1;
            __atomic_fetch_sub(&g_vfd_active, 1u, __ATOMIC_RELEASE);
        }
    }
    vfd_unlock();
}

void vfs_vfd_dup(int oldfd, int newfd)
{
    if (oldfd < 0 || newfd < 0 || oldfd == newfd)
        return;
    vpty_on_dup(oldfd, newfd);
    if (!__atomic_load_n(&g_vfd_active, __ATOMIC_ACQUIRE))
        return;
    char copy[VFD_PATH_MAX];
    copy[0] = '\0';
    uint8_t ns_k = 0;
    uint8_t ksu_k = 0;
    int16_t ptn = -1;
    vfd_lock();
    for (unsigned i = 0; i < VFD_MAX; i++) {
        if (g_vfds[i].path[0] && g_vfds[i].fd == oldfd) {
            strcpy(copy, g_vfds[i].path);
            ns_k = g_vfds[i].ns_kind;
            ksu_k = g_vfds[i].ksu_kind;
            ptn = g_vfds[i].ptmx_ptn;
            break;
        }
    }
    vfd_unlock();
    if (copy[0])
        vfs_vfd_record_full(newfd, copy, ns_k, ksu_k, ptn);
    else
        vfs_vfd_close(newfd);
}

int vfs_vfd_guest_path(int fd, char *out, size_t cap)
{
    if (fd < 0 || !out || !cap || !__atomic_load_n(&g_vfd_active, __ATOMIC_ACQUIRE))
        return -1;
    vfd_lock();
    for (unsigned i = 0; i < VFD_MAX; i++) {
        if (g_vfds[i].path[0] && g_vfds[i].fd == fd) {
            size_t l = strlen(g_vfds[i].path);
            if (l >= cap) l = cap - 1;
            memcpy(out, g_vfds[i].path, l);
            out[l] = '\0';
            vfd_unlock();
            return 0;
        }
    }
    vfd_unlock();
    return -1;
}

void vfs_vfd_fix_fstat(int fd, void *stat_buf)
{
    if (fd < 0 || !stat_buf || !__atomic_load_n(&g_vfd_active, __ATOMIC_ACQUIRE))
        return;
    int is_proc = 0;
    vfd_lock();
    for (unsigned i = 0; i < VFD_MAX; i++) {
        if (g_vfds[i].path[0] && g_vfds[i].fd == fd) {
            is_proc = g_vfds[i].is_procfs;
            break;
        }
    }
    vfd_unlock();
    if (!is_proc)
        return;
    struct stat *st = (struct stat *)stat_buf;
    st->st_mode = (st->st_mode & ~07777u) | 0444u;
    st->st_size = 0;
    st->st_blocks = 0;
}

int vfs_vfd_is_procfs(int fd)
{
    if (fd < 0 || !__atomic_load_n(&g_vfd_active, __ATOMIC_ACQUIRE))
        return 0;
    int is_proc = 0;
    vfd_lock();
    for (unsigned i = 0; i < VFD_MAX; i++) {
        if (g_vfds[i].path[0] && g_vfds[i].fd == fd) {
            is_proc = g_vfds[i].is_procfs;
            break;
        }
    }
    vfd_unlock();
    return is_proc;
}

uint8_t vfs_vfd_ns_kind(int fd)
{
    if (fd < 0 || !__atomic_load_n(&g_vfd_active, __ATOMIC_ACQUIRE))
        return 0;
    uint8_t kind = 0;
    vfd_lock();
    for (unsigned i = 0; i < VFD_MAX; i++) {
        if (g_vfds[i].path[0] && g_vfds[i].fd == fd) {
            kind = g_vfds[i].ns_kind;
            break;
        }
    }
    vfd_unlock();
    return kind;
}

uint8_t vfs_vfd_ksu_kind(int fd)
{
    if (fd < 0 || !__atomic_load_n(&g_vfd_ksu_active, __ATOMIC_ACQUIRE))
        return 0;
    uint8_t kind = 0;
    vfd_lock();
    for (unsigned i = 0; i < VFD_MAX; i++) {
        if (g_vfds[i].path[0] && g_vfds[i].fd == fd) {
            kind = g_vfds[i].ksu_kind;
            break;
        }
    }
    vfd_unlock();
    return kind;
}

/* ---- Cross-process shared PTY state table (restricted-sandbox compat) ----
 * Under strict app-sandbox LSM policies, allowxperm denies TIOCGPGRP, TIOCGSID,
 * TCSETSF, TCFLSH, TIOCOUTQ, ptm TIOCGWINSZ, and ptm FIONREAD with -EACCES,
 * and denies kworker->sandbox signal delivery from n_tty isig() (Ctrl-C/Quit/Z)
 * even though caller-context kill() and TIOCSWINSZ succeed natively.
 * Share a lazy 4 KiB MAP_SHARED table under mount_scratch/glue_dir so all
 * container processes (master + slave + /dev/tty) share exact sid/fg_pgrp/winsize. */
#define SV_PTY_MAGIC     0x50545931u /* "PTY1" */
#define SV_PTY_SLOTS     120u
#define SV_PTY_F_WINSZ   1u
#define SV_PTY_F_PROBED  2u
#define SV_PTY_F_KBLOCK  4u

struct svbox_pty_slot {
    int32_t  ptn;
    int32_t  sid;
    int32_t  fg_pgrp;
    uint16_t ws_row;
    uint16_t ws_col;
    uint16_t ws_xpixel;
    uint16_t ws_ypixel;
    uint32_t flags;
    uint32_t pad;
};

struct svbox_pty_table {
    uint32_t magic;
    uint32_t lock;
    struct svbox_pty_slot slots[SV_PTY_SLOTS];
};

static struct svbox_pty_table *g_ptytab;

static inline void ptytab_lock(struct svbox_pty_table *t)
{
    int spins = 0;
    while (__atomic_exchange_n(&t->lock, 1u, __ATOMIC_ACQUIRE) != 0) {
        if (++spins > 1000) {
            raw_syscall(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
            spins = 0;
        }
    }
}

static inline void ptytab_unlock(struct svbox_pty_table *t)
{
    __atomic_store_n(&t->lock, 0u, __ATOMIC_RELEASE);
}

static struct svbox_pty_table *ptytab_ensure(void)
{
    struct svbox_pty_table *t = __atomic_load_n(&g_ptytab, __ATOMIC_ACQUIRE);
    if (t)
        return t;
    if (g_payload_config.isolate)
        return NULL;
    const char *base = g_payload_config.mount_scratch[0] ? g_payload_config.mount_scratch
                     : (g_payload_config.glue_dir[0] ? g_payload_config.glue_dir : NULL);
    if (!base)
        return NULL;
    size_t bl = strlen(base);
    if (bl == 0 || bl + 16 >= CONFIG_MAX_PATH)
        return NULL;
    char path[CONFIG_MAX_PATH];
    memcpy(path, base, bl);
    if (path[bl - 1] == '/') bl--;
    memcpy(path + bl, "/.svbox_ptytab", 15);

    long fd = raw_syscall(__NR_openat, AT_FDCWD, (long)path,
                          O_RDWR | O_CREAT | O_CLOEXEC, 0600, 0, 0);
    if (fd < 0)
        return NULL;
    struct stat st;
    if (raw_syscall(__NR_fstat, fd, (long)&st, 0, 0, 0, 0) < 0 || st.st_size < 4096) {
        if (raw_syscall(__NR_ftruncate, fd, 4096, 0, 0, 0, 0) < 0) {
            raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
            return NULL;
        }
    }
    long addr = svbox_internal_mmap(4096, SV_PROT_READ | SV_PROT_WRITE,
                                    1 /* MAP_SHARED */, (int)fd, 0);
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    if (addr < 0 && addr >= -4095)
        return NULL;
    struct svbox_pty_table *cand = (struct svbox_pty_table *)(uintptr_t)addr;
    hook_note_internal((uintptr_t)cand, 4096);

    uint32_t zero = 0;
    if (__atomic_compare_exchange_n(&cand->magic, &zero, 1u, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        for (unsigned i = 0; i < SV_PTY_SLOTS; i++)
            cand->slots[i].ptn = -1;
        __atomic_store_n(&cand->lock, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&cand->magic, SV_PTY_MAGIC, __ATOMIC_RELEASE);
    } else {
        for (int spin = 0; spin < 10000; spin++) {
            uint32_t m = __atomic_load_n(&cand->magic, __ATOMIC_ACQUIRE);
            if (m == SV_PTY_MAGIC) break;
            raw_syscall(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
        }
    }

    struct svbox_pty_table *exp = NULL;
    if (!__atomic_compare_exchange_n(&g_ptytab, &exp, cand, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        raw_syscall(__NR_munmap, (long)cand, 4096, 0, 0, 0, 0);
        return exp;
    }
    return cand;
}

static struct svbox_pty_slot *ptytab_find_ptn_locked(struct svbox_pty_table *t, int ptn, int create)
{
    if (ptn < 0)
        return NULL;
    unsigned start = (unsigned)ptn % SV_PTY_SLOTS;
    int free_idx = -1;
    for (unsigned i = 0; i < SV_PTY_SLOTS; i++) {
        unsigned idx = (start + i) % SV_PTY_SLOTS;
        if (t->slots[idx].ptn == ptn)
            return &t->slots[idx];
        if (t->slots[idx].ptn < 0 && free_idx < 0)
            free_idx = (int)idx;
    }
    if (!create)
        return NULL;
    unsigned target = free_idx >= 0 ? (unsigned)free_idx : start;
    memset(&t->slots[target], 0, sizeof(t->slots[target]));
    t->slots[target].ptn = ptn;
    return &t->slots[target];
}

static struct svbox_pty_slot *ptytab_find_sid_locked(struct svbox_pty_table *t, int32_t sid)
{
    if (sid <= 0)
        return NULL;
    for (unsigned i = 0; i < SV_PTY_SLOTS; i++) {
        if (t->slots[i].ptn >= 0 && t->slots[i].sid == sid)
            return &t->slots[i];
    }
    return NULL;
}

static int vfs_vfd_ptmx_ptn(int fd)
{
    if (fd < 0 || !__atomic_load_n(&g_vfd_ptmx_active, __ATOMIC_RELAXED))
        return -1;
    int ptn = -1;
    vfd_lock();
    if (g_vfds) {
        for (unsigned i = 0; i < VFD_MAX; i++) {
            if (g_vfds[i].path[0] && g_vfds[i].fd == fd) {
                ptn = g_vfds[i].ptmx_ptn;
                break;
            }
        }
    }
    vfd_unlock();
    return ptn;
}

/* Resolve fd to its Unix98 PTY number (>= 0), or -2 if fd is /dev/tty (5:0),
 * or -1 if fd is not a PTY/controlling-tty. */
static int pty_resolve_fd(int fd)
{
    int ptn = vfs_vfd_ptmx_ptn(fd);
    if (ptn >= 0)
        return ptn;
    struct stat st;
    long sr = raw_syscall(__NR_fstat, fd, (long)&st, 0, 0, 0, 0);
    if (sr == 0) {
        if ((st.st_mode & S_IFMT) != 0020000u /* S_IFCHR */)
            return -1;
        unsigned maj = (unsigned)(((st.st_rdev >> 8) & 0xfffu) |
                                  ((unsigned)(st.st_rdev >> 32) & ~0xfffu));
        unsigned min = (unsigned)((st.st_rdev & 0xffu) |
                                  ((unsigned)(st.st_rdev >> 12) & ~0xffu));
        if (maj >= 136u && maj <= 143u)
            return (int)min;
        if (maj == 5u && min == 0u)
            return -2; /* /dev/tty */
        if (maj == 5u && min == 2u) {
            int n = -1;
            if (raw_syscall(__NR_ioctl, fd, 0x80045430UL /* TIOCGPTN */,
                            (long)&n, 0, 0, 0) == 0 && n >= 0)
                return n;
        }
        return -1;
    }
    if (sr == -EACCES) {
        int n = -1;
        if (raw_syscall(__NR_ioctl, fd, 0x80045430UL /* TIOCGPTN */,
                        (long)&n, 0, 0, 0) == 0 && n >= 0)
            return n;
    }
    return -1;
}

static int g_pty_write_trap_installed;

static void pty_maybe_install_write_trap(int ptmx_fd)
{
    if (!g_payload_config.seccomp_backstop || g_payload_config.isolate)
        return;
    if (__atomic_load_n(&g_pty_write_trap_installed, __ATOMIC_ACQUIRE))
        return;
    int dummy = 0;
    long gpr = raw_syscall(__NR_ioctl, ptmx_fd, 0x540fUL /* TIOCGPGRP */,
                           (long)&dummy, 0, 0, 0);
    if (gpr != -EACCES) {
        __atomic_store_n(&g_pty_write_trap_installed, 1, __ATOMIC_RELEASE);
        return;
    }
    if (__atomic_exchange_n(&g_pty_write_trap_installed, 1, __ATOMIC_ACQ_REL))
        return;
    struct { uint16_t code; uint8_t jt, jf; uint32_t k; } f[] = {
        { 0x20, 0, 0, 0 },                     /* 0: ld nr */
        { 0x15, 0, 7, 64u },                   /* 1: jeq __NR_write -> 2, else 9 */
        { 0x20, 0, 0, 36 },                    /* 2: ld args[2].hi (count >> 32) */
        { 0x15, 0, 5, 0u },                    /* 3: jeq 0 -> 4, else 9 */
        { 0x20, 0, 0, 32 },                    /* 4: ld args[2].lo (count) */
        { 0x25, 3, 0, 64u },                   /* 5: jgt 64 -> 9, else 6 */
        { 0x20, 0, 0, 12 },                    /* 6: ld ip.hi */
        { 0x15, 1, 0, 0x3fu },                 /* 7: jeq 0x3f -> 9, else 8 */
        { 0x06, 0, 0, 0x00030000u | 0xffffu }, /* 8: ret TRAP | BACKSTOP_TRAP_DATA */
        { 0x06, 0, 0, 0x7fff0000u },           /* 9: ret ALLOW */
    };
    struct { uint16_t len; void *filter; } prog = { 10, f };
    long rc = raw_syscall(__NR_seccomp, 1 /* SECCOMP_SET_MODE_FILTER */,
                          1 /* SECCOMP_FILTER_FLAG_TSYNC */, (long)&prog, 0, 0, 0);
    if (rc < 0)
        raw_syscall(__NR_seccomp, 1 /* SECCOMP_SET_MODE_FILTER */,
                    0, (long)&prog, 0, 0, 0);
}

void vfs_pty_on_ptmx_open(int fd, int ptn)
{
    if (fd < 0 || ptn < 0 || ptn > 32767)
        return;
    vfs_vfd_record_full(fd, "/dev/ptmx", 0, 0, (int16_t)ptn);
    pty_maybe_install_write_trap(fd);
    struct svbox_pty_table *t = ptytab_ensure();
    if (!t)
        return;
    ptytab_lock(t);
    struct svbox_pty_slot *s = ptytab_find_ptn_locked(t, ptn, 1);
    if (s) {
        s->sid = 0;
        s->fg_pgrp = 0;
        s->ws_row = 0;
        s->ws_col = 0;
        s->ws_xpixel = 0;
        s->ws_ypixel = 0;
        s->flags = 0;
    }
    ptytab_unlock(t);
}

void vfs_pty_on_pts_open(int fd, int flags)
{
    if (fd < 0 || (flags & O_NOCTTY))
        return;
    long pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    long sid = raw_syscall(__NR_getsid, 0, 0, 0, 0, 0, 0);
    if (pid <= 0 || sid != pid)
        return;
    int ptn = pty_resolve_fd(fd);
    if (ptn < 0)
        return;
    struct svbox_pty_table *t = ptytab_ensure();
    if (!t)
        return;
    long pg = raw_syscall(__NR_getpgid, 0, 0, 0, 0, 0, 0);
    ptytab_lock(t);
    struct svbox_pty_slot *s = ptytab_find_ptn_locked(t, ptn, 1);
    if (s) {
        s->sid = (int32_t)sid;
        s->fg_pgrp = (int32_t)(pg > 0 ? pg : pid);
    }
    ptytab_unlock(t);
}

long vfs_pty_ioctl_post(int fd, unsigned long req, long arg, long rc)
{
    if (fd < 0)
        return rc;
    uint32_t cmd = (uint32_t)req;
    /* Fast exit for non-TTY ioctls (Linux TTY ioctls are 0x5400..0x54ff). */
    if ((cmd & 0xff00u) != 0x5400u)
        return rc;

    if (rc == 0) {
        if (cmd == 0x540eu /* TIOCSCTTY */) {
            int ptn = pty_resolve_fd(fd);
            if (ptn >= 0) {
                struct svbox_pty_table *t = ptytab_ensure();
                if (t) {
                    long sid = raw_syscall(__NR_getsid, 0, 0, 0, 0, 0, 0);
                    long pg = raw_syscall(__NR_getpgid, 0, 0, 0, 0, 0, 0);
                    ptytab_lock(t);
                    struct svbox_pty_slot *s = ptytab_find_ptn_locked(t, ptn, 1);
                    if (s) {
                        if (sid > 0) s->sid = (int32_t)sid;
                        if (pg > 0) s->fg_pgrp = (int32_t)pg;
                    }
                    ptytab_unlock(t);
                }
            }
        } else if (cmd == 0x5410u /* TIOCSPGRP */ && arg != 0) {
            int32_t pg = 0;
            memcpy(&pg, (const void *)(uintptr_t)arg, sizeof(pg));
            if (pg > 0) {
                int ptn = pty_resolve_fd(fd);
                struct svbox_pty_table *t = (ptn >= 0 || ptn == -2) ? ptytab_ensure() : NULL;
                if (t) {
                    int32_t sid = (ptn == -2) ? (int32_t)raw_syscall(__NR_getsid, 0, 0, 0, 0, 0, 0) : 0;
                    ptytab_lock(t);
                    struct svbox_pty_slot *s = (ptn >= 0) ? ptytab_find_ptn_locked(t, ptn, 1)
                                                          : ptytab_find_sid_locked(t, sid);
                    if (s)
                        s->fg_pgrp = pg;
                    ptytab_unlock(t);
                }
            }
        } else if (cmd == 0x5414u /* TIOCSWINSZ */ && arg != 0) {
            uint16_t ws[4];
            memcpy(ws, (const void *)(uintptr_t)arg, sizeof(ws));
            int ptn = pty_resolve_fd(fd);
            struct svbox_pty_table *t = (ptn >= 0 || ptn == -2) ? ptytab_ensure() : NULL;
            if (t) {
                int32_t sid = (ptn == -2) ? (int32_t)raw_syscall(__NR_getsid, 0, 0, 0, 0, 0, 0) : 0;
                ptytab_lock(t);
                struct svbox_pty_slot *s = (ptn >= 0) ? ptytab_find_ptn_locked(t, ptn, 1)
                                                      : ptytab_find_sid_locked(t, sid);
                if (s) {
                    s->ws_row = ws[0];
                    s->ws_col = ws[1];
                    s->ws_xpixel = ws[2];
                    s->ws_ypixel = ws[3];
                    s->flags |= SV_PTY_F_WINSZ;
                }
                ptytab_unlock(t);
            }
        }
        return rc;
    }

    if (rc != -EACCES)
        return rc;

    if (cmd == 0x5404u /* TCSETSF */)
        return raw_syscall(__NR_ioctl, fd, 0x5403UL /* TCSETSW */, arg, 0, 0, 0);

    if (cmd == 0x541bu /* FIONREAD */ && arg != 0) {
        int ptn = -1;
        if (raw_syscall(__NR_ioctl, fd, 0x80045430UL /* TIOCGPTN */,
                        (long)&ptn, 0, 0, 0) == 0 && ptn >= 0) {
            struct { int fd; short events; short revents; } pfd = { fd, 0x0001 /* POLLIN */, 0 };
            struct { long tv_sec; long tv_nsec; } zts = { 0, 0 };
            long pr = raw_syscall(__NR_ppoll, (long)&pfd, 1, (long)&zts, 0, 0, 0);
            int avail = (pr > 0 && (pfd.revents & 0x0001)) ? 1 : 0;
            memcpy((void *)(uintptr_t)arg, &avail, sizeof(avail));
            return 0;
        }
        return rc;
    }

    unsigned char tios[64];
    if (raw_syscall(__NR_ioctl, fd, 0x5401UL /* TCGETS */, (long)tios, 0, 0, 0) != 0)
        return rc;

    if (cmd == 0x540bu /* TCFLSH */)
        return 0;

    if (cmd == 0x5411u /* TIOCOUTQ */ && arg != 0) {
        int zero = 0;
        memcpy((void *)(uintptr_t)arg, &zero, sizeof(zero));
        return 0;
    }

    if (cmd == 0x5413u /* TIOCGWINSZ */ && arg != 0) {
        uint16_t ws[4] = { 24u, 80u, 0u, 0u };
        int ptn = pty_resolve_fd(fd);
        struct svbox_pty_table *t = (ptn >= 0 || ptn == -2) ? ptytab_ensure() : NULL;
        if (t) {
            int32_t sid = (ptn == -2) ? (int32_t)raw_syscall(__NR_getsid, 0, 0, 0, 0, 0, 0) : 0;
            ptytab_lock(t);
            struct svbox_pty_slot *s = (ptn >= 0) ? ptytab_find_ptn_locked(t, ptn, 0)
                                                  : ptytab_find_sid_locked(t, sid);
            if (s && (s->flags & SV_PTY_F_WINSZ)) {
                ws[0] = s->ws_row;
                ws[1] = s->ws_col;
                ws[2] = s->ws_xpixel;
                ws[3] = s->ws_ypixel;
            }
            ptytab_unlock(t);
        }
        memcpy((void *)(uintptr_t)arg, ws, sizeof(ws));
        return 0;
    }

    if (cmd == 0x540fu /* TIOCGPGRP */ && arg != 0) {
        int32_t pg = 0;
        int ptn = pty_resolve_fd(fd);
        struct svbox_pty_table *t = (ptn >= 0 || ptn == -2) ? ptytab_ensure() : NULL;
        if (t) {
            int32_t sid = (ptn == -2) ? (int32_t)raw_syscall(__NR_getsid, 0, 0, 0, 0, 0, 0) : 0;
            ptytab_lock(t);
            struct svbox_pty_slot *s = (ptn >= 0) ? ptytab_find_ptn_locked(t, ptn, 0)
                                                  : ptytab_find_sid_locked(t, sid);
            if (s && s->fg_pgrp > 0)
                pg = s->fg_pgrp;
            ptytab_unlock(t);
        }
        if (pg <= 0)
            pg = (int32_t)raw_syscall(__NR_getpgid, 0, 0, 0, 0, 0, 0);
        memcpy((void *)(uintptr_t)arg, &pg, sizeof(pg));
        return 0;
    }

    if (cmd == 0x5429u /* TIOCGSID */ && arg != 0) {
        int32_t sid = 0;
        int ptn = pty_resolve_fd(fd);
        struct svbox_pty_table *t = (ptn >= 0 || ptn == -2) ? ptytab_ensure() : NULL;
        if (t) {
            int32_t mysid = (ptn == -2) ? (int32_t)raw_syscall(__NR_getsid, 0, 0, 0, 0, 0, 0) : 0;
            ptytab_lock(t);
            struct svbox_pty_slot *s = (ptn >= 0) ? ptytab_find_ptn_locked(t, ptn, 0)
                                                  : ptytab_find_sid_locked(t, mysid);
            if (s && s->sid > 0)
                sid = s->sid;
            ptytab_unlock(t);
        }
        if (sid <= 0)
            sid = (int32_t)raw_syscall(__NR_getsid, 0, 0, 0, 0, 0, 0);
        memcpy((void *)(uintptr_t)arg, &sid, sizeof(sid));
        return 0;
    }

    return rc;
}

void vfs_pty_write_post(int fd, const void *buf, long written)
{
    if (!__atomic_load_n(&g_vfd_ptmx_active, __ATOMIC_RELAXED))
        return;
    if (!buf || written <= 0 || written > 256)
        return;
    int ptn = vfs_vfd_ptmx_ptn(fd);
    if (ptn < 0)
        return;

    const unsigned char *p = (const unsigned char *)buf;
    int has_ctrl = 0;
    for (long i = 0; i < written; i++) {
        unsigned char c = p[i];
        if (c != 0 && ((c < 0x20u && c != '\r' && c != '\n' && c != '\t' && c != 0x1bu) || c == 0x7fu)) {
            has_ctrl = 1;
            break;
        }
    }
    if (!has_ctrl)
        return;

    struct svbox_pty_table *t = ptytab_ensure();
    if (!t)
        return;

    int32_t fg = 0;
    uint32_t flags = 0;
    ptytab_lock(t);
    struct svbox_pty_slot *s = ptytab_find_ptn_locked(t, ptn, 0);
    if (s) {
        fg = s->fg_pgrp;
        flags = s->flags;
    }
    ptytab_unlock(t);
    if (!s || fg <= 0)
        return;

    if (!(flags & SV_PTY_F_PROBED)) {
        int dummy = 0;
        long gpr = raw_syscall(__NR_ioctl, fd, 0x540fUL /* TIOCGPGRP */, (long)&dummy, 0, 0, 0);
        uint32_t add = SV_PTY_F_PROBED | (gpr == -EACCES ? SV_PTY_F_KBLOCK : 0u);
        ptytab_lock(t);
        s = ptytab_find_ptn_locked(t, ptn, 0);
        if (s) {
            s->flags |= add;
            flags = s->flags;
        }
        ptytab_unlock(t);
    }
    if (!(flags & SV_PTY_F_KBLOCK))
        return;

    unsigned char tios[64];
    if (raw_syscall(__NR_ioctl, fd, 0x5401UL /* TCGETS */, (long)tios, 0, 0, 0) != 0)
        return;
    uint32_t lflag = 0;
    memcpy(&lflag, tios + 12, sizeof(lflag));
    if (!(lflag & 0x0001u /* ISIG */))
        return;
    unsigned char vintr = tios[17 + 0];
    unsigned char vquit = tios[17 + 1];
    unsigned char vsusp = tios[17 + 10];
    for (long i = 0; i < written; i++) {
        unsigned char c = p[i];
        int sig = 0;
        if (vintr && c == vintr) sig = 2;      /* SIGINT */
        else if (vquit && c == vquit) sig = 3; /* SIGQUIT */
        else if (vsusp && c == vsusp) sig = 20;/* SIGTSTP */
        if (sig)
            raw_syscall(__NR_kill, -(long)fg, sig, 0, 0, 0, 0);
    }
}

