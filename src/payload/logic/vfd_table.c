/* SPDX-License-Identifier: MIT */
/* Virtualized procfs/sysfs/ro-map FD guest-path tracking table. */
#include "vfs_procfs_internal.h"
#include "ns_domain.h"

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
    char path[VFD_PATH_MAX];
};
static struct vfd_slot *g_vfds;
static unsigned g_vfd_active;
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

static void vfs_vfd_record_ex(int fd, const char *guest_path, uint8_t ns_kind)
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
            vfds[i].is_procfs = is_proc;
            vfds[i].ns_kind = ns_kind;
            strcpy(vfds[i].path, norm);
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
        strcpy(vfds[free_idx].path, norm);
        __atomic_fetch_add(&g_vfd_active, 1u, __ATOMIC_RELEASE);
    }
    vfd_unlock();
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
    if (!__atomic_load_n(&g_vfd_active, __ATOMIC_ACQUIRE))
        return;
    vfd_lock();
    for (unsigned i = 0; i < VFD_MAX; i++) {
        if (g_vfds[i].path[0] && g_vfds[i].fd == fd) {
            g_vfds[i].path[0] = '\0';
            g_vfds[i].fd = -1;
            __atomic_fetch_sub(&g_vfd_active, 1u, __ATOMIC_RELEASE);
            break;
        }
    }
    vfd_unlock();
}

void vfs_vfd_close_range(unsigned first, unsigned last)
{
    if (first > last || !__atomic_load_n(&g_vfd_active, __ATOMIC_ACQUIRE))
        return;
    vfd_lock();
    for (unsigned i = 0; i < VFD_MAX; i++) {
        if (g_vfds[i].path[0] && g_vfds[i].fd >= 0 &&
            (unsigned)g_vfds[i].fd >= first && (unsigned)g_vfds[i].fd <= last) {
            g_vfds[i].path[0] = '\0';
            g_vfds[i].fd = -1;
            __atomic_fetch_sub(&g_vfd_active, 1u, __ATOMIC_RELEASE);
        }
    }
    vfd_unlock();
}

void vfs_vfd_dup(int oldfd, int newfd)
{
    if (oldfd < 0 || newfd < 0 || oldfd == newfd)
        return;
    if (!__atomic_load_n(&g_vfd_active, __ATOMIC_ACQUIRE))
        return;
    char copy[VFD_PATH_MAX];
    copy[0] = '\0';
    uint8_t ns_k = 0;
    vfd_lock();
    for (unsigned i = 0; i < VFD_MAX; i++) {
        if (g_vfds[i].path[0] && g_vfds[i].fd == oldfd) {
            strcpy(copy, g_vfds[i].path);
            ns_k = g_vfds[i].ns_kind;
            break;
        }
    }
    vfd_unlock();
    if (copy[0])
        vfs_vfd_record_ex(newfd, copy, ns_k);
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

