/* SPDX-License-Identifier: MIT */
/* Per-container shared state (container_state.h): the mount table of
 * emulated mounts (R4) with the /proc/<pid>/mounts and mountinfo views of
 * it, and the owner database (R5) that stat reports and chown/chmod and
 * file creation keep up to date. Both are mapped once per process, on
 * first use, from their inherited FDs. */
#include <asm/unistd.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "config.h"
#include "container_state.h"
#include "fake_ids.h"
#include "hook_runtime.h"
#include "host_syscall.h"
#include "payload_util.h"

#define PROT_READ_  SV_PROT_READ
#define PROT_WRITE_ SV_PROT_WRITE
#define MAP_SHARED_ SV_MAP_SHARED
#define AT_FDCWD_ (-100)
#define AT_SYMLINK_NOFOLLOW_ 0x100
#define AT_REMOVEDIR_ 0x200
#define O_RDONLY_ 0
#define O_DIRECTORY_ 040000
#define O_NOFOLLOW_ 0100000
#define O_CLOEXEC_ 02000000
#define S_IFMT_ 0170000
#define S_IFDIR_ 0040000
#define MS_RDONLY_ 1u
#define MS_NOSUID_ 2u
#define MS_NODEV_ 4u
#define MS_NOEXEC_ 8u

/* ---------------------------------------------------------------- mapping */
/* state: 0 not tried, 2 mapped, 3 failed (no retry). */
static void *map_shared(int fd, size_t size, int *state, void **slot)
{
    int s = __atomic_load_n(state, __ATOMIC_ACQUIRE);
    if (s == 2)
        return __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (s == 3 || fd < 0 || !size)
        return NULL;
    long p = svbox_internal_mmap(size, PROT_READ_ | PROT_WRITE_, MAP_SHARED_, fd, 0);
    if (p < 0 && p > -4096) {
        __atomic_store_n(state, 3, __ATOMIC_RELEASE);
        return NULL;
    }
    void *expected = NULL;
    if (!__atomic_compare_exchange_n(slot, &expected, (void *)p, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        svbox_internal_munmap((void *)p, size); /* a racing thread won */
        p = (long)expected;
    } else {
        hook_note_internal((uintptr_t)p, size);
    }
    __atomic_store_n(state, 2, __ATOMIC_RELEASE);
    return (void *)p;
}

/* A writer that died holding a lock must not stop the container: after a
 * long wait the lock is taken over. */
static void spin_lock(uint32_t *lock)
{
    for (unsigned long spins = 0;; spins++) {
        uint32_t free_value = 0;
        if (__atomic_compare_exchange_n(lock, &free_value, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return;
        if (spins > 200000) {
            __atomic_store_n(lock, 1, __ATOMIC_SEQ_CST);
            return;
        }
        raw_syscall(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
    }
}
static void spin_unlock(uint32_t *lock) { __atomic_store_n(lock, 0, __ATOMIC_RELEASE); }

static void write_begin(uint32_t *lock, uint32_t *version)
{
    spin_lock(lock);
    __atomic_store_n(version, *version | 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}
static void write_end(uint32_t *lock, uint32_t *version)
{
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(version, (*version | 1) + 1, __ATOMIC_RELEASE);
    spin_unlock(lock);
}
static uint32_t read_begin(uint32_t *lock, uint32_t *version)
{
    for (unsigned long spins = 0;; spins++) {
        uint32_t v = __atomic_load_n(version, __ATOMIC_ACQUIRE);
        if (!(v & 1))
            return v;
        if (spins > 200000) {
            /* A writer died holding the seqlock: advance past the odd version
             * and release the writer lock so readers never hang forever. */
            if (__atomic_compare_exchange_n(version, &v, v + 1, 0,
                                            __ATOMIC_SEQ_CST, __ATOMIC_RELAXED))
                __atomic_store_n(lock, 0, __ATOMIC_RELEASE);
            return v + 1;
        }
        raw_syscall(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
    }
}
static int read_retry(const uint32_t *version, uint32_t v)
{
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return __atomic_load_n(version, __ATOMIC_RELAXED) != v;
}

static int path_under(const char *prefix, const char *path, int strict)
{
    size_t n = strlen(prefix);
    if (n == 1 && prefix[0] == '/')
        return strict ? path[1] != 0 : 1;
    if (strncmp(prefix, path, n))
        return 0;
    return path[n] == '/' || (!strict && !path[n]);
}

/* ---------------------------------------------------------------- mounts */
static int table_state;
static void *table_slot;
static uint32_t g_mounts_unshare_gen = 0;
static int g_mount_cow_pending = 0;

static struct mount_table *table(void)
{
    if (g_payload_config.mount_table_fd < 0)
        return NULL;
    return map_shared(g_payload_config.mount_table_fd, MOUNT_TABLE_SIZE, &table_state, &table_slot);
}

int mounts_enabled(void) { return g_payload_config.mount_table_fd >= 0; }

static int bind_meta_ready;

void mounts_bump_gen(void)
{
    __atomic_store_n(&bind_meta_ready, 0, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_mounts_unshare_gen, 1u, __ATOMIC_RELEASE);
}

uint64_t mounts_version(void)
{
    uint64_t ug = (uint64_t)__atomic_load_n(&g_mounts_unshare_gen, __ATOMIC_ACQUIRE);
    struct mount_table *t = table();
    if (!t)
        return ug << 32;
    return (ug << 32) | (uint64_t)__atomic_load_n(&t->version, __ATOMIC_ACQUIRE);
}

int mounts_unshare(void)
{
    int old_fd = g_payload_config.mount_table_fd;
    struct mount_table *old_t = (old_fd >= 0) ? table() : NULL;
    long mfd = raw_syscall(__NR_memfd_create, (long)"mounts-ns", 0, 0, 0, 0, 0);
    if (mfd < 0)
        return (int)mfd;
    if (raw_syscall(__NR_ftruncate, mfd, (long)MOUNT_TABLE_SIZE, 0, 0, 0, 0) < 0) {
        raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
        return -ENOMEM;
    }
    long mapped = svbox_internal_mmap(MOUNT_TABLE_SIZE,
                                      PROT_READ_ | PROT_WRITE_, MAP_SHARED_, (int)mfd, 0);
    if (mapped < 0 && mapped > -4096) {
        raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
        return (int)mapped;
    }
    struct mount_table *new_t = (struct mount_table *)mapped;
    if (old_t) {
        uint32_t v;
        do {
            v = read_begin(&old_t->lock, &old_t->version);
            memcpy(new_t, old_t, MOUNT_TABLE_SIZE);
        } while (read_retry(&old_t->version, v));
        new_t->lock = 0;
        new_t->version = 0;
        new_t->cow_watchers = 0; /* new private table has 0 COW watchers */
    }
    if (old_fd >= 0) {
        if (raw_syscall(__NR_dup3, mfd, old_fd, 0, 0, 0, 0) < 0) {
            svbox_internal_munmap((void *)mapped, MOUNT_TABLE_SIZE);
            raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
            return -EIO;
        }
        raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
    } else {
        long pinned = raw_syscall(__NR_fcntl, mfd, 0 /* F_DUPFD */, CONFIG_MOUNT_TABLE_FD, 0, 0, 0);
        raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
        if (pinned < 0) {
            svbox_internal_munmap((void *)mapped, MOUNT_TABLE_SIZE);
            return (int)pinned;
        }
        g_payload_config.mount_table_fd = (int32_t)pinned;
    }
    hook_note_internal((uintptr_t)new_t, MOUNT_TABLE_SIZE);
    void *prev = __atomic_exchange_n(&table_slot, new_t, __ATOMIC_ACQ_REL);
    __atomic_store_n(&table_state, 2, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_mounts_unshare_gen, 1u, __ATOMIC_RELEASE);
    int was_cow = __atomic_exchange_n(&g_mount_cow_pending, 0, __ATOMIC_ACQ_REL);
    if (prev) {
        if (was_cow) {
            struct mount_table *pt = (struct mount_table *)prev;
            uint32_t cw = __atomic_load_n(&pt->cow_watchers, __ATOMIC_ACQUIRE);
            while (cw > 0 && !__atomic_compare_exchange_n(&pt->cow_watchers, &cw, cw - 1u, 0,
                                                          __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                ;
        }
        hook_unnote_internal((uintptr_t)prev, MOUNT_TABLE_SIZE);
        svbox_internal_munmap(prev, MOUNT_TABLE_SIZE);
    }
    return 0;
}

int mounts_enter_global(void)
{
    if (!g_payload_config.global_mount_table[0])
        return 0;
    long fd = raw_syscall(__NR_openat, -100 /* AT_FDCWD */, (long)g_payload_config.global_mount_table,
                          2 /* O_RDWR */, 0, 0, 0);
    if (fd < 0)
        return (int)fd;
    long mapped = svbox_internal_mmap(MOUNT_TABLE_SIZE,
                                      PROT_READ_ | PROT_WRITE_, MAP_SHARED_, (int)fd, 0);
    if (mapped < 0 && mapped > -4096) {
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        return (int)mapped;
    }
    int old_fd = g_payload_config.mount_table_fd;
    if (old_fd >= 0) {
        if (raw_syscall(__NR_dup3, fd, old_fd, 0, 0, 0, 0) < 0) {
            svbox_internal_munmap((void *)mapped, MOUNT_TABLE_SIZE);
            raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
            return -EIO;
        }
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    } else {
        long pinned = raw_syscall(__NR_fcntl, fd, 0 /* F_DUPFD */, CONFIG_MOUNT_TABLE_FD, 0, 0, 0);
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        if (pinned < 0) {
            svbox_internal_munmap((void *)mapped, MOUNT_TABLE_SIZE);
            return (int)pinned;
        }
        g_payload_config.mount_table_fd = (int32_t)pinned;
    }
    struct mount_table *new_t = (struct mount_table *)mapped;
    hook_note_internal((uintptr_t)new_t, MOUNT_TABLE_SIZE);
    void *prev = __atomic_exchange_n(&table_slot, new_t, __ATOMIC_ACQ_REL);
    __atomic_store_n(&table_state, 2, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_mounts_unshare_gen, 1u, __ATOMIC_RELEASE);
    int was_cow = __atomic_exchange_n(&g_mount_cow_pending, 0, __ATOMIC_ACQ_REL);
    if (prev) {
        if (was_cow) {
            struct mount_table *pt = (struct mount_table *)prev;
            uint32_t cw = __atomic_load_n(&pt->cow_watchers, __ATOMIC_ACQUIRE);
            while (cw > 0 && !__atomic_compare_exchange_n(&pt->cow_watchers, &cw, cw - 1u, 0,
                                                          __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                ;
        }
        hook_unnote_internal((uintptr_t)prev, MOUNT_TABLE_SIZE);
        svbox_internal_munmap(prev, MOUNT_TABLE_SIZE);
    }
    g_payload_config.ns.active_mask &= ~(uint32_t)0x00020000u /* CLONE_NEWNS */;
    return 0;
}

int mounts_cow_unshare(void)
{
    if (g_payload_config.mount_table_fd < 0)
        return mounts_unshare();
    struct mount_table *t = table();
    if (!t)
        return mounts_unshare();
    if (!__atomic_load_n(&g_mount_cow_pending, __ATOMIC_ACQUIRE)) {
        __atomic_fetch_add(&t->cow_watchers, 1u, __ATOMIC_ACQ_REL);
        __atomic_store_n(&g_mount_cow_pending, 1, __ATOMIC_RELEASE);
    }
    return 0;
}

int mounts_cow_prepare_parent(void)
{
    if (g_payload_config.mount_table_fd < 0)
        return 0;
    struct mount_table *t = table();
    if (!t)
        return 0;
    __atomic_fetch_add(&t->cow_watchers, 1u, __ATOMIC_ACQ_REL);
    return 1;
}

void mounts_cow_abort_parent(void)
{
    struct mount_table *t = table();
    if (!t)
        return;
    uint32_t cw = __atomic_load_n(&t->cow_watchers, __ATOMIC_ACQUIRE);
    while (cw > 0 && !__atomic_compare_exchange_n(&t->cow_watchers, &cw, cw - 1u, 0,
                                                  __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        ;
}

int mounts_cow_enter_child(int parent_prepared)
{
    if (g_payload_config.mount_table_fd < 0)
        return mounts_unshare();
    if (parent_prepared) {
        __atomic_store_n(&g_mount_cow_pending, 1, __ATOMIC_RELEASE);
        return 0;
    }
    return mounts_cow_unshare();
}

int mounts_ensure_writable(void)
{
    if (g_payload_config.mount_table_fd < 0)
        return mounts_unshare();
    if (__atomic_load_n(&g_mount_cow_pending, __ATOMIC_ACQUIRE))
        return mounts_unshare();
    struct mount_table *t = table();
    if (t && __atomic_load_n(&t->cow_watchers, __ATOMIC_ACQUIRE) > 0)
        return mounts_unshare();
    return 0;
}

long mounts_pivot_root(const char *new_root_guest, const char *put_old_rel)
{
    if (!mounts_enabled() || !new_root_guest || !strcmp(new_root_guest, "/"))
        return 0;
    int wrc = mounts_ensure_writable();
    if (wrc < 0)
        return wrc;
    struct mount_table *t = table();
    if (!t)
        return 0;
    size_t rlen = strlen(new_root_guest);
    while (rlen > 1 && new_root_guest[rlen - 1] == '/')
        rlen--;
    size_t plen = 0;
    if (put_old_rel && put_old_rel[0]) {
        plen = strlen(put_old_rel);
        while (plen > 1 && put_old_rel[plen - 1] == '/')
            plen--;
    }
    write_begin(&t->lock, &t->version);
    uint32_t count = t->count > MOUNT_TABLE_MAX ? MOUNT_TABLE_MAX : t->count;
    int top_idx = -1;
    uint32_t top_id = 0;
    for (uint32_t i = 0; i < count; i++) {
        const struct mount_entry *e = &t->entries[i];
        if (e->guest[0] &&
            !strncmp(e->guest, new_root_guest, rlen) && e->guest[rlen] == '\0' &&
            (top_idx < 0 || e->id > top_id)) {
            top_idx = (int)i;
            top_id = e->id;
        }
    }
    for (uint32_t i = 0; i < count; i++) {
        struct mount_entry *e = &t->entries[i];
        if (!e->guest[0])
            continue;
        int is_under = !strncmp(e->guest, new_root_guest, rlen) && e->guest[rlen] == '/';
        int is_exact = !strncmp(e->guest, new_root_guest, rlen) && e->guest[rlen] == '\0';
        if (top_idx >= 0 && (int)i == top_idx) {
            /* The topmost mount at new_root_guest becomes the new "/". */
            e->guest[0] = 0;
        } else if (is_under && (top_idx < 0 || e->id > top_id)) {
            size_t rest_len = strlen(e->guest + rlen);
            memmove(e->guest, e->guest + rlen, rest_len + 1);
        } else if (is_exact && top_idx < 0) {
            e->guest[0] = 0;
        } else if (plen > 0) {
            /* Mounts outside new_root (or stacked underneath top_idx before it
             * was mounted) belong to the old root and move under put_old_rel. */
            size_t glen = strlen(e->guest);
            if (plen + glen < CONFIG_MAX_PATH) {
                memmove(e->guest + plen, e->guest, glen + 1);
                memcpy(e->guest, put_old_rel, plen);
            } else {
                e->guest[0] = 0;
            }
        } else {
            e->guest[0] = 0;
        }
    }
    while (t->count && !t->entries[t->count - 1].guest[0])
        t->count--;
    write_end(&t->lock, &t->version);
    mounts_bump_gen();
    return 0;
}

long mounts_rebase_root(const char *new_root_guest)
{
    return mounts_pivot_root(new_root_guest, NULL);
}

void mounts_bump_subtree_ids(const char *prefix)
{
    if (!mounts_enabled() || !prefix || !prefix[0])
        return;
    if (mounts_ensure_writable() < 0)
        return;
    struct mount_table *t = table();
    if (!t)
        return;
    write_begin(&t->lock, &t->version);
    uint32_t count = t->count > MOUNT_TABLE_MAX ? MOUNT_TABLE_MAX : t->count;
    int pf = mounts_find(t->entries, (int)count, prefix);
    if (pf >= 0) {
        uint32_t pivot_id = t->entries[pf].id;
        uint32_t last_id = 0;
        for (;;) {
            int best = -1;
            uint32_t best_id = 0;
            for (uint32_t i = 0; i < count; i++) {
                struct mount_entry *e = &t->entries[i];
                if (!e->guest[0] || !path_under(prefix, e->guest, 1))
                    continue;
                if (e->id <= last_id || e->id >= pivot_id)
                    continue;
                if (best < 0 || e->id < best_id) {
                    best = (int)i;
                    best_id = e->id;
                }
            }
            if (best < 0)
                break;
            last_id = best_id;
            uint32_t new_id = ++t->next_id;
            t->entries[best].id = new_id;
            if (t->entries[best].kind == MOUNT_OVERLAY) {
                for (int k = 0; k < MOUNT_OVERLAYS; k++) {
                    if (t->overlay[k].id == best_id) {
                        t->overlay[k].id = new_id;
                        break;
                    }
                }
            }
        }
    }
    write_end(&t->lock, &t->version);
    mounts_bump_gen();
}

int mounts_pin_unlinked_host(const char *host_path)
{
    if (!mounts_enabled() || !host_path || !host_path[0])
        return 0;
    char resolved[CONFIG_MAX_PATH];
    if (!strncmp(host_path, "/proc/self/fd/", 14)) {
        const char *p = host_path + 14;
        while (*p >= '0' && *p <= '9') p++;
        if (p > host_path + 14 && (*p == '/' || *p == '\0')) {
            char fdlink[32];
            size_t flen = (size_t)(p - host_path);
            if (flen < sizeof(fdlink)) {
                memcpy(fdlink, host_path, flen);
                fdlink[flen] = '\0';
                long rl = raw_syscall(__NR_readlinkat, -100 /* AT_FDCWD */,
                                      (long)fdlink, (long)resolved,
                                      (long)(sizeof(resolved) - 1), 0, 0);
                if (rl > 0) {
                    size_t rest_len = strlen(p);
                    if ((size_t)rl + rest_len < sizeof(resolved)) {
                        memcpy(resolved + rl, p, rest_len + 1);
                        host_path = resolved;
                    }
                }
            }
        }
    }
    struct mount_table *t = table();
    if (!t)
        return 0;
    uint32_t count = t->count > MOUNT_TABLE_MAX ? MOUNT_TABLE_MAX : t->count;
    int found = 0;
    for (uint32_t i = 0; i < count; i++) {
        const struct mount_entry *e = &t->entries[i];
        if (e->guest[0] && e->host[0] && !strcmp(e->host, host_path)) {
            found = 1;
            break;
        }
    }
    if (!found)
        return 0;
    if (mounts_ensure_writable() < 0)
        return 0;
    t = table();
    if (!t)
        return 0;
    const char *slash = NULL;
    for (const char *p = host_path; *p; p++)
        if (*p == '/') slash = p;
    size_t dlen = slash ? (size_t)(slash - host_path) : 0;
    if (dlen + 40 >= CONFIG_MAX_PATH)
        return 0;
    static uint32_t g_pin_seq;
    uint32_t seq = __atomic_add_fetch(&g_pin_seq, 1, __ATOMIC_RELAXED);
    long pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    char pinned[CONFIG_MAX_PATH];
    size_t pos = 0;
    if (dlen > 0) {
        memcpy(pinned, host_path, dlen);
        pos = dlen;
    }
    pinned[pos++] = '/';
    const char *pfx = ".svbox-bind-";
    while (*pfx) pinned[pos++] = *pfx++;
    char digs[16];
    int dn = 0;
    unsigned long uv = (unsigned long)(pid > 0 ? pid : 0);
    do { digs[dn++] = (char)('0' + (uv % 10u)); uv /= 10u; } while (uv && dn < 15);
    while (dn > 0) pinned[pos++] = digs[--dn];
    pinned[pos++] = '-';
    dn = 0;
    uv = seq;
    do { digs[dn++] = (char)('0' + (uv % 10u)); uv /= 10u; } while (uv && dn < 15);
    while (dn > 0) pinned[pos++] = digs[--dn];
    pinned[pos] = '\0';

    long rrc = raw_syscall(__NR_renameat2, -100 /* AT_FDCWD */, (long)host_path,
                           -100 /* AT_FDCWD */, (long)pinned, 0, 0);
    if (rrc < 0)
        return 0;

    write_begin(&t->lock, &t->version);
    count = t->count > MOUNT_TABLE_MAX ? MOUNT_TABLE_MAX : t->count;
    for (uint32_t i = 0; i < count; i++) {
        struct mount_entry *e = &t->entries[i];
        if (e->guest[0] && e->host[0] && !strcmp(e->host, host_path)) {
            memcpy(e->host, pinned, pos + 1);
        }
    }
    write_end(&t->lock, &t->version);
    mounts_bump_gen();
    return 1;
}

int mounts_snapshot(struct mount_entry *out, int max)
{
    struct mount_table *t = table();
    if (!t)
        return 0;
    for (;;) {
        uint32_t v = read_begin(&t->lock, &t->version);
        uint32_t count = __atomic_load_n(&t->count, __ATOMIC_RELAXED);
        if (count > MOUNT_TABLE_MAX) count = MOUNT_TABLE_MAX;
        int n = (int)count < max ? (int)count : max;
        for (int i = 0; i < n; i++)
            memcpy(&out[i], &t->entries[i], sizeof(out[i]));
        if (read_retry(&t->version, v))
            continue;
        for (int i = 0; i < n; i++) {
            out[i].guest[CONFIG_MAX_PATH - 1] = out[i].host[CONFIG_MAX_PATH - 1] = 0;
            out[i].source[sizeof(out[i].source) - 1] = out[i].fstype[sizeof(out[i].fstype) - 1] = 0;
            /* What the bridge accepts: absolute, canonical-looking. */
            if (out[i].guest[0] && (out[i].guest[0] != '/' || out[i].host[0] != '/' || !out[i].guest[1]))
                out[i].guest[0] = 0;
        }
        return n;
    }
}

void mounts_unmounted_binds(uint32_t out[4])
{
    out[0] = out[1] = out[2] = out[3] = 0;
    struct mount_table *t = table();
    if (!t)
        return;
    for (;;) {
        uint32_t v = read_begin(&t->lock, &t->version);
        for (int i = 0; i < 4; i++)
            out[i] = t->unmounted_binds[i];
        if (!read_retry(&t->version, v))
            return;
    }
}

static int is_scratch_tmpfs_dir(const char *path)
{
    const char *base = g_payload_config.mount_scratch;
    if (!base[0] || !path || !path[0])
        return 0;
    size_t blen = strlen(base);
    while (blen > 1 && base[blen - 1] == '/') blen--;
    if (strncmp(path, base, blen) != 0 || path[blen] != '/')
        return 0;
    const char *sub = path + blen + 1;
    if (strncmp(sub, "tmpfs-", 6) != 0)
        return 0;
    for (const char *p = sub; *p; p++) {
        if (*p == '/' || (*p == '.' && p[1] == '.'))
            return 0;
    }
    return 1;
}

static void rm_rf_dir_rec(const char *dir, int depth)
{
    if (depth > 6)
        return;
    long fd = raw_syscall(__NR_openat, AT_FDCWD_, (long)dir,
                          O_RDONLY_ | O_DIRECTORY_ | O_NOFOLLOW_ | O_CLOEXEC_, 0, 0, 0);
    if (fd < 0)
        return;
    char buf[2048];
    size_t dlen = strlen(dir);
    for (;;) {
        long n = raw_syscall(__NR_getdents64, fd, (long)buf, sizeof(buf), 0, 0, 0);
        if (n <= 0)
            break;
        for (long off = 0; off < n;) {
            uint16_t reclen;
            memcpy(&reclen, buf + off + 16, 2);
            if (reclen < 19 || off + reclen > n)
                break;
            unsigned char dtype = (unsigned char)buf[off + 18];
            const char *name = buf + off + 19;
            off += reclen;
            if (!name[0] || (name[0] == '.' && (!name[1] || (name[1] == '.' && !name[2]))))
                continue;
            size_t nlen = strlen(name);
            if (dlen + 1 + nlen >= CONFIG_MAX_PATH)
                continue;
            char child[CONFIG_MAX_PATH];
            memcpy(child, dir, dlen);
            child[dlen] = '/';
            memcpy(child + dlen + 1, name, nlen + 1);
            struct stat st;
            int have_st = (raw_syscall(__NR_newfstatat, AT_FDCWD_, (long)child, (long)&st,
                                       AT_SYMLINK_NOFOLLOW_, 0, 0) == 0);
            int is_dir = have_st ? ((st.st_mode & S_IFMT_) == S_IFDIR_) : (dtype == 4 /* DT_DIR */);
            if (is_dir) {
                rm_rf_dir_rec(child, depth + 1);
                if (have_st && owners_enabled())
                    owners_forget(&st);
                raw_syscall(__NR_unlinkat, AT_FDCWD_, (long)child, AT_REMOVEDIR_, 0, 0, 0);
            } else {
                if (have_st && owners_enabled())
                    owners_forget(&st);
                raw_syscall(__NR_unlinkat, AT_FDCWD_, (long)child, 0, 0, 0, 0);
            }
        }
    }
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    struct stat dst;
    if (owners_enabled() &&
        raw_syscall(__NR_newfstatat, AT_FDCWD_, (long)dir, (long)&dst, AT_SYMLINK_NOFOLLOW_, 0, 0) == 0)
        owners_forget(&dst);
    raw_syscall(__NR_unlinkat, AT_FDCWD_, (long)dir, AT_REMOVEDIR_, 0, 0, 0);
}

void mounts_rm_rf_scratch(const char *host_dir)
{
    if (g_payload_config.isolate || !is_scratch_tmpfs_dir(host_dir))
        return;
    rm_rf_dir_rec(host_dir, 0);
}

static int host_still_mounted(const struct mount_table *t, const char *host)
{
    uint32_t count = t->count > MOUNT_TABLE_MAX ? MOUNT_TABLE_MAX : t->count;
    for (uint32_t i = 0; i < count; i++)
        if (t->entries[i].guest[0] && !strcmp(t->entries[i].host, host))
            return 1;
    return 0;
}

int mounts_host_is_mounted(const char *host_dir)
{
    struct mount_table *t = table();
    if (!t || !host_dir || !host_dir[0])
        return 0;
    for (;;) {
        uint32_t v = read_begin(&t->lock, &t->version);
        int hit = host_still_mounted(t, host_dir);
        if (!read_retry(&t->version, v))
            return hit;
    }
}

long mounts_unmount_bind(const char *guest, int detach)
{
    if (!mounts_enabled() || !guest || !guest[0] || !strcmp(guest, "/"))
        return -EINVAL;
    if (mounts_ensure_writable() < 0)
        return -ENOMEM;
    struct mount_table *t = table();
    if (!t)
        return -EINVAL;
    const payload_config_t *cfg = &g_payload_config;
    int bc = cfg->bind_count < CONFIG_MAX_BINDS ? cfg->bind_count : CONFIG_MAX_BINDS;
    char reap_dirs[16][CONFIG_MAX_PATH];
    int reap_count = 0;
    write_begin(&t->lock, &t->version);
    int found = -1;
    for (int i = 0; i < bc; i++) {
        if (t->unmounted_binds[i >> 5] & (1u << (i & 31)))
            continue;
        if (!strcmp(cfg->binds[i].src, guest)) {
            found = i;
            break;
        }
    }
    long rc = found < 0 ? -EINVAL : 0;
    int count = t->count > MOUNT_TABLE_MAX ? MOUNT_TABLE_MAX : (int)t->count;
    if (!rc && !detach) {
        for (int i = 0; i < bc; i++) {
            if (i == found || (t->unmounted_binds[i >> 5] & (1u << (i & 31))))
                continue;
            if (path_under(guest, cfg->binds[i].src, 1)) {
                rc = -EBUSY;
                break;
            }
        }
        for (int i = 0; !rc && i < count; i++) {
            if (t->entries[i].guest[0] && path_under(guest, t->entries[i].guest, 1)) {
                rc = -EBUSY;
                break;
            }
        }
    }
    if (!rc) {
        t->unmounted_binds[found >> 5] |= (1u << (found & 31));
        if (detach) {
            for (int i = 0; i < bc; i++) {
                if (t->unmounted_binds[i >> 5] & (1u << (i & 31)))
                    continue;
                if (path_under(guest, cfg->binds[i].src, 1))
                    t->unmounted_binds[i >> 5] |= (1u << (i & 31));
            }
            for (int i = 0; i < count; i++) {
                if (t->entries[i].guest[0] && path_under(guest, t->entries[i].guest, 1)) {
                    if (t->entries[i].kind == MOUNT_TMPFS && reap_count < 16 &&
                        is_scratch_tmpfs_dir(t->entries[i].host))
                        strcpy(reap_dirs[reap_count++], t->entries[i].host);
                    t->entries[i].guest[0] = 0;
                }
            }
            while (t->count && !t->entries[t->count - 1].guest[0])
                t->count--;
        }
    }
    for (int r = 0; r < reap_count; r++)
        if (host_still_mounted(t, reap_dirs[r]))
            reap_dirs[r][0] = 0;
    write_end(&t->lock, &t->version);
    for (int r = 0; r < reap_count; r++)
        if (reap_dirs[r][0])
            mounts_rm_rf_scratch(reap_dirs[r]);
    return rc;
}

int mounts_access(char *out, int max)
{
    struct mount_table *t = table();
    if (!t)
        return 0;
    for (;;) {
        uint32_t v = read_begin(&t->lock, &t->version);
        uint32_t count = __atomic_load_n(&t->count, __ATOMIC_RELAXED);
        int n = (int)(count > MOUNT_TABLE_MAX ? MOUNT_TABLE_MAX : count);
        if (n > max) n = max;
        for (int i = 0; i < n; i++)
            out[i] = t->entries[i].guest[0] ? (char)t->entries[i].access : 'd';
        if (!read_retry(&t->version, v))
            return n;
    }
}

int mounts_hidden(const struct mount_entry *e, int count, int i)
{
    if (!e[i].guest[0])
        return 1;
    for (int j = 0; j < count; j++)
        if (j != i && e[j].guest[0] && e[j].id > e[i].id && path_under(e[j].guest, e[i].guest, 0))
            return 1;
    return 0;
}

int mounts_bind_hidden(const struct mount_entry *e, int count, const char *guest)
{
    for (int j = 0; j < count; j++)
        if (e[j].guest[0] && path_under(e[j].guest, guest, 0))
            return 1;
    return 0;
}

int mounts_find(const struct mount_entry *e, int count, const char *guest)
{
    int found = -1;
    for (int i = 0; i < count; i++)
        if (e[i].guest[0] && !strcmp(e[i].guest, guest) && (found < 0 || e[i].id > e[found].id))
            found = i;
    return found;
}

long mounts_add(const struct mount_entry *entry)
{
    if (!mounts_enabled())
        return -ENOSYS;
    if (mounts_ensure_writable() < 0)
        return -ENOMEM;
    struct mount_table *t = table();
    if (!t)
        return -ENOSYS;
    write_begin(&t->lock, &t->version);
    uint32_t count = t->count > MOUNT_TABLE_MAX ? MOUNT_TABLE_MAX : t->count;
    uint32_t slot = 0;
    while (slot < count && t->entries[slot].guest[0])
        slot++;
    long rc = -ENOMEM;
    if (slot < MOUNT_TABLE_MAX) {
        struct mount_entry *e = &t->entries[slot];
        memcpy(e, entry, sizeof(*e));
        e->id = ++t->next_id;
        if (slot == count)
            t->count = count + 1;
        rc = 0;
    }
    write_end(&t->lock, &t->version);
    return rc;
}

static int id_live(const struct mount_table *t, uint32_t id)
{
    uint32_t count = t->count > MOUNT_TABLE_MAX ? MOUNT_TABLE_MAX : t->count;
    for (uint32_t i = 0; i < count; i++)
        if (t->entries[i].guest[0] && t->entries[i].id == id)
            return 1;
    return 0;
}

long mounts_add_overlay(const struct mount_entry *entry, const char (*lowers)[CONFIG_MAX_PATH], int count,
                        const char *image)
{
    if (!mounts_enabled())
        return -ENOSYS;
    if (mounts_ensure_writable() < 0)
        return -ENOMEM;
    struct mount_table *t = table();
    if (!t)
        return -ENOSYS;
    if (count < 0 || count > CONFIG_MAX_LOWERS)
        return -EINVAL;
    write_begin(&t->lock, &t->version);
    long rc = -ENOMEM;
    struct mount_overlay *record = NULL, *from = NULL;
    for (int i = 0; i < MOUNT_OVERLAYS; i++) {
        if (!lowers && t->overlay[i].id == entry->id && id_live(t, entry->id)) from = &t->overlay[i];
        else if (!record && (!t->overlay[i].id || !id_live(t, t->overlay[i].id))) record = &t->overlay[i];
    }
    uint32_t used = t->count > MOUNT_TABLE_MAX ? MOUNT_TABLE_MAX : t->count, slot = 0;
    while (slot < used && t->entries[slot].guest[0])
        slot++;
    if (record && slot < MOUNT_TABLE_MAX && (lowers || from)) {
        if (from) {
            memcpy(record->lower, from->lower, sizeof(record->lower));
            memcpy(record->image, from->image, sizeof(record->image));
            record->count = from->count;
        } else {
            memset(record->lower, 0, sizeof(record->lower));
            memset(record->image, 0, sizeof(record->image));
            for (int i = 0; i < count; i++)
                strncpy(record->lower[i], lowers[i], CONFIG_MAX_PATH - 1);
            if (image) strncpy(record->image, image, CONFIG_MAX_PATH - 1);
            record->count = (uint32_t)count;
        }
        struct mount_entry *e = &t->entries[slot];
        memcpy(e, entry, sizeof(*e));
        e->kind = MOUNT_OVERLAY;
        e->id = ++t->next_id;
        record->id = e->id;
        if (slot == used)
            t->count = used + 1;
        t->overlays++;
        rc = 0;
    }
    write_end(&t->lock, &t->version);
    return rc;
}

int mounts_overlay_lowers(uint32_t id, char (*out)[CONFIG_MAX_PATH], int max, char *image)
{
    struct mount_table *t = table();
    if (image) image[0] = 0;
    if (!t || !id)
        return 0;
    for (;;) {
        uint32_t v = read_begin(&t->lock, &t->version);
        int n = 0;
        for (int i = 0; i < MOUNT_OVERLAYS; i++) {
            if (t->overlay[i].id != id) continue;
            n = (int)(t->overlay[i].count > (uint32_t)max ? (uint32_t)max : t->overlay[i].count);
            for (int k = 0; k < n; k++)
                memcpy(out[k], t->overlay[i].lower[k], CONFIG_MAX_PATH);
            if (image) memcpy(image, t->overlay[i].image, CONFIG_MAX_PATH);
        }
        if (read_retry(&t->version, v))
            continue;
        for (int k = 0; k < n; k++)
            out[k][CONFIG_MAX_PATH - 1] = 0;
        if (image) image[CONFIG_MAX_PATH - 1] = 0;
        return n;
    }
}

long mounts_loop_get(int n, struct mount_loop *out)
{
    struct mount_table *t = table();
    if (!t) return -ENODEV;
    if (n < 0 || n >= MOUNT_LOOPS) return -ENXIO;
    for (;;) {
        uint32_t v = read_begin(&t->lock, &t->version);
        memcpy(out, &t->loop[n], sizeof(*out));
        if (read_retry(&t->version, v)) continue;
        out->file[CONFIG_MAX_PATH - 1] = 0;
        out->name[sizeof(out->name) - 1] = 0;
        return out->bound ? 0 : -ENXIO;
    }
}

long mounts_loop_bind(int n, const struct mount_loop *in)
{
    struct mount_table *t = table();
    if (!t) return -ENODEV;
    if (n < 0 || n >= MOUNT_LOOPS) return -ENXIO;
    write_begin(&t->lock, &t->version);
    long rc = 0;
    if (!in) {
        if (!t->loop[n].bound) rc = -ENXIO;
        else memset(&t->loop[n], 0, sizeof(t->loop[n]));
    } else if (t->loop[n].bound) {
        rc = -EBUSY;
    } else {
        memcpy(&t->loop[n], in, sizeof(*in));
        t->loop[n].bound = 1;
    }
    write_end(&t->lock, &t->version);
    return rc;
}

long mounts_loop_status(int n, const struct mount_loop *in)
{
    struct mount_table *t = table();
    if (!t) return -ENODEV;
    if (n < 0 || n >= MOUNT_LOOPS) return -ENXIO;
    write_begin(&t->lock, &t->version);
    long rc = -ENXIO;
    if (t->loop[n].bound) {
        t->loop[n].flags = in->flags;
        t->loop[n].offset = in->offset;
        t->loop[n].sizelimit = in->sizelimit;
        memcpy(t->loop[n].name, in->name, sizeof(t->loop[n].name));
        rc = 0;
    }
    write_end(&t->lock, &t->version);
    return rc;
}

int mounts_loop_free(void)
{
    struct mount_table *t = table();
    if (!t) return -ENODEV;
    for (int n = 0; n < MOUNT_LOOPS; n++)
        if (!__atomic_load_n(&t->loop[n].bound, __ATOMIC_RELAXED)) return n;
    return -ENOSPC;
}

int mounts_overlays(void)
{
    struct mount_table *t = table();
    return t && __atomic_load_n(&t->overlays, __ATOMIC_RELAXED) != 0;
}

long mounts_remove(const char *guest, int detach)
{
    if (!mounts_enabled())
        return -EINVAL;
    if (mounts_ensure_writable() < 0)
        return -ENOMEM;
    struct mount_table *t = table();
    if (!t)
        return -EINVAL;
    write_begin(&t->lock, &t->version);
    int count = t->count > MOUNT_TABLE_MAX ? MOUNT_TABLE_MAX : (int)t->count;
    int found = mounts_find(t->entries, count, guest);
    long rc = found < 0 ? -EINVAL : 0;
    /* Mounts below it (newer ones; older ones are hidden by it anyway). */
    for (int i = 0; !rc && i < count; i++)
        if (i != found && t->entries[i].guest[0] && t->entries[i].id > t->entries[found].id &&
            path_under(guest, t->entries[i].guest, 1)) {
            if (!detach)
                rc = -EBUSY;
        }
    char reap_dirs[16][CONFIG_MAX_PATH];
    int reap_count = 0;
    if (!rc) {
        uint32_t id = t->entries[found].id;
        for (int i = 0; detach && i < count; i++)
            if (i != found && t->entries[i].guest[0] && t->entries[i].id > id &&
                path_under(guest, t->entries[i].guest, 1)) {
                if (t->entries[i].kind == MOUNT_TMPFS && reap_count < 16 &&
                    is_scratch_tmpfs_dir(t->entries[i].host))
                    strcpy(reap_dirs[reap_count++], t->entries[i].host);
                t->entries[i].guest[0] = 0;
            }
        if (t->entries[found].kind == MOUNT_TMPFS && reap_count < 16 &&
            is_scratch_tmpfs_dir(t->entries[found].host))
            strcpy(reap_dirs[reap_count++], t->entries[found].host);
        t->entries[found].guest[0] = 0;
        while (t->count && !t->entries[t->count - 1].guest[0])
            t->count--;
        for (int r = 0; r < reap_count; r++)
            if (host_still_mounted(t, reap_dirs[r]))
                reap_dirs[r][0] = 0;
    }
    write_end(&t->lock, &t->version);
    for (int r = 0; r < reap_count; r++)
        if (reap_dirs[r][0])
            mounts_rm_rf_scratch(reap_dirs[r]);
    return rc;
}

long mounts_set_flags(const char *guest, uint32_t flags, uint32_t access)
{
    if (!mounts_enabled())
        return -EINVAL;
    if (mounts_ensure_writable() < 0)
        return -ENOMEM;
    struct mount_table *t = table();
    if (!t)
        return -EINVAL;
    write_begin(&t->lock, &t->version);
    int count = t->count > MOUNT_TABLE_MAX ? MOUNT_TABLE_MAX : (int)t->count;
    int found = mounts_find(t->entries, count, guest);
    if (found >= 0) {
        t->entries[found].flags = flags;
        t->entries[found].access = access;
    }
    write_end(&t->lock, &t->version);
    return found < 0 ? -EINVAL : 0;
}

long mounts_move(const char *from, const char *to)
{
    if (!mounts_enabled())
        return -EINVAL;
    if (mounts_ensure_writable() < 0)
        return -ENOMEM;
    struct mount_table *t = table();
    if (!t)
        return -EINVAL;
    size_t from_len = strlen(from), to_len = strlen(to);
    write_begin(&t->lock, &t->version);
    int count = t->count > MOUNT_TABLE_MAX ? MOUNT_TABLE_MAX : (int)t->count;
    int found = mounts_find(t->entries, count, from);
    long rc = found < 0 ? -EINVAL : 0;
    for (int i = 0; !rc && i < count; i++)
        if (t->entries[i].guest[0] && path_under(from, t->entries[i].guest, 0) &&
            strlen(t->entries[i].guest) - from_len + to_len >= CONFIG_MAX_PATH)
            rc = -ENAMETOOLONG;
    uint32_t id = found >= 0 ? t->entries[found].id : 0;
    for (int i = 0; !rc && i < count; i++) {
        struct mount_entry *e = &t->entries[i];
        if (!e->guest[0] || !path_under(from, e->guest, 0) || (i != found && e->id < id))
            continue;
        char moved[CONFIG_MAX_PATH];
        strcpy(moved, to_len == 1 && e->guest[from_len] ? "" : to);
        strcat(moved, e->guest + from_len);
        strcpy(e->guest, moved);
    }
    write_end(&t->lock, &t->version);
    return rc;
}

/* ---- /proc/<pid>/mounts and mountinfo ---- */
struct out { int fd; long error; size_t used; char buffer[1024]; };

static void flush(struct out *o)
{
    size_t done = 0;
    while (done < o->used && !o->error) {
        long n = raw_syscall(__NR_write, o->fd, (long)o->buffer + done, (long)(o->used - done), 0, 0, 0);
        if (n <= 0) o->error = n ? n : -EIO;
        else done += (size_t)n;
    }
    o->used = 0;
}
static void put(struct out *o, const char *s)
{
    for (; *s; s++) {
        if (o->used == sizeof(o->buffer)) flush(o);
        o->buffer[o->used++] = *s;
    }
}
/* Spaces and the like as the kernel escapes them (\040). */
static void put_path(struct out *o, const char *s)
{
    char esc[5] = {'\\', 0, 0, 0, 0};
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == ' ' || c == '\t' || c == '\n' || c == '\\') {
            esc[1] = (char)('0' + (c >> 6));
            esc[2] = (char)('0' + ((c >> 3) & 7));
            esc[3] = (char)('0' + (c & 7));
            put(o, esc);
        } else {
            char one[2] = {(char)c, 0};
            put(o, one);
        }
    }
}
static void put_number(struct out *o, unsigned long v)
{
    char digits[24];
    int n = 0;
    do digits[n++] = (char)('0' + v % 10); while ((v /= 10) && n < 23);
    char text[24];
    for (int i = 0; i < n; i++) text[i] = digits[n - 1 - i];
    text[n] = 0;
    put(o, text);
}

const char *mounts_fs_name(const char *host)
{
    static const struct { unsigned long magic; const char *name; } names[] = {
        {0x9fa0, "proc"}, {0x62656572, "sysfs"}, {0x01021994, "tmpfs"}, {0x1cd1, "devpts"},
        {0xef53, "ext4"}, {0xf2f52010, "f2fs"}, {0x65735546, "fuse"}, {0x858458f6, "ramfs"},
        {0x63677270, "cgroup2"}, {0x27e0eb, "cgroup"}, {0x19800202, "mqueue"},
        {0x73636673, "securityfs"}, {0x64626720, "debugfs"}, {0x74726163, "tracefs"},
        {0xe0f5e1e2, "erofs"}, {0x6e736673, "nsfs"}, {0x5346414f, "afs"}, {0x2011bab0, "exfat"},
        {0x4d44, "vfat"}, {0x794c7630, "overlay"}, {0x58465342, "xfs"}, {0x9123683e, "btrfs"},
        {0xcafe4a11, "bpf"}, {0xf97cff8c, "selinuxfs"},
    };
    unsigned long buffer[16];
    if (host_syscall(__NR_statfs, (long)host, (long)buffer, 0, 0, 0, 0) < 0)
        return "none";
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if ((buffer[0] & 0xffffffffu) == names[i].magic)
            return names[i].name;
    return "fuse";
}

/* One line: what every format needs of a mount. */
struct row {
    const char *guest, *host, *source, *fstype;
    uint32_t flags;
    int id, parent;
};

static void put_options(struct out *o, uint32_t flags)
{
    put(o, flags & MS_RDONLY_ ? "ro" : "rw");
    if (flags & MS_NOSUID_) put(o, ",nosuid");
    if (flags & MS_NODEV_) put(o, ",nodev");
    if (flags & MS_NOEXEC_) put(o, ",noexec");
    put(o, ",relatime");
}

static void put_row(struct out *o, const struct row *r, int info)
{
    if (!info) {
        put_path(o, r->source);
        put(o, " ");
        put_path(o, r->guest);
        put(o, " ");
        put_path(o, r->fstype);
        put(o, " ");
        put_options(o, r->flags);
        put(o, " 0 0\n");
        return;
    }
    struct stat st;
    unsigned long dev = host_syscall(__NR_newfstatat, AT_FDCWD_, (long)r->host, (long)&st, 0, 0, 0) ? 0 : st.st_dev;
    /* Match platform.c stat normalization: HarmonyOS hmdfs reports st_dev == 0
     * which guest stat() normalizes to 1 (0:1). Give virtual mounts distinct
     * anonymous major=0 device numbers when host stat fails or returns 0. */
    if (!strcmp(r->guest, "/")) {
        if (dev == 0) dev = 1;
    } else if (!strcmp(r->fstype, "tmpfs") || !strcmp(r->fstype, "devpts") ||
               !strcmp(r->fstype, "sysfs") || !strcmp(r->fstype, "cgroup") ||
               !strcmp(r->fstype, "cgroup2") || !strcmp(r->fstype, "mqueue") ||
               !strcmp(r->fstype, "bpf") || !strcmp(r->fstype, "selinuxfs")) {
        dev = (unsigned long)(r->id & 0xff);
    } else if (dev == 0) {
        dev = 1;
    }
    int is_virt = !strcmp(r->fstype, "proc") ||
                  !strcmp(r->fstype, "tmpfs") || !strcmp(r->fstype, "devpts") ||
                  !strcmp(r->fstype, "sysfs") || !strcmp(r->fstype, "cgroup") ||
                  !strcmp(r->fstype, "cgroup2") || !strcmp(r->fstype, "mqueue") ||
                  !strcmp(r->fstype, "bpf") || !strcmp(r->fstype, "selinuxfs");
    const char *mroot = "/";
    if (!is_virt) {
        if (!g_payload_config.isolate && r->host && r->host[0] == '/')
            mroot = r->host;
        else if (!strcmp(r->guest, "/") && r->host && strcmp(r->host, "/") != 0)
            mroot = "/svbox-root";
        else if (r->guest && r->guest[0] == '/')
            mroot = r->guest;
    }
    put_number(o, (unsigned long)r->id);
    put(o, " ");
    put_number(o, (unsigned long)r->parent);
    put(o, " ");
    put_number(o, ((dev >> 8) & 0xfff) | ((dev >> 32) & ~0xffful));
    put(o, ":");
    put_number(o, (dev & 0xff) | ((dev >> 12) & ~0xfful));
    put(o, " ");
    put_path(o, mroot);
    put(o, " ");
    put_path(o, r->guest);
    put(o, " ");
    put_options(o, r->flags);
    put(o, " - ");
    put_path(o, r->fstype);
    put(o, " ");
    put_path(o, r->source);
    put(o, r->flags & MS_RDONLY_ ? " ro\n" : " rw\n");
}

#define ROWS (8 + CONFIG_MAX_BINDS + MOUNT_TABLE_MAX)
struct render_scratch {
    struct mount_entry entries[MOUNT_TABLE_MAX];
    struct row rows[ROWS];
    struct out out;
};

static uint8_t bind_meta_is_dir[CONFIG_MAX_BINDS];
static char bind_meta_fstype[CONFIG_MAX_BINDS][16];

static void ensure_bind_meta(const payload_config_t *cfg)
{
    if (__atomic_load_n(&bind_meta_ready, __ATOMIC_ACQUIRE))
        return;
    for (int i = 0; i < cfg->bind_count && i < CONFIG_MAX_BINDS; i++) {
        const char *host = cfg->binds[i].dst;
        struct stat st;
        int is_dir = 1;
        if (host_syscall(__NR_newfstatat, AT_FDCWD_, (long)host, (long)&st, 0, 0, 0) == 0)
            is_dir = ((st.st_mode & S_IFMT_) == S_IFDIR_) ? 1 : 0;
        bind_meta_is_dir[i] = (uint8_t)is_dir;
        const char *fs = is_dir ? mounts_fs_name(host) : "none";
        size_t n = strlen(fs);
        if (n >= sizeof(bind_meta_fstype[i]))
            n = sizeof(bind_meta_fstype[i]) - 1;
        memcpy(bind_meta_fstype[i], fs, n);
        bind_meta_fstype[i][n] = '\0';
    }
    __atomic_store_n(&bind_meta_ready, 1, __ATOMIC_RELEASE);
}

static int normalize_virtual_mount(const char *guest, const char **src_out,
                                   const char **fs_out, uint32_t *flags_io)
{
    if (!strcmp(guest, "/proc")) {
        *src_out = "proc"; *fs_out = "proc"; return 1;
    }
    if (!strcmp(guest, "/dev")) {
        *src_out = "tmpfs"; *fs_out = "tmpfs"; *flags_io |= MS_NOSUID_; return 1;
    }
    if (!strcmp(guest, "/dev/pts")) {
        *src_out = "devpts"; *fs_out = "devpts"; return 1;
    }
    if (!strcmp(guest, "/dev/mqueue")) {
        *src_out = "mqueue"; *fs_out = "mqueue"; return 1;
    }
    if (!strcmp(guest, "/dev/shm")) {
        *src_out = "tmpfs"; *fs_out = "tmpfs"; return 1;
    }
    if (!strcmp(guest, "/tmp") || !strcmp(guest, "/run") || !strncmp(guest, "/run/user/", 10)) {
        *src_out = "tmpfs"; *fs_out = "tmpfs"; return 1;
    }
    if (!strcmp(guest, "/sys")) {
        *src_out = "sysfs"; *fs_out = "sysfs";
        *flags_io |= MS_NOSUID_ | MS_NODEV_ | MS_NOEXEC_;
        return 1;
    }
    if (!strcmp(guest, "/sys/fs/cgroup")) {
        *src_out = "cgroup"; *fs_out = "cgroup";
        *flags_io |= MS_NOSUID_ | MS_NODEV_ | MS_NOEXEC_;
        return 1;
    }
    if (!strcmp(guest, "/sys/fs/bpf")) {
        *src_out = "bpf"; *fs_out = "bpf";
        *flags_io |= MS_NOSUID_ | MS_NODEV_ | MS_NOEXEC_;
        return 1;
    }
    if (!strcmp(guest, "/sys/fs/selinux")) {
        *src_out = "selinuxfs"; *fs_out = "selinuxfs"; return 1;
    }
    return 0;
}

long mounts_render(int fd, int info)
{
    long mem = svbox_internal_mmap(sizeof(struct render_scratch), 3, 0x22, -1, 0);
    if (mem < 0 && mem > -4096)
        return mem;
    struct render_scratch *s = (void *)mem;
    payload_config_t *cfg = &g_payload_config;
    ensure_bind_meta(cfg);
    int count = mounts_snapshot(s->entries, MOUNT_TABLE_MAX), rows = 0;
    uint32_t unmounted[4];
    mounts_unmounted_binds(unmounted);
    const char *root = cfg->root[0] ? cfg->root : "/";
    uint32_t root_flags = 0;
    if (cfg->mount_access_observe[0] == 'r' && cfg->guard >= GUARD_PATHS)
        root_flags = MS_RDONLY_;
    s->rows[rows++] = (struct row){"/", root, "overlay", "overlay", root_flags, 20, 1};

    int is_ctr = (cfg->mode == CONFIG_MODE_CONTAINER);
    int have_dev = 0, have_sys = 0, have_selinux = 0, have_pts = 0, want_dev = 0, want_sys = 0;
    if (is_ctr) {
        if (cfg->emulate_selinux_permissive) want_sys = 1;
        if (cfg->pty_sock[0]) want_dev = 1;
        for (int i = 0; i < cfg->bind_count && i < CONFIG_MAX_BINDS; i++) {
            const char *g = cfg->binds[i].src;
            if (!strcmp(g, "/dev")) have_dev = 1;
            else if (!strncmp(g, "/dev/", 5)) want_dev = 1;
            if (!strcmp(g, "/dev/pts")) have_pts = 1;
            if (!strcmp(g, "/sys")) have_sys = 1;
            else if (!strncmp(g, "/sys/", 5)) want_sys = 1;
            if (!strcmp(g, "/sys/fs/selinux")) have_selinux = 1;
        }
        for (int i = 0; i < count; i++) {
            const char *g = s->entries[i].guest;
            if (!g[0]) continue;
            if (!strcmp(g, "/dev")) have_dev = 1;
            if (!strcmp(g, "/dev/pts")) have_pts = 1;
            if (!strcmp(g, "/sys")) have_sys = 1;
            if (!strcmp(g, "/sys/fs/selinux")) have_selinux = 1;
        }
        if (!have_dev && want_dev)
            s->rows[rows++] = (struct row){"/dev", root, "tmpfs", "tmpfs", MS_NOSUID_, 18, 20};
        if (cfg->pty_sock[0] && !have_pts)
            s->rows[rows++] = (struct row){"/dev/pts", root, "devpts", "devpts",
                                           MS_NOSUID_ | MS_NOEXEC_, 16, have_dev ? 20 : 18};
        if (!have_sys && want_sys)
            s->rows[rows++] = (struct row){"/sys", root, "sysfs", "sysfs",
                                           MS_NOSUID_ | MS_NODEV_ | MS_NOEXEC_, 19, 20};
        if (cfg->emulate_selinux_permissive && !have_selinux)
            s->rows[rows++] = (struct row){"/sys/fs/selinux", root, "selinuxfs", "selinuxfs",
                                           0, 17, 19};
    }

    /* Emit configured binds in ascending guest path-length order so parent
     * binds precede nested child binds in /proc/self/mountinfo regardless of
     * CLI -v order, while keeping each bind's stable mount id (21 + i). */
    uint8_t emitted_bind[CONFIG_MAX_BINDS];
    memset(emitted_bind, 0, sizeof(emitted_bind));
    for (;;) {
        int best_i = -1;
        size_t best_len = (size_t)-1;
        for (int i = 0; i < cfg->bind_count && i < CONFIG_MAX_BINDS; i++) {
            if (emitted_bind[i]) continue;
            size_t gl = strlen(cfg->binds[i].src);
            if (best_i < 0 || gl < best_len) {
                best_i = i;
                best_len = gl;
            }
        }
        if (best_i < 0)
            break;
        emitted_bind[best_i] = 1;
        int i = best_i;
        const char *guest = cfg->binds[i].src;
        const char *host = cfg->binds[i].dst;
        if (cfg->binds[i].flags & BIND_FLAG_NOMNT)
            continue;
        if (unmounted[i >> 5] & (1u << (i & 31)))
            continue;
        if (is_ctr) {
            if (!bind_meta_is_dir[i])
                continue;
            if (!strncmp(guest, "/dev/", 5) &&
                strcmp(guest, "/dev/pts") != 0 &&
                strcmp(guest, "/dev/mqueue") != 0 &&
                strcmp(guest, "/dev/shm") != 0)
                continue;
            if (!strncmp(guest, "/sys/", 5) &&
                strcmp(guest, "/sys/fs/cgroup") != 0 &&
                strcmp(guest, "/sys/fs/bpf") != 0 &&
                strcmp(guest, "/sys/fs/selinux") != 0)
                continue;
        }
        uint32_t flags = 0;
        if (cfg->mount_access_observe[i + 1] == 'r' && cfg->guard >= GUARD_PATHS)
            flags = MS_RDONLY_;
        const char *source = NULL;
        const char *fstype = bind_meta_fstype[i];
        if (!is_ctr || !normalize_virtual_mount(guest, &source, &fstype, &flags)) {
            source = (!strcmp(fstype, "proc") || !strcmp(fstype, "sysfs") ||
                      !strcmp(fstype, "devpts") || !strcmp(fstype, "tmpfs") ||
                      !strcmp(fstype, "cgroup") || !strcmp(fstype, "bpf") ||
                      !strcmp(fstype, "selinuxfs")) ? fstype : "/dev/root";
        }
        s->rows[rows++] = (struct row){guest, host, source, fstype, flags, 21 + i, 0};
    }
    /* Emulated mounts in creation order. */
    for (uint32_t last = 0;;) {
        int next = -1;
        for (int i = 0; i < count; i++)
            if (s->entries[i].guest[0] && s->entries[i].id > last &&
                (next < 0 || s->entries[i].id < s->entries[next].id))
                next = i;
        if (next < 0)
            break;
        const struct mount_entry *e = &s->entries[next];
        last = e->id;
        s->rows[rows++] = (struct row){e->guest, e->host, e->source[0] ? e->source : "none",
                                       e->fstype[0] ? e->fstype : "none", e->flags,
                                       21 + CONFIG_MAX_BINDS + next, 0};
    }
    /* mountinfo parents: the newest earlier row whose mountpoint covers it
     * (including overmounts on the exact same mountpoint so bwrap marks
     * shadowed entries covered). */
    for (int i = 1; i < rows; i++) {
        s->rows[i].parent = s->rows[0].id;
        for (int j = i - 1; j >= 0; j--)
            if (path_under(s->rows[j].guest, s->rows[i].guest, 0)) {
                s->rows[i].parent = s->rows[j].id;
                break;
            }
    }
    s->out.fd = fd;
    s->out.error = 0;
    s->out.used = 0;
    for (int i = 0; i < rows; i++)
        put_row(&s->out, &s->rows[i], info);
    flush(&s->out);
    long rc = s->out.error;
    svbox_internal_munmap((void *)mem, sizeof(struct render_scratch));
    return rc;
}

/* ---------------------------------------------------------------- owners */
static int db_state;
static void *db_slot;
static size_t db_size;

static struct owner_db_header *db(void)
{
    int fd = g_payload_config.owner_db_fd;
    if (fd < 0)
        return NULL;
    if (__atomic_load_n(&db_state, __ATOMIC_ACQUIRE) == 2)
        return __atomic_load_n(&db_slot, __ATOMIC_ACQUIRE);
    struct stat st;
    if (raw_syscall(__NR_fstat, fd, (long)&st, 0, 0, 0, 0) < 0 || st.st_size < (long)sizeof(struct owner_db_header)) {
        __atomic_store_n(&db_state, 3, __ATOMIC_RELEASE);
        return NULL;
    }
    db_size = (size_t)st.st_size;
    struct owner_db_header *h = map_shared(fd, db_size, &db_state, &db_slot);
    if (!h)
        return NULL;
    uint32_t cap = h->capacity;
    if (strncmp(h->magic, OWNER_DB_MAGIC, 8) || !cap || (cap & (cap - 1)) ||
        sizeof(*h) + (size_t)cap * sizeof(struct owner_record) > db_size) {
        __atomic_store_n(&db_state, 3, __ATOMIC_RELEASE);
        return NULL;
    }
    return h;
}

int owners_enabled(void) { return g_payload_config.owner_db_fd >= 0; }

static struct owner_record *records(struct owner_db_header *h)
{
    return (struct owner_record *)(h + 1);
}

/* The live record of (dev, ino), or where to insert it (*slot; -1 when the
 * table is full). Caller reads under a version or holds the lock. */
static struct owner_record *probe(struct owner_db_header *h, uint64_t dev, uint64_t ino, long *slot)
{
    uint32_t mask = h->capacity - 1;
    struct owner_record *r = records(h);
    long free_slot = -1;
    uint32_t at = (uint32_t)owner_hash(dev, ino) & mask;
    for (uint32_t n = 0; n <= mask; n++, at = (at + 1) & mask) {
        uint32_t flags = r[at].flags;
        if (!flags) {
            if (free_slot < 0) free_slot = at;
            break;
        }
        if (flags & OWNER_DEAD) {
            if (free_slot < 0) free_slot = at;
            continue;
        }
        if (r[at].dev == dev && r[at].ino == ino) {
            if (slot) *slot = at;
            return &r[at];
        }
    }
    if (slot) *slot = free_slot;
    return NULL;
}

static int find(const struct stat *st, struct owner_record *out)
{
    struct owner_db_header *h = db();
    if (!h)
        return 0;
    for (;;) {
        uint32_t v = read_begin(&h->lock, &h->version);
        struct owner_record *r = probe(h, st->st_dev, st->st_ino, NULL);
        int hit = r != NULL;
        if (hit) memcpy(out, r, sizeof(*out));
        if (!read_retry(&h->version, v))
            return hit;
    }
}

/* Sets (flags: OWNER_IDS/OWNER_MODE parts given) or clears parts of the
 * record of st; a record left with nothing is deleted. */
static long update(const struct stat *st, uint32_t set, uint32_t clear,
                   uint32_t uid, uint32_t gid, uint32_t mode)
{
    struct owner_db_header *h = db();
    if (!h)
        return 0;
    /* Lock-free seqlock fast path: when only clearing (owners_forget or default 0:0
     * owners_created), skip the cross-process write lock if the inode has no record. */
    if (!set) {
        struct owner_record existing;
        if (!find(st, &existing))
            return 0;
    }
    long rc = 0, slot;
    write_begin(&h->lock, &h->version);
    struct owner_record *r = probe(h, st->st_dev, st->st_ino, &slot);
    if (!r && set) {
        struct owner_record *all = records(h);
        if (slot < 0 || (!all[slot].flags && (h->count + 1) * 8ull > h->capacity * 7ull)) {
            rc = -ENOSPC;
        } else {
            if (!all[slot].flags)
                h->count++;
            r = &all[slot];
            r->dev = st->st_dev;
            r->ino = st->st_ino;
            r->uid = r->gid = r->mode = 0;
            r->flags = OWNER_USED;
        }
    }
    if (r) {
        int was_sym = (r->flags & OWNER_SYMLINK) != 0;
        r->flags &= ~clear;
        if (set & OWNER_IDS) { r->uid = uid; r->gid = gid; }
        if (set & OWNER_MODE) r->mode = mode & 07777;
        r->flags |= set;
        if (!(r->flags & (OWNER_IDS | OWNER_MODE | OWNER_SYMLINK)))
            r->flags = OWNER_DEAD;
        int is_sym = (r->flags & OWNER_SYMLINK) != 0;
        if (!was_sym && is_sym)
            h->symlinks++;
        else if (was_sym && !is_sym && h->symlinks > 0)
            h->symlinks--;
    }
    write_end(&h->lock, &h->version);
    return rc;
}

static inline uint32_t default_owner_id(int group)
{
    return g_payload_config.owner_default_user ? fake_ids_owner(group) : 0u;
}

void owners_lookup(const struct stat *st, uint32_t *uid, uint32_t *gid, uint32_t *mode)
{
    struct owner_record r;
    int hit = find(st, &r);
    *uid = hit && (r.flags & OWNER_IDS) ? r.uid : fake_ids_host_owned(st->st_uid, 0) ? default_owner_id(0) : st->st_uid;
    *gid = hit && (r.flags & OWNER_IDS) ? r.gid : fake_ids_host_owned(st->st_gid, 1) ? default_owner_id(1) : st->st_gid;
    *mode = hit && (r.flags & OWNER_MODE) ? r.mode : st->st_mode & 07777;
}

void owners_stat(long number, const long *a)
{
    if (!owners_enabled() || !db())
        return;
    struct stat st;
    unsigned char *buffer;
    if (number == __NR_fstat || number == __NR_newfstatat) {
        buffer = (unsigned char *)(number == __NR_fstat ? a[1] : a[2]);
        if (!buffer) return;
        memcpy(&st, buffer, sizeof(st));
    } else if (number == __NR_statx) {
        buffer = (unsigned char *)a[4];
        if (!buffer) return;
        uint32_t mask, major, minor;
        memcpy(&mask, buffer, 4);
        if (!(mask & 0x100 /* STATX_INO */)) return;
        memcpy(&st.st_ino, buffer + 32, 8);
        memcpy(&major, buffer + 136, 4);
        memcpy(&minor, buffer + 140, 4);
        st.st_dev = (minor & 0xff) | ((unsigned long)major << 8) | ((unsigned long)(minor & ~0xffu) << 12);
    } else {
        return;
    }
    struct owner_record r;
    if (!find(&st, &r))
        return;
    if (number == __NR_statx) {
        uint16_t m;
        memcpy(&m, buffer + 28, 2);
        if (r.flags & OWNER_IDS) { memcpy(buffer + 20, &r.uid, 4); memcpy(buffer + 24, &r.gid, 4); }
        if (r.flags & OWNER_SYMLINK) {
            m = (uint16_t)(0120777u);
            memcpy(buffer + 28, &m, 2);
        } else if (r.flags & OWNER_MODE) {
            m = (uint16_t)((m & S_IFMT_) | (r.mode & 07777));
            memcpy(buffer + 28, &m, 2);
        }
    } else {
        struct stat *out = (struct stat *)buffer;
        if (r.flags & OWNER_IDS) { out->st_uid = r.uid; out->st_gid = r.gid; }
        if (r.flags & OWNER_SYMLINK)
            out->st_mode = (out->st_mode & ~0177777u) | 0120777u;
        else if (r.flags & OWNER_MODE)
            out->st_mode = (out->st_mode & S_IFMT_) | (r.mode & 07777);
    }
}

static int in_groups(uint32_t gid)
{
    uint32_t groups[32];
    int n = fake_ids_groups(groups);
    if (gid == fake_ids_effective(1) || gid == fake_ids_fs(1))
        return 1;
    for (int i = 0; i < n; i++)
        if (groups[i] == gid) return 1;
    return 0;
}

long owners_chown(const struct stat *st, long uid, long gid)
{
    if (!db())
        return -EIO;
    uint32_t cur_uid, cur_gid, mode;
    owners_lookup(st, &cur_uid, &cur_gid, &mode);
    uint32_t new_uid = uid == -1 || (uint32_t)uid == 0xffffffffu ? cur_uid : (uint32_t)uid;
    uint32_t new_gid = gid == -1 || (uint32_t)gid == 0xffffffffu ? cur_gid : (uint32_t)gid;
    /* Linux: only the owner may change the group (to one of its own); only
     * a privileged caller may give a file away. */
    if (!fake_ids_capable(0 /* CAP_CHOWN */) &&
        (new_uid != cur_uid || (new_gid != cur_gid && (fake_ids_fs(0) != cur_uid || !in_groups(new_gid)))))
        return -EPERM;
    if (new_uid == default_owner_id(0) && new_gid == default_owner_id(1))
        return update(st, 0, OWNER_IDS, 0, 0, 0);
    return update(st, OWNER_IDS, 0, new_uid, new_gid, 0);
}

long owners_may_chmod(const struct stat *st)
{
    if (fake_ids_capable(3 /* CAP_FOWNER */))
        return 0;
    uint32_t uid, gid, mode;
    owners_lookup(st, &uid, &gid, &mode);
    return uid == fake_ids_fs(0) ? 0 : -EPERM;
}

unsigned owners_host_mode(const struct stat *st, unsigned mode)
{
    return (mode & 07777) | ((st->st_mode & S_IFMT_) == S_IFDIR_ ? 0700 : 0600);
}

void owners_chmod_done(const struct stat *st, unsigned mode, unsigned host_mode)
{
    if ((mode & 07777) == (host_mode & 07777))
        update(st, 0, OWNER_MODE, 0, 0, 0);
    else
        update(st, OWNER_MODE, 0, 0, 0, mode);
}

void owners_created(const struct stat *st)
{
    if (!db())
        return;
    uint32_t uid = fake_ids_fs(0), gid = fake_ids_fs(1);
    uint32_t set = (uid != default_owner_id(0) || gid != default_owner_id(1)) ? OWNER_IDS : 0;
    /* A reused inode number must not keep a deleted file's record. */
    update(st, set, OWNER_IDS | OWNER_MODE | OWNER_SYMLINK, uid, gid, 0);
}

void owners_forget(const struct stat *st)
{
    if (db())
        update(st, 0, OWNER_IDS | OWNER_MODE | OWNER_SYMLINK, 0, 0, 0);
}

void owners_copied(const struct stat *from, const struct stat *to)
{
    struct owner_record r;
    if (!db())
        return;
    if (find(from, &r) && (r.flags & (OWNER_IDS | OWNER_MODE | OWNER_SYMLINK)))
        update(to, r.flags & (OWNER_IDS | OWNER_MODE | OWNER_SYMLINK),
               OWNER_IDS | OWNER_MODE | OWNER_SYMLINK, r.uid, r.gid, r.mode);
    else
        update(to, 0, OWNER_IDS | OWNER_MODE | OWNER_SYMLINK, 0, 0, 0);
}

int owners_has_symlinks(void)
{
    if (!owners_enabled())
        return 0;
    struct owner_db_header *h = db();
    return h && __atomic_load_n(&h->symlinks, __ATOMIC_RELAXED) > 0;
}

int owners_is_symlink(const struct stat *st)
{
    if (!owners_has_symlinks())
        return 0;
    struct owner_record r;
    return find(st, &r) && (r.flags & OWNER_SYMLINK) != 0;
}

long owners_mark_symlink(const struct stat *st)
{
    if (!db())
        return -EIO;
    uint32_t uid = fake_ids_fs(0), gid = fake_ids_fs(1);
    uint32_t set = OWNER_SYMLINK | ((uid != default_owner_id(0) || gid != default_owner_id(1)) ? OWNER_IDS : 0);
    return update(st, set, OWNER_IDS | OWNER_MODE | OWNER_SYMLINK, uid, gid, 0);
}

void owners_fix_getdents(int dirfd, void *buf, long len)
{
    if (dirfd < 0 || !buf || len <= 0 || !owners_has_symlinks())
        return;
    struct stat dst;
    if (raw_syscall(__NR_fstat, dirfd, (long)&dst, 0, 0, 0, 0) < 0)
        return;
    unsigned char *p = (unsigned char *)buf;
    long off = 0;
    while (off + 19 <= len) {
        uint64_t d_ino;
        uint16_t reclen;
        memcpy(&d_ino, p + off, 8);
        memcpy(&reclen, p + off + 16, 2);
        if (reclen < 19 || off + reclen > len)
            break;
        unsigned char d_type = p[off + 18];
        if (d_type == 8 /* DT_REG */ || d_type == 0 /* DT_UNKNOWN */) {
            struct stat qst;
            qst.st_dev = dst.st_dev;
            qst.st_ino = d_ino;
            struct owner_record r;
            if (find(&qst, &r) && (r.flags & OWNER_SYMLINK))
                p[off + 18] = 10; /* DT_LNK */
        }
        off += reclen;
    }
}

long owners_check_access(const struct stat *st, unsigned mode, int use_effective)
{
    unsigned req = mode & 7u; /* R_OK=4, W_OK=2, X_OK=1 */
    if (!req)
        return 0;
    struct owner_record rec;
    int hit = find(st, &rec);
    int mode_from_db = hit && (rec.flags & OWNER_MODE);
    uint32_t fuid = (hit && (rec.flags & OWNER_IDS)) ? rec.uid
                  : (fake_ids_host_owned(st->st_uid, 0) ? default_owner_id(0) : (uint32_t)st->st_uid);
    uint32_t fgid = (hit && (rec.flags & OWNER_IDS)) ? rec.gid
                  : (fake_ids_host_owned(st->st_gid, 1) ? default_owner_id(1) : (uint32_t)st->st_gid);
    uint32_t fmode = mode_from_db ? rec.mode : (uint32_t)(st->st_mode & 07777u);

    uint32_t ids[8];
    fake_ids_current(ids);
    uint32_t cuid = use_effective ? ids[1] : ids[0];
    uint32_t cgid = use_effective ? ids[5] : ids[4];

    if (cuid == 0 || fake_ids_capable(1 /* CAP_DAC_OVERRIDE */)) {
        /* Linux: root/CAP_DAC_OVERRIDE bypasses R_OK/W_OK; X_OK on a regular
         * file still requires at least one execute bit. */
        if ((req & 1u) && (st->st_mode & S_IFMT_) != S_IFDIR_ && !(fmode & 0111u))
            return -EACCES;
        return 0;
    }

    unsigned perm;
    if (cuid == fuid) {
        perm = (fmode >> 6) & 7u;
    } else if (cgid == fgid || in_groups(fgid)) {
        perm = (fmode >> 3) & 7u;
    } else {
        perm = fmode & 7u;
        /* Unrecorded files on host filesystems whose mount masks 'other' bits
         * (e.g. 0660/0771 shared mounts): preserve read/exec visibility from
         * the owner bits while still strictly denying unprivileged W_OK. */
        if (!mode_from_db)
            perm |= ((fmode >> 6) & 5u);
    }
    return ((req & ~perm) == 0) ? 0 : -EACCES;
}

int owners_dac_active(void)
{
    if (!g_payload_config.enforce_dac)
        return 0;
    uint32_t cuid = fake_ids_fs(0);
    if (cuid == 0 || cuid < g_payload_config.dac_min_uid)
        return 0;
    if (fake_ids_capable(1 /* CAP_DAC_OVERRIDE */))
        return 0;
    return 1;
}

long owners_check_dac(const struct stat *st, unsigned mode)
{
    unsigned req = mode & 7u; /* R_OK=4, W_OK=2, X_OK=1 */
    if (!req || !g_payload_config.enforce_dac)
        return 0;
    uint32_t cuid = fake_ids_fs(0);
    if (cuid == 0 || cuid < g_payload_config.dac_min_uid)
        return 0;
    struct owner_record rec;
    int hit = find(st, &rec);
    int mode_from_db = hit && (rec.flags & OWNER_MODE);
    uint32_t fuid = (hit && (rec.flags & OWNER_IDS)) ? rec.uid
                  : (fake_ids_host_owned(st->st_uid, 0) ? default_owner_id(0) : (uint32_t)st->st_uid);
    uint32_t fgid = (hit && (rec.flags & OWNER_IDS)) ? rec.gid
                  : (fake_ids_host_owned(st->st_gid, 1) ? default_owner_id(1) : (uint32_t)st->st_gid);
    uint32_t fmode = mode_from_db ? rec.mode : (uint32_t)(st->st_mode & 07777u);
    if (fake_ids_capable(1 /* CAP_DAC_OVERRIDE */)) {
        if ((req & 1u) && (st->st_mode & S_IFMT_) != S_IFDIR_ && !(fmode & 0111u))
            return -EACCES;
        return 0;
    }
    if (!(req & 2u) && fake_ids_capable(2 /* CAP_DAC_READ_SEARCH */))
        return 0;
    uint32_t cgid = fake_ids_fs(1);
    unsigned perm;
    if (cuid == fuid) {
        perm = (fmode >> 6) & 7u;
    } else if (cgid == fgid || in_groups(fgid)) {
        perm = (fmode >> 3) & 7u;
    } else {
        perm = fmode & 7u;
        /* Unrecorded host files/dirs whose host umask or mount masks 'other'
         * bits (e.g. 0770/0750/0660) while keeping group bits non-zero:
         * preserve read/exec visibility from owner bits while still strictly
         * denying unprivileged W_OK and keeping owner-only 0700/0600 private. */
        if (!mode_from_db && (fmode & 0070u) != 0u)
            perm |= ((fmode >> 6) & 5u);
    }
    return ((req & ~perm) == 0) ? 0 : -EACCES;
}
