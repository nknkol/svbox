/* SPDX-License-Identifier: MIT */
/* Stage 3: Cross-process shared immutable --lower VFS cache (crash-safe
 * per-slot seqlock + 4-way linear probe in MAP_SHARED CONFIG_VFS_CACHE_FD)
 * + per-process coherent upper-directory Bloom summaries. */
#include <asm/stat.h>
#include <asm/unistd.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#define PAYLOAD_BUILD 1
#include "config.h"
#include "hook_runtime.h"
#include "host_syscall.h"
#include "prof.h"
#include "sigsafe_lock.h"
#include "vfs_cache.h"

extern long raw_syscall(long number, long a1, long a2, long a3, long a4, long a5, long a6);

#define AT_FDCWD_            (-100)
#define AT_SYMLINK_NOFOLLOW_ 0x100
#define O_RDONLY_            0
#define O_DIRECTORY_         040000
#define O_NOFOLLOW_          0100000
#define O_CLOEXEC_           02000000
#define S_IFMT_              0170000
#define S_IFDIR_             0040000
#define PROT_RW_             3
#define MAP_SHARED_          0x01
#define MAP_PRIV_ANON_       0x22

#define RO_SHM_MAGIC         0x53564653u /* "SVFS" */
#define RO_SHM_VERSION       1u
#define RO_STAT_SLOTS        8192u
#define RO_STAT_PATH_MAX     256u
#define RO_LINK_SLOTS        512u
#define RO_LINK_PATH_MAX     256u
#define RO_PROBE_WAYS        4u
#define RO_LAYER_ALL_ABSENT  0xFFu
#define UPPER_DIR_SLOTS      64u

struct ro_stat_entry {
    uint32_t seq;          /* seqlock: even=stable, odd=writer active */
    uint16_t rel_len;
    uint8_t  layer;        /* 1..CONFIG_MAX_LOWERS, or RO_LAYER_ALL_ABSENT */
    uint8_t  state;        /* 0=empty, 1=exists, 2=enoent */
    uint8_t  empty_dir;    /* 0=no, 1=yes (for S_IFDIR) */
    int8_t   opaque_state; /* -1=unknown, 0=no, 1=yes */
    int8_t   wh_state;     /* -1=unknown, 0=no, 1=yes */
    uint8_t  aux_mask;     /* lower_mask for RO_LAYER_ALL_ABSENT */
    uint64_t hash;         /* FNV-1a including layer root path + layer + rel */
    char     rel[RO_STAT_PATH_MAX];
    struct stat st;
};

struct ro_link_entry {
    uint32_t seq;          /* seqlock: even=stable, odd=writer active */
    uint16_t path_len;
    uint16_t target_len;
    int32_t  err;          /* 0 = valid target, < 0 = cached negative errno */
    uint32_t _pad;
    uint64_t hash;
    char     path[RO_LINK_PATH_MAX];
    char     target[RO_LINK_PATH_MAX];
};

struct ro_shm_pool {
    uint32_t magic;
    uint32_t version;
    uint32_t _hdr_pad[14];
    struct ro_stat_entry stats[RO_STAT_SLOTS];
    struct ro_link_entry links[RO_LINK_SLOTS];
};

_Static_assert(sizeof(struct ro_shm_pool) <= CONFIG_VFS_CACHE_BYTES,
               "ro_shm_pool exceeds CONFIG_VFS_CACHE_BYTES");

struct upper_dir_entry {
    uint8_t  state;       /* 0=empty, 1=warming, 2=cached */
    uint8_t  stable_hits;
    uint32_t mut_gen;
    uint64_t dev;
    uint64_t ino;
    long     mtime;
    long     mtime_nsec;
    long     ctime;
    long     ctime_nsec;
    long     size;
    unsigned int nlink;
    struct vfs_upper_dir_info info;
};

struct upper_priv_pool {
    struct upper_dir_entry upper_dirs[UPPER_DIR_SLOTS];
};

static struct ro_shm_pool *g_ro_shm = NULL;
static struct upper_priv_pool *g_upper_pool = NULL;
static struct svbox_sigsafe_lock g_upper_lock;
static volatile uint32_t g_upper_mut_gen = 1u;

static uint64_t g_layer_hashes[CONFIG_MAX_LOWERS + 1];
static uint64_t g_all_lowers_hash;
static volatile int g_hashes_ready;

static inline bool bytes_eq(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

static uint64_t fnv1a_bytes(uint64_t seed, const char *s, size_t n)
{
    uint64_t h = seed;
    for (size_t i = 0; i < n; i++) {
        h ^= (unsigned char)s[i];
        h *= 0x100000001b3ULL;
    }
    return h ? h : 1ULL;
}

static void ensure_layer_hashes(void)
{
    if (__atomic_load_n(&g_hashes_ready, __ATOMIC_ACQUIRE))
        return;
    const payload_config_t *cfg = &g_payload_config;
    if (cfg->root[0]) {
        const char *r = cfg->root;
        size_t rn = strlen(r);
        while (rn > 1 && r[rn - 1] == '/') rn--;
        g_layer_hashes[0] = fnv1a_bytes(0xcbf29ce484222325ULL, r, rn);
    }
    uint64_t all = 0xcbf29ce484222325ULL;
    for (int i = 0; i < cfg->lower_count && i < CONFIG_MAX_LOWERS; i++) {
        const char *l = cfg->lower[i];
        size_t n = strlen(l);
        while (n > 1 && l[n - 1] == '/') n--;
        uint64_t lh = fnv1a_bytes(0xcbf29ce484222325ULL ^ ((uint64_t)(i + 1) * 0x9e3779b97f4a7c15ULL), l, n);
        g_layer_hashes[i + 1] = lh;
        all ^= lh;
        all *= 0x100000001b3ULL;
    }
    g_all_lowers_hash = all ? all : 1ULL;
    __atomic_store_n(&g_hashes_ready, 1, __ATOMIC_RELEASE);
}

static struct ro_shm_pool *ro_shm_get(void)
{
    struct ro_shm_pool *p = __atomic_load_n(&g_ro_shm, __ATOMIC_ACQUIRE);
    if (p)
        return p;
    ensure_layer_hashes();

    size_t sz = CONFIG_VFS_CACHE_BYTES;
    long mem = -1;
    int shared = 0;
    if (g_payload_config.vfs_cache_fd >= 0 && !g_payload_config.isolate) {
        mem = svbox_internal_mmap(sz, PROT_RW_, MAP_SHARED_, g_payload_config.vfs_cache_fd, 0);
        if ((unsigned long)mem < (unsigned long)-4095)
            shared = 1;
    }
    if (!shared) {
        sz = (sizeof(struct ro_shm_pool) + 4095u) & ~(size_t)4095u;
        mem = svbox_internal_mmap(sz, PROT_RW_, MAP_PRIV_ANON_, -1, 0);
        if ((unsigned long)mem >= (unsigned long)-4095)
            return NULL;
    }
    struct ro_shm_pool *np = (struct ro_shm_pool *)(uintptr_t)mem;
    if (__atomic_load_n(&np->magic, __ATOMIC_ACQUIRE) != RO_SHM_MAGIC) {
        __atomic_store_n(&np->version, RO_SHM_VERSION, __ATOMIC_RELAXED);
        __atomic_store_n(&np->magic, RO_SHM_MAGIC, __ATOMIC_RELEASE);
    }
    struct ro_shm_pool *expected = NULL;
    if (!__atomic_compare_exchange_n(&g_ro_shm, &expected, np, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        svbox_internal_munmap((void *)(uintptr_t)mem, sz);
        return expected;
    }
    hook_note_internal((uintptr_t)mem, sz);
    return np;
}

static void upper_lock(void)
{
    svbox_sigsafe_lock(&g_upper_lock);
}

static void upper_unlock(void)
{
    svbox_sigsafe_unlock(&g_upper_lock);
}

void vfs_cache_post_fork(void)
{
    svbox_sigsafe_lock_reset(&g_upper_lock);
}

static struct upper_priv_pool *upper_pool_get(void)
{
    struct upper_priv_pool *p = __atomic_load_n(&g_upper_pool, __ATOMIC_ACQUIRE);
    if (p)
        return p;
    size_t sz = (sizeof(struct upper_priv_pool) + 4095u) & ~(size_t)4095u;
    long mem = svbox_internal_mmap(sz, PROT_RW_, MAP_PRIV_ANON_, -1, 0);
    if ((unsigned long)mem >= (unsigned long)-4095)
        return NULL;
    struct upper_priv_pool *np = (struct upper_priv_pool *)(uintptr_t)mem;
    struct upper_priv_pool *expected = NULL;
    if (!__atomic_compare_exchange_n(&g_upper_pool, &expected, np, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        svbox_internal_munmap((void *)(uintptr_t)mem, sz);
        return expected;
    }
    hook_note_internal((uintptr_t)mem, sz);
    return np;
}

/* Non-blocking crash-safe seqlock acquisition for shared cache slots.
 * If another process died mid-write (seq stuck odd), never blocks: returns 0. */
static inline int seq_try_lock(uint32_t *seqp, uint32_t *saved_s)
{
    for (int tries = 0; tries < 24; tries++) {
        uint32_t s = __atomic_load_n(seqp, __ATOMIC_ACQUIRE);
        if (s & 1u) {
            __asm__ volatile("yield" ::: "memory");
            continue;
        }
        if (__atomic_compare_exchange_n(seqp, &s, s + 1u, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            *saved_s = s;
            return 1;
        }
    }
    return 0;
}

static inline void seq_unlock(uint32_t *seqp, uint32_t saved_s)
{
    __atomic_store_n(seqp, saved_s + 2u, __ATOMIC_RELEASE);
}

/* Lock-free seqlock snapshot read of one ro_stat_entry. */
static bool ro_stat_read_match(const struct ro_stat_entry *e, uint64_t h, uint8_t layer,
                               uint8_t aux_mask, const char *rel, size_t rel_len,
                               struct ro_stat_entry *out)
{
    for (int tries = 0; tries < 3; tries++) {
        uint32_t s1 = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
        if (s1 & 1u) {
            __asm__ volatile("yield" ::: "memory");
            continue;
        }
        uint8_t state = e->state;
        uint64_t eh = e->hash;
        uint8_t elayer = e->layer;
        uint16_t erlen = e->rel_len;
        uint8_t emask = e->aux_mask;
        if (state == 0 || eh != h || elayer != layer || erlen != (uint16_t)rel_len ||
            (layer == RO_LAYER_ALL_ABSENT && emask != aux_mask)) {
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&e->seq, __ATOMIC_ACQUIRE) == s1)
                return false;
            continue;
        }
        char rel_copy[RO_STAT_PATH_MAX];
        memcpy(rel_copy, e->rel, rel_len);
        out->state = state;
        out->empty_dir = e->empty_dir;
        out->opaque_state = e->opaque_state;
        out->wh_state = e->wh_state;
        if (state == 1)
            out->st = e->st;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t s2 = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
        if (s1 == s2)
            return bytes_eq(rel_copy, rel, rel_len);
    }
    return false;
}

static struct ro_stat_entry *ro_stat_choose_write_slot(struct ro_shm_pool *pool, uint64_t h,
                                                       uint8_t layer, uint8_t aux_mask,
                                                       const char *rel, size_t rel_len,
                                                       uint32_t *saved_s)
{
    uint32_t base = (uint32_t)(h & (RO_STAT_SLOTS - 1u));
    int empty_way = -1;
    for (uint32_t w = 0; w < RO_PROBE_WAYS; w++) {
        uint32_t idx = (base + w) & (RO_STAT_SLOTS - 1u);
        struct ro_stat_entry *e = &pool->stats[idx];
        uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
        if (s & 1u) continue;
        if (e->state == 0) {
            if (empty_way < 0) empty_way = (int)w;
            continue;
        }
        if (e->hash == h && e->layer == layer && e->rel_len == (uint16_t)rel_len &&
            (layer != RO_LAYER_ALL_ABSENT || e->aux_mask == aux_mask)) {
            if (seq_try_lock(&e->seq, saved_s))
                return e;
            return NULL;
        }
    }
    uint32_t pick = (empty_way >= 0) ? (uint32_t)empty_way : (uint32_t)((h >> 32) & (RO_PROBE_WAYS - 1u));
    for (uint32_t k = 0; k < RO_PROBE_WAYS; k++) {
        uint32_t idx = (base + ((pick + k) & (RO_PROBE_WAYS - 1u))) & (RO_STAT_SLOTS - 1u);
        struct ro_stat_entry *e = &pool->stats[idx];
        if (seq_try_lock(&e->seq, saved_s))
            return e;
    }
    return NULL;
}

static bool probe_dir_empty(const char *host_path, const struct stat *st)
{
    if (st->st_nlink > 2)
        return false;
    long fd = host_syscall(__NR_openat, AT_FDCWD_, (long)host_path,
                           O_RDONLY_ | O_DIRECTORY_ | O_NOFOLLOW_ | O_CLOEXEC_, 0, 0, 0);
    if (fd < 0)
        return false;
    unsigned char buf[1024];
    bool empty = true;
    for (;;) {
        long n = raw_syscall(__NR_getdents64, fd, (long)buf, sizeof(buf), 0, 0, 0);
        if (n < 0) {
            empty = false;
            break;
        }
        if (n == 0)
            break;
        size_t off = 0;
        while (off < (size_t)n) {
            unsigned short reclen = 0;
            memcpy(&reclen, buf + off + 16, sizeof(reclen));
            if (reclen < 20 || off + reclen > (size_t)n) {
                empty = false;
                break;
            }
            const char *name = (const char *)(buf + off + 19);
            if (!(name[0] == '.' && (name[1] == 0 || (name[1] == '.' && name[2] == 0)))) {
                empty = false;
                break;
            }
            off += reclen;
        }
        if (!empty)
            break;
    }
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    return empty;
}

int vfs_ro_lookup(int layer, const char *host_path, const char *rel, size_t rel_len,
                  bool check_opaque, const char *opaque_path,
                  bool check_wh, const char *wh_path,
                  struct stat *st_out, bool *is_empty_dir_out,
                  bool *is_opaque_out, bool *has_wh_out)
{
    if (is_empty_dir_out) *is_empty_dir_out = false;
    if (is_opaque_out) *is_opaque_out = false;
    if (has_wh_out) *has_wh_out = false;

    bool cacheable = (layer >= 0 && layer <= CONFIG_MAX_LOWERS && rel_len < RO_STAT_PATH_MAX);
    struct ro_shm_pool *pool = cacheable ? ro_shm_get() : NULL;
    uint64_t h = 0;

    if (pool) {
        h = fnv1a_bytes(g_layer_hashes[layer], rel, rel_len);
        uint32_t base = (uint32_t)(h & (RO_STAT_SLOTS - 1u));
        struct ro_stat_entry snap;
        struct ro_stat_entry *hit_slot = NULL;
        for (uint32_t w = 0; w < RO_PROBE_WAYS; w++) {
            struct ro_stat_entry *e = &pool->stats[(base + w) & (RO_STAT_SLOTS - 1u)];
            if (ro_stat_read_match(e, h, (uint8_t)layer, 0, rel, rel_len, &snap)) {
                hit_slot = e;
                break;
            }
        }
        if (hit_slot) {
            if (snap.state == 1) {
                prof_record_vfs_ro(1, 0);
                if (st_out) *st_out = snap.st;
                if (is_empty_dir_out) *is_empty_dir_out = (snap.empty_dir != 0);
                if (check_opaque && opaque_path && ((snap.st.st_mode & S_IFMT_) == S_IFDIR_)) {
                    int8_t opq = snap.opaque_state;
                    if (opq < 0) {
                        struct stat tmp;
                        opq = (host_syscall(__NR_newfstatat, AT_FDCWD_, (long)opaque_path,
                                            (long)&tmp, AT_SYMLINK_NOFOLLOW_, 0, 0) == 0) ? 1 : 0;
                        uint32_t sv;
                        if (seq_try_lock(&hit_slot->seq, &sv)) {
                            if (hit_slot->state == 1 && hit_slot->hash == h &&
                                hit_slot->layer == (uint8_t)layer &&
                                hit_slot->rel_len == (uint16_t)rel_len &&
                                bytes_eq(hit_slot->rel, rel, rel_len))
                                hit_slot->opaque_state = opq;
                            seq_unlock(&hit_slot->seq, sv);
                        }
                    }
                    if (is_opaque_out) *is_opaque_out = (opq > 0);
                }
                return 1;
            }
            /* Cached ENOENT */
            prof_record_vfs_ro(1, 1);
            if (check_wh && wh_path) {
                int8_t wh = snap.wh_state;
                if (wh < 0) {
                    struct stat tmp;
                    wh = (host_syscall(__NR_newfstatat, AT_FDCWD_, (long)wh_path,
                                       (long)&tmp, AT_SYMLINK_NOFOLLOW_, 0, 0) == 0) ? 1 : 0;
                    uint32_t sv;
                    if (seq_try_lock(&hit_slot->seq, &sv)) {
                        if (hit_slot->state == 2 && hit_slot->hash == h &&
                            hit_slot->layer == (uint8_t)layer &&
                            hit_slot->rel_len == (uint16_t)rel_len &&
                            bytes_eq(hit_slot->rel, rel, rel_len))
                            hit_slot->wh_state = wh;
                        seq_unlock(&hit_slot->seq, sv);
                    }
                }
                if (has_wh_out) *has_wh_out = (wh > 0);
            }
            return 0;
        }
    }

    /* Cache miss: perform host lstat */
    if (pool)
        prof_record_vfs_ro(0, 0);
    struct stat st;
    long rc = host_syscall(__NR_newfstatat, AT_FDCWD_, (long)host_path,
                           (long)&st, AT_SYMLINK_NOFOLLOW_, 0, 0);
    if (rc == 0) {
        bool is_dir = (st.st_mode & S_IFMT_) == S_IFDIR_;
        bool empty_dir = is_dir ? probe_dir_empty(host_path, &st) : false;
        int8_t opq = -1;
        if (is_dir && check_opaque && opaque_path) {
            struct stat tmp;
            opq = (host_syscall(__NR_newfstatat, AT_FDCWD_, (long)opaque_path,
                                (long)&tmp, AT_SYMLINK_NOFOLLOW_, 0, 0) == 0) ? 1 : 0;
        }
        if (pool) {
            uint32_t sv;
            struct ro_stat_entry *e = ro_stat_choose_write_slot(pool, h, (uint8_t)layer, 0,
                                                                rel, rel_len, &sv);
            if (e) {
                e->hash = h;
                e->rel_len = (uint16_t)rel_len;
                e->layer = (uint8_t)layer;
                e->state = 1;
                e->empty_dir = empty_dir ? 1 : 0;
                e->opaque_state = opq;
                e->wh_state = -1;
                e->aux_mask = 0;
                memcpy(e->rel, rel, rel_len);
                e->rel[rel_len] = 0;
                e->st = st;
                seq_unlock(&e->seq, sv);
            }
        }
        if (st_out) *st_out = st;
        if (is_empty_dir_out) *is_empty_dir_out = empty_dir;
        if (is_opaque_out) *is_opaque_out = (opq > 0);
        return 1;
    }

    int8_t wh = -1;
    if (check_wh && wh_path) {
        struct stat tmp;
        wh = (host_syscall(__NR_newfstatat, AT_FDCWD_, (long)wh_path,
                           (long)&tmp, AT_SYMLINK_NOFOLLOW_, 0, 0) == 0) ? 1 : 0;
    }
    if (pool && (rc == -ENOENT || rc == -ENOTDIR)) {
        uint32_t sv;
        struct ro_stat_entry *e = ro_stat_choose_write_slot(pool, h, (uint8_t)layer, 0,
                                                            rel, rel_len, &sv);
        if (e) {
            e->hash = h;
            e->rel_len = (uint16_t)rel_len;
            e->layer = (uint8_t)layer;
            e->state = 2;
            e->empty_dir = 0;
            e->opaque_state = -1;
            e->wh_state = wh;
            e->aux_mask = 0;
            memcpy(e->rel, rel, rel_len);
            e->rel[rel_len] = 0;
            seq_unlock(&e->seq, sv);
        }
    }
    if (has_wh_out) *has_wh_out = (wh > 0);
    return 0;
}

bool vfs_ro_absent_in_all_lowers(uint32_t lower_mask, const char *rel, size_t rel_len)
{
    if (!lower_mask || lower_mask > 0xFFu || rel_len >= RO_STAT_PATH_MAX)
        return false;
    struct ro_shm_pool *pool = ro_shm_get();
    if (!pool)
        return false;
    uint64_t seed = g_all_lowers_hash ^ ((uint64_t)lower_mask * 0xc2b2ae3d27d4eb4fULL);
    uint64_t h = fnv1a_bytes(seed, rel, rel_len);
    uint32_t base = (uint32_t)(h & (RO_STAT_SLOTS - 1u));
    struct ro_stat_entry snap;
    for (uint32_t w = 0; w < RO_PROBE_WAYS; w++) {
        struct ro_stat_entry *e = &pool->stats[(base + w) & (RO_STAT_SLOTS - 1u)];
        if (ro_stat_read_match(e, h, RO_LAYER_ALL_ABSENT, (uint8_t)lower_mask,
                               rel, rel_len, &snap) && snap.state == 2) {
            prof_record_vfs_ro(1, 1);
            return true;
        }
    }
    return false;
}

void vfs_ro_mark_absent_in_all_lowers(uint32_t lower_mask, const char *rel, size_t rel_len)
{
    if (!lower_mask || lower_mask > 0xFFu || rel_len >= RO_STAT_PATH_MAX)
        return;
    struct ro_shm_pool *pool = ro_shm_get();
    if (!pool)
        return;
    uint64_t seed = g_all_lowers_hash ^ ((uint64_t)lower_mask * 0xc2b2ae3d27d4eb4fULL);
    uint64_t h = fnv1a_bytes(seed, rel, rel_len);
    uint32_t sv;
    struct ro_stat_entry *e = ro_stat_choose_write_slot(pool, h, RO_LAYER_ALL_ABSENT,
                                                        (uint8_t)lower_mask, rel, rel_len, &sv);
    if (e) {
        e->hash = h;
        e->rel_len = (uint16_t)rel_len;
        e->layer = RO_LAYER_ALL_ABSENT;
        e->state = 2;
        e->empty_dir = 0;
        e->opaque_state = -1;
        e->wh_state = 0;
        e->aux_mask = (uint8_t)lower_mask;
        memcpy(e->rel, rel, rel_len);
        e->rel[rel_len] = 0;
        seq_unlock(&e->seq, sv);
    }
}

static bool host_in_ro_lower(const char *host_path)
{
    const payload_config_t *cfg = &g_payload_config;
    if (cfg->isolate || cfg->lower_count <= 0)
        return false;
    if (cfg->guard >= GUARD_PATHS && cfg->mount_access_observe[0] == 'r' && cfg->root[0]) {
        const char *r = cfg->root;
        size_t rn = strlen(r);
        while (rn > 1 && r[rn - 1] == '/') rn--;
        if (rn > 1 && strncmp(host_path, r, rn) == 0 && (host_path[rn] == '/' || host_path[rn] == 0))
            return true;
    }
    for (int i = 0; i < cfg->lower_count && i < CONFIG_MAX_LOWERS; i++) {
        if (cfg->lower_image[i][0])
            continue;
        const char *l = cfg->lower[i];
        size_t n = strlen(l);
        while (n > 1 && l[n - 1] == '/') n--;
        if (n > 1 && strncmp(host_path, l, n) == 0 && (host_path[n] == '/' || host_path[n] == 0))
            return true;
    }
    return false;
}

static bool ro_link_read_match(const struct ro_link_entry *e, uint64_t h,
                               const char *host_path, size_t plen,
                               char *out, size_t size, int *res_out)
{
    for (int tries = 0; tries < 3; tries++) {
        uint32_t s1 = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
        if (s1 & 1u) {
            __asm__ volatile("yield" ::: "memory");
            continue;
        }
        uint64_t eh = e->hash;
        uint16_t eplen = e->path_len;
        if (eh != h || eplen != (uint16_t)plen) {
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&e->seq, __ATOMIC_ACQUIRE) == s1)
                return false;
            continue;
        }
        char pcopy[RO_LINK_PATH_MAX];
        char tcopy[RO_LINK_PATH_MAX];
        memcpy(pcopy, e->path, plen);
        int32_t err = e->err;
        uint16_t tlen = e->target_len;
        if (err == 0 && tlen > 0 && tlen < RO_LINK_PATH_MAX)
            memcpy(tcopy, e->target, tlen);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t s2 = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
        if (s1 == s2) {
            if (!bytes_eq(pcopy, host_path, plen))
                return false;
            if (err < 0) {
                *res_out = (int)err;
                return true;
            }
            if (tlen >= RO_LINK_PATH_MAX)
                return false;
            size_t n = tlen < size ? tlen : size;
            memcpy(out, tcopy, n);
            *res_out = (int)n;
            return true;
        }
    }
    return false;
}

static struct ro_link_entry *ro_link_choose_write_slot(struct ro_shm_pool *pool, uint64_t h,
                                                       size_t plen, uint32_t *saved_s)
{
    uint32_t base = (uint32_t)(h & (RO_LINK_SLOTS - 1u));
    int empty_way = -1;
    for (uint32_t w = 0; w < RO_PROBE_WAYS; w++) {
        uint32_t idx = (base + w) & (RO_LINK_SLOTS - 1u);
        struct ro_link_entry *e = &pool->links[idx];
        uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
        if (s & 1u) continue;
        if (e->hash == 0) {
            if (empty_way < 0) empty_way = (int)w;
            continue;
        }
        if (e->hash == h && e->path_len == (uint16_t)plen) {
            if (seq_try_lock(&e->seq, saved_s))
                return e;
            return NULL;
        }
    }
    uint32_t pick = (empty_way >= 0) ? (uint32_t)empty_way : (uint32_t)((h >> 32) & (RO_PROBE_WAYS - 1u));
    for (uint32_t k = 0; k < RO_PROBE_WAYS; k++) {
        uint32_t idx = (base + ((pick + k) & (RO_PROBE_WAYS - 1u))) & (RO_LINK_SLOTS - 1u);
        struct ro_link_entry *e = &pool->links[idx];
        if (seq_try_lock(&e->seq, saved_s))
            return e;
    }
    return NULL;
}

int vfs_ro_readlink(const char *host_path, char *out, size_t size)
{
    if (!host_path || !host_in_ro_lower(host_path))
        return -EAGAIN;
    size_t plen = strlen(host_path);
    if (plen >= RO_LINK_PATH_MAX)
        return -EAGAIN;
    struct ro_shm_pool *pool = ro_shm_get();
    if (!pool)
        return -EAGAIN;

    uint64_t h = fnv1a_bytes(0xcbf29ce484222325ULL, host_path, plen);
    uint32_t base = (uint32_t)(h & (RO_LINK_SLOTS - 1u));
    for (uint32_t w = 0; w < RO_PROBE_WAYS; w++) {
        const struct ro_link_entry *e = &pool->links[(base + w) & (RO_LINK_SLOTS - 1u)];
        int res = 0;
        if (ro_link_read_match(e, h, host_path, plen, out, size, &res)) {
            prof_record_vfs_link(1);
            return res;
        }
    }
    prof_record_vfs_link(0);

    char tmp[RO_LINK_PATH_MAX];
    long r = host_syscall(__NR_readlinkat, AT_FDCWD_, (long)host_path, (long)tmp, sizeof(tmp), 0, 0);
    if (r >= 0 && (size_t)r < sizeof(tmp)) {
        uint32_t sv;
        struct ro_link_entry *e = ro_link_choose_write_slot(pool, h, plen, &sv);
        if (e) {
            e->hash = h;
            e->path_len = (uint16_t)plen;
            e->target_len = (uint16_t)r;
            e->err = 0;
            memcpy(e->path, host_path, plen + 1);
            memcpy(e->target, tmp, (size_t)r);
            e->target[r] = 0;
            seq_unlock(&e->seq, sv);
        }
        size_t n = (size_t)r < size ? (size_t)r : size;
        memcpy(out, tmp, n);
        return (int)n;
    }
    if (r < 0 && (r == -EINVAL || r == -ENOENT)) {
        uint32_t sv;
        struct ro_link_entry *e = ro_link_choose_write_slot(pool, h, plen, &sv);
        if (e) {
            e->hash = h;
            e->path_len = (uint16_t)plen;
            e->target_len = 0;
            e->err = (int32_t)r;
            memcpy(e->path, host_path, plen + 1);
            seq_unlock(&e->seq, sv);
        }
        return (int)r;
    }
    return -EAGAIN;
}

void vfs_upper_note_mutation(void)
{
    __atomic_add_fetch(&g_upper_mut_gen, 1u, __ATOMIC_RELEASE);
}

static inline void bloom_add(uint64_t bloom[4], const char *name, size_t len)
{
    uint64_t h1 = fnv1a_bytes(0xcbf29ce484222325ULL, name, len);
    uint64_t h2 = (h1 >> 32) ^ (h1 * 0x9e3779b97f4a7c15ULL);
    uint32_t b1 = (uint32_t)(h1 & 255u);
    uint32_t b2 = (uint32_t)(h2 & 255u);
    bloom[b1 >> 6] |= 1ULL << (b1 & 63u);
    bloom[b2 >> 6] |= 1ULL << (b2 & 63u);
}

bool vfs_upper_bloom_may_contain(const struct vfs_upper_dir_info *info,
                                 const char *name, size_t len)
{
    if (!info || !info->bloom_valid)
        return true;
    uint64_t h1 = fnv1a_bytes(0xcbf29ce484222325ULL, name, len);
    uint64_t h2 = (h1 >> 32) ^ (h1 * 0x9e3779b97f4a7c15ULL);
    uint32_t b1 = (uint32_t)(h1 & 255u);
    uint32_t b2 = (uint32_t)(h2 & 255u);
    return ((info->bloom[b1 >> 6] >> (b1 & 63u)) & 1ULL) &&
           ((info->bloom[b2 >> 6] >> (b2 & 63u)) & 1ULL);
}

bool vfs_upper_dir_probe(const char *host_dir, const struct stat *dir_st,
                         struct vfs_upper_dir_info *out)
{
    if (!host_dir || !dir_st || !out)
        return false;
    struct upper_priv_pool *pool = upper_pool_get();
    if (!pool)
        return false;

    uint32_t cur_gen = __atomic_load_n(&g_upper_mut_gen, __ATOMIC_ACQUIRE);
    uint64_t key = (uint64_t)dir_st->st_ino * 0x9e3779b97f4a7c15ULL ^
                   (uint64_t)dir_st->st_dev * 0xc2b2ae3d27d4eb4fULL;
    uint32_t slot = (uint32_t)((key ^ (key >> 16)) & (UPPER_DIR_SLOTS - 1u));

    upper_lock();
    struct upper_dir_entry *e = &pool->upper_dirs[slot];
    bool sig_match = (e->state != 0 && e->mut_gen == cur_gen &&
                      e->dev == (uint64_t)dir_st->st_dev && e->ino == (uint64_t)dir_st->st_ino &&
                      e->mtime == dir_st->st_mtime && e->mtime_nsec == dir_st->st_mtime_nsec &&
                      e->ctime == dir_st->st_ctime && e->ctime_nsec == dir_st->st_ctime_nsec &&
                      e->size == dir_st->st_size && e->nlink == dir_st->st_nlink);
    if (sig_match && e->state == 2) {
        *out = e->info;
        upper_unlock();
        return true;
    }
    if (!sig_match) {
        e->state = 1;
        e->stable_hits = 1;
        e->mut_gen = cur_gen;
        e->dev = (uint64_t)dir_st->st_dev;
        e->ino = (uint64_t)dir_st->st_ino;
        e->mtime = dir_st->st_mtime;
        e->mtime_nsec = dir_st->st_mtime_nsec;
        e->ctime = dir_st->st_ctime;
        e->ctime_nsec = dir_st->st_ctime_nsec;
        e->size = dir_st->st_size;
        e->nlink = dir_st->st_nlink;
        upper_unlock();
        return false;
    }
    if (e->state == 1 && e->stable_hits < 8) {
        e->stable_hits++;
        upper_unlock();
        return false;
    }
    upper_unlock();

    long fd = host_syscall(__NR_openat, AT_FDCWD_, (long)host_dir,
                           O_RDONLY_ | O_DIRECTORY_ | O_NOFOLLOW_ | O_CLOEXEC_, 0, 0, 0);
    if (fd < 0)
        return false;

    struct vfs_upper_dir_info info;
    memset(&info, 0, sizeof(info));
    info.bloom_valid = true;

    unsigned char buf[2048];
    int count = 0;
    bool ok = true;
    for (;;) {
        long n = raw_syscall(__NR_getdents64, fd, (long)buf, sizeof(buf), 0, 0, 0);
        if (n < 0) {
            ok = false;
            break;
        }
        if (n == 0)
            break;
        size_t off = 0;
        while (off < (size_t)n) {
            unsigned short reclen = 0;
            memcpy(&reclen, buf + off + 16, sizeof(reclen));
            if (reclen < 20 || off + reclen > (size_t)n) {
                ok = false;
                break;
            }
            const char *name = (const char *)(buf + off + 19);
            if (!(name[0] == '.' && (name[1] == 0 || (name[1] == '.' && name[2] == 0)))) {
                size_t nlen = strlen(name);
                if (name[0] == '.' && name[1] == 'w' && name[2] == 'h' && name[3] == '.') {
                    info.has_any_wh = true;
                    if (strcmp(name, ".wh..wh..opq") == 0)
                        info.has_opaque = true;
                } else {
                    count++;
                    if (count <= 128)
                        bloom_add(info.bloom, name, nlen);
                    else
                        info.bloom_valid = false;
                }
            }
            off += reclen;
        }
        if (!ok)
            break;
    }
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    if (!ok)
        return false;

    uint32_t gen_after = __atomic_load_n(&g_upper_mut_gen, __ATOMIC_ACQUIRE);
    if (gen_after == cur_gen) {
        upper_lock();
        e = &pool->upper_dirs[slot];
        e->state = 2;
        e->mut_gen = cur_gen;
        e->dev = (uint64_t)dir_st->st_dev;
        e->ino = (uint64_t)dir_st->st_ino;
        e->mtime = dir_st->st_mtime;
        e->mtime_nsec = dir_st->st_mtime_nsec;
        e->ctime = dir_st->st_ctime;
        e->ctime_nsec = dir_st->st_ctime_nsec;
        e->size = dir_st->st_size;
        e->nlink = dir_st->st_nlink;
        e->info = info;
        upper_unlock();
    }
    *out = info;
    return true;
}
