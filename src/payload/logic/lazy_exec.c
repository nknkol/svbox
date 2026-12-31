/* SPDX-License-Identifier: MIT */
/* Stage 2: Unified lazy demand-paged exec loading (PROT_NONE + SIGSEGV)
 * and BL / out-of-range BRK #0x5B00 (SIGTRAP) hybrid zero-seccomp interception. */
#define PAYLOAD_BUILD 1
#include <asm/unistd.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "config.h"
#include "elf_abi.h"
#include "hook_runtime.h"
#include "lazy_exec.h"
#include "mem_fastpath.h"
#include "payload_stack.h"
#include "payload_util.h"
#include "platform.h"
#include "prof.h"
#include "seccomp_emu.h"
#include "sigsafe_lock.h"
#include "stub.h"
#include "syscall_nums.h"

#define LAZY_EXEC_MAX_SEGS      64u
#define LAZY_DEFAULT_THRESH     (1u * 1024u * 1024u) /* 1 MiB (covers GTK/ICU/OpenSSL/V8 .so) */
#define LAZY_DEFAULT_CHUNK_SH   17u                  /* 128 KiB */

#define LAZY_CHUNK_UNLOADED     0u
#define LAZY_CHUNK_LOADING      1u
#define LAZY_CHUNK_READY        2u
#define LAZY_CHUNK_ERROR        3u

extern long raw_syscall(long number, long a1, long a2, long a3, long a4, long a5, long a6);
extern void _start(void);
extern long payload_call_on_stack(long (*fn)(long, long, long), long a0, long a1, long a2, uintptr_t guest_sp);
extern long brk_clone_thread_svc(unsigned long flags, uintptr_t child_sp_tramp,
                                 unsigned long ptid, unsigned long tls, unsigned long ctid);
extern long brk_fast_passthrough_call(long nr, const uint64_t regs[6]);
extern long syscall_dispatcher(long sys_no, void *regs);
extern volatile int g_guest_seccomp_installed;
extern void broker_clone_finish(unsigned long flags, long result);
extern void payload_stack_clone_finish(unsigned long flags, long result);
extern void hybrid_arena_clone_finish(unsigned long flags, long result);

/* Provide stub_island helpers for per-chunk NEON scan & island placement. */
static long lazy_island_mmap(uintptr_t addr, size_t len, int prot, int flags)
{
    return raw_syscall(__NR_mmap, (long)addr, (long)len, prot, flags, -1, 0);
}
static long lazy_island_munmap(uintptr_t addr, size_t len)
{
    return raw_syscall(__NR_munmap, (long)addr, (long)len, 0, 0, 0, 0);
}
static long lazy_island_mprotect(uintptr_t addr, size_t len, int prot)
{
    return platform_mprotect_exec(addr, len, prot);
}
static long lazy_island_pread(int fd, void *buf, size_t len, long offset)
{
    return raw_syscall(__NR_pread64, fd, (long)buf, (long)len, offset, 0, 0);
}

#define island_mmap     lazy_island_mmap
#define island_munmap   lazy_island_munmap
#define island_mprotect lazy_island_mprotect
#define island_pread    lazy_island_pread
#define island_note     hook_note_internal
#include "stub_island.h"
#undef island_mmap
#undef island_munmap
#undef island_mprotect
#undef island_pread
#undef island_note

static long lazy_sc_openat(const char *path, int flags, int mode)
{
    return raw_syscall(__NR_openat, -100, (long)path, flags, mode, 0, 0);
}
static long lazy_sc_fstat(int fd, void *st_buf)
{
    return raw_syscall(__NR_fstat, fd, (long)st_buf, 0, 0, 0, 0);
}
static long lazy_sc_ftruncate(int fd, long len)
{
    return raw_syscall(__NR_ftruncate, fd, len, 0, 0, 0, 0);
}
static long lazy_sc_mmap_shared(int fd, size_t len)
{
    return svbox_internal_mmap(len, SV_PROT_READ | SV_PROT_WRITE, SV_MAP_SHARED, fd, 0);
}
static long lazy_sc_munmap(void *addr, size_t len)
{
    svbox_internal_munmap(addr, len);
    return 0;
}
static long lazy_sc_close(int fd)
{
    return raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
}
static int lazy_sc_note_protected(uintptr_t base, size_t len)
{
    return hook_note_internal(base, len);
}

#define svc_cache_openat        lazy_sc_openat
#define svc_cache_fstat         lazy_sc_fstat
#define svc_cache_ftruncate     lazy_sc_ftruncate
#define svc_cache_mmap_shared   lazy_sc_mmap_shared
#define svc_cache_munmap        lazy_sc_munmap
#define svc_cache_close         lazy_sc_close
#define svc_cache_note_protected lazy_sc_note_protected
#include "svc_cache.h"

/* ---- Global fast-check bounds (lock-free read in signal handler) ---- */
int g_lazy_seg_active;
uintptr_t g_lazy_min_lo = ~(uintptr_t)0;
uintptr_t g_lazy_max_hi = 0;

int g_brk_active;
uintptr_t g_brk_min_va = ~(uintptr_t)0;
uintptr_t g_brk_max_va = 0;

/* ---- Lazy segment RCU table (4-slot snapshot ring, wait-free reader) ---- */
struct lazy_exec_seg {
    uintptr_t seg_start;
    size_t    seg_size;
    uintptr_t valid_lo;
    uintptr_t valid_hi;
    uint64_t  seq;
    size_t    vaddr_off;
    size_t    filesz;
    uint64_t  file_off;
    uintptr_t view_addr;
    size_t    view_len;
    size_t    view_pg_rem;
    uintptr_t before_base;
    size_t    before_size;
    uint32_t  before_used_pg;
    uintptr_t after_base;
    size_t    after_size;
    uint32_t  after_used_pg;
    uint32_t  final_prot;
    uint32_t  chunk_shift;
    uint32_t  chunk_count;
    uint8_t  *chunk_states;
    size_t    chunk_states_bytes;
    uint64_t  dev;
    uint64_t  ino;
    uint64_t  file_size;
    int64_t   mtime_sec;
    int64_t   mtime_nsec;
    int32_t   shared_rx_fd;
    uint8_t   active;
};

#define LAZY_RX_FD_BASE 930
static uint32_t g_lazy_rx_fd_count;

struct lazy_snap {
    uint32_t count;
    struct lazy_exec_seg *segs[LAZY_EXEC_MAX_SEGS];
};

static struct lazy_exec_seg *g_seg_pool;
static struct lazy_snap *g_snaps;
static uint32_t g_snap_idx;
static uint64_t g_lazy_seq;
static int g_lazy_in_fault;
static struct svbox_sigsafe_lock g_lazy_lock;

/* Per-thread repeat-fault detector to prevent infinite loops on genuine write
 * faults to already-READY RX pages when kernel omits esr_context. */
struct ready_fault_rec {
    long tid;
    uintptr_t pc;
    uintptr_t addr;
};
#define READY_FAULT_SLOTS 64u
static struct ready_fault_rec g_ready_faults[READY_FAULT_SLOTS];

/* ---- Lock-free BRK site hash table ---- */
#define BRK_INIT_CAP 8192u
#define BRK_EMPTY    0ull
#define BRK_TOMB     1ull

struct brk_table {
    uint64_t *slots;
    uint32_t  cap;   /* power of 2 */
    uint32_t  used;
    size_t    bytes;
};

static struct brk_table g_brk_tbl;
static uint32_t g_brk_seq;
static struct svbox_sigsafe_lock g_brk_lock;

typedef unsigned char lazy_u8x16 __attribute__((vector_size(16)));

static void lazy_copy_bytes(unsigned char *d, const unsigned char *s, size_t n)
{
    while (n >= 64) {
        lazy_u8x16 v0, v1, v2, v3;
        __builtin_memcpy(&v0, s + 0, 16);
        __builtin_memcpy(&v1, s + 16, 16);
        __builtin_memcpy(&v2, s + 32, 16);
        __builtin_memcpy(&v3, s + 48, 16);
        __builtin_memcpy(d + 0, &v0, 16);
        __builtin_memcpy(d + 16, &v1, 16);
        __builtin_memcpy(d + 32, &v2, 16);
        __builtin_memcpy(d + 48, &v3, 16);
        d += 64;
        s += 64;
        n -= 64;
    }
    while (n >= 16) {
        lazy_u8x16 v0;
        __builtin_memcpy(&v0, s, 16);
        __builtin_memcpy(d, &v0, 16);
        d += 16;
        s += 16;
        n -= 16;
    }
    while (n--)
        *d++ = *s++;
}

uint32_t lazy_exec_threshold_bytes(void)
{
    if (g_payload_config.lazy_thresh_bytes > 0)
        return g_payload_config.lazy_thresh_bytes;
    return LAZY_DEFAULT_THRESH;
}

uint32_t lazy_exec_default_chunk_shift(void)
{
    uint32_t sh = g_payload_config.lazy_chunk_shift;
    if (sh >= 14u && sh <= 20u)
        return sh;
    return LAZY_DEFAULT_CHUNK_SH;
}

int lazy_exec_enabled_for_len(size_t len)
{
    if (g_payload_config.lazy_exec_disabled || g_payload_config.ro_exec_policy != 0 ||
        g_payload_config.no_inline_patch_all)
        return 0;
    return len >= (size_t)lazy_exec_threshold_bytes();
}

/* ---- BRK hash table operations ---- */

static inline uint32_t brk_hash(uint64_t va, uint32_t mask)
{
    uint64_t h = (va >> 2) * 0x9e3779b97f4a7c15ULL;
    h ^= h >> 32;
    return (uint32_t)(h & mask);
}

static int brk_grow_locked(uint32_t new_cap)
{
    size_t bytes = ((size_t)new_cap * sizeof(uint64_t) + 4095u) & ~(size_t)4095u;
    long mem = svbox_internal_mmap(bytes, SV_PROT_READ | SV_PROT_WRITE,
                                   SV_MAP_PRIVATE | SV_MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)mem >= (unsigned long)-4095)
        return -1;
    hook_note_internal((uintptr_t)mem, bytes);
    uint64_t *ns = (uint64_t *)(uintptr_t)mem;
    uint32_t mask = new_cap - 1u;
    uint32_t count = 0;
    if (g_brk_tbl.slots) {
        for (uint32_t i = 0; i < g_brk_tbl.cap; i++) {
            uint64_t v = g_brk_tbl.slots[i];
            if (v > BRK_TOMB) {
                uint32_t idx = brk_hash(v, mask);
                while (ns[idx] != BRK_EMPTY)
                    idx = (idx + 1u) & mask;
                ns[idx] = v;
                count++;
            }
        }
    }
    uint64_t *old_slots = g_brk_tbl.slots;
    size_t old_bytes = g_brk_tbl.bytes;
    __atomic_fetch_add(&g_brk_seq, 1u, __ATOMIC_RELEASE);
    g_brk_tbl.slots = ns;
    g_brk_tbl.cap = new_cap;
    g_brk_tbl.used = count;
    g_brk_tbl.bytes = bytes;
    __atomic_fetch_add(&g_brk_seq, 1u, __ATOMIC_RELEASE);
    if (old_slots && old_bytes) {
        hook_unnote_internal((uintptr_t)old_slots, old_bytes);
        svbox_internal_munmap(old_slots, old_bytes);
    }
    return 0;
}

int brk_site_add(uintptr_t site)
{
    if (!site || (site & 3ul))
        return -1;
    svbox_sigsafe_lock(&g_brk_lock);
    if (!g_brk_tbl.slots) {
        if (brk_grow_locked(BRK_INIT_CAP) < 0) {
            svbox_sigsafe_unlock(&g_brk_lock);
            return -1;
        }
    } else if (g_brk_tbl.used * 10u >= g_brk_tbl.cap * 7u) {
        if (brk_grow_locked(g_brk_tbl.cap * 2u) < 0) {
            svbox_sigsafe_unlock(&g_brk_lock);
            return -1;
        }
    }
    uint32_t mask = g_brk_tbl.cap - 1u;
    uint32_t idx = brk_hash((uint64_t)site, mask);
    uint32_t tomb = g_brk_tbl.cap;
    for (;;) {
        uint64_t v = g_brk_tbl.slots[idx];
        if (v == (uint64_t)site) {
            svbox_sigsafe_unlock(&g_brk_lock);
            return 0;
        }
        if (v == BRK_EMPTY) {
            uint32_t put = (tomb < g_brk_tbl.cap) ? tomb : idx;
            __atomic_store_n(&g_brk_tbl.slots[put], (uint64_t)site, __ATOMIC_RELEASE);
            if (put == idx)
                g_brk_tbl.used++;
            break;
        }
        if (v == BRK_TOMB && tomb == g_brk_tbl.cap)
            tomb = idx;
        idx = (idx + 1u) & mask;
    }
    uintptr_t cur_min = __atomic_load_n(&g_brk_min_va, __ATOMIC_RELAXED);
    uintptr_t cur_max = __atomic_load_n(&g_brk_max_va, __ATOMIC_RELAXED);
    if (site < cur_min)
        __atomic_store_n(&g_brk_min_va, site, __ATOMIC_RELEASE);
    if (site + 4u > cur_max)
        __atomic_store_n(&g_brk_max_va, site + 4u, __ATOMIC_RELEASE);
    int was_active = __atomic_load_n(&g_brk_active, __ATOMIC_RELAXED);
    __atomic_store_n(&g_brk_active, 1, __ATOMIC_RELEASE);
    svbox_sigsafe_unlock(&g_brk_lock);
    if (!was_active)
        integrity_ensure_fault_signal(5 /* SIGTRAP */);
    return 0;
}

int brk_site_contains(uintptr_t site)
{
    if (!site || (site & 3ul))
        return 0;
    for (int tries = 0; tries < 64; tries++) {
        uint32_t s1 = __atomic_load_n(&g_brk_seq, __ATOMIC_ACQUIRE);
        if (s1 & 1u) {
            __asm__ volatile("yield" ::: "memory");
            continue;
        }
        uint64_t *slots = g_brk_tbl.slots;
        uint32_t cap = g_brk_tbl.cap;
        if (!slots || !cap)
            return 0;
        uint32_t mask = cap - 1u;
        uint32_t idx = brk_hash((uint64_t)site, mask);
        int found = 0;
        for (uint32_t probe = 0; probe < cap; probe++) {
            uint64_t v = __atomic_load_n(&slots[idx], __ATOMIC_ACQUIRE);
            if (v == (uint64_t)site) {
                found = 1;
                break;
            }
            if (v == BRK_EMPTY)
                break;
            idx = (idx + 1u) & mask;
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&g_brk_seq, __ATOMIC_ACQUIRE) == s1)
            return found;
    }
    return 0;
}

void brk_sites_remove(uintptr_t addr, size_t len)
{
    if (!len || !__atomic_load_n(&g_brk_active, __ATOMIC_ACQUIRE))
        return;
    uintptr_t lo = addr;
    uintptr_t hi = addr + len;
    if (hi < lo) hi = ~(uintptr_t)0;
    if (hi <= __atomic_load_n(&g_brk_min_va, __ATOMIC_RELAXED) ||
        lo >= __atomic_load_n(&g_brk_max_va, __ATOMIC_RELAXED))
        return;
    svbox_sigsafe_lock(&g_brk_lock);
    if (g_brk_tbl.slots) {
        for (uint32_t i = 0; i < g_brk_tbl.cap; i++) {
            uint64_t v = g_brk_tbl.slots[i];
            if (v > BRK_TOMB && v >= (uint64_t)lo && v < (uint64_t)hi)
                __atomic_store_n(&g_brk_tbl.slots[i], BRK_TOMB, __ATOMIC_RELEASE);
        }
    }
    svbox_sigsafe_unlock(&g_brk_lock);
}

/* ---- Lazy segment RCU pool management ---- */

static int lazy_ensure_tables_locked(void)
{
    if (g_seg_pool && g_snaps)
        return 0;
    size_t p_sz = (sizeof(struct lazy_exec_seg) * LAZY_EXEC_MAX_SEGS + 4095u) & ~(size_t)4095u;
    long pmem = svbox_internal_mmap(p_sz, SV_PROT_READ | SV_PROT_WRITE,
                                    SV_MAP_PRIVATE | SV_MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)pmem >= (unsigned long)-4095)
        return -1;
    hook_note_internal((uintptr_t)pmem, p_sz);
    size_t s_sz = (sizeof(struct lazy_snap) * 4u + 4095u) & ~(size_t)4095u;
    long smem = svbox_internal_mmap(s_sz, SV_PROT_READ | SV_PROT_WRITE,
                                    SV_MAP_PRIVATE | SV_MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)smem >= (unsigned long)-4095) {
        hook_unnote_internal((uintptr_t)pmem, p_sz);
        svbox_internal_munmap((void *)(uintptr_t)pmem, p_sz);
        return -1;
    }
    hook_note_internal((uintptr_t)smem, s_sz);
    g_seg_pool = (struct lazy_exec_seg *)(uintptr_t)pmem;
    g_snaps = (struct lazy_snap *)(uintptr_t)smem;
    return 0;
}

static void lazy_publish_snap_locked(void)
{
    uint32_t next = (__atomic_load_n(&g_snap_idx, __ATOMIC_RELAXED) + 1u) & 3u;
    struct lazy_snap *sn = &g_snaps[next];
    uint32_t cnt = 0;
    uintptr_t mn = ~(uintptr_t)0, mx = 0;
    for (uint32_t i = 0; i < LAZY_EXEC_MAX_SEGS; i++) {
        if (g_seg_pool[i].active) {
            sn->segs[cnt++] = &g_seg_pool[i];
            if (g_seg_pool[i].valid_lo < mn)
                mn = g_seg_pool[i].valid_lo;
            if (g_seg_pool[i].valid_hi > mx)
                mx = g_seg_pool[i].valid_hi;
        }
    }
    sn->count = cnt;
    __atomic_store_n(&g_snap_idx, next, __ATOMIC_RELEASE);
    __atomic_store_n(&g_lazy_min_lo, mn, __ATOMIC_RELEASE);
    __atomic_store_n(&g_lazy_max_hi, mx, __ATOMIC_RELEASE);
    __atomic_store_n(&g_lazy_seg_active, cnt > 0 ? 1 : 0, __ATOMIC_RELEASE);
}

static struct lazy_exec_seg *lazy_find_seg_rcu(uintptr_t addr)
{
    struct lazy_snap *snaps = __atomic_load_n(&g_snaps, __ATOMIC_ACQUIRE);
    if (!snaps)
        return NULL;
    uint32_t idx = __atomic_load_n(&g_snap_idx, __ATOMIC_ACQUIRE) & 3u;
    struct lazy_snap *sn = &snaps[idx];
    uint32_t cnt = sn->count;
    if (cnt > LAZY_EXEC_MAX_SEGS) cnt = LAZY_EXEC_MAX_SEGS;
    struct lazy_exec_seg *best = NULL;
    for (uint32_t i = 0; i < cnt; i++) {
        struct lazy_exec_seg *s = sn->segs[i];
        if (s && s->active && addr >= s->valid_lo && addr < s->valid_hi) {
            if (!best || s->seq > best->seq)
                best = s;
        }
    }
    return best;
}

static int lazy_register_seg(const struct init_lazy_seg *in)
{
    if (!in || !in->seg_size || !in->view_addr || !in->view_len)
        return -1;
    uint32_t sh = (in->chunk_shift >= 14u && in->chunk_shift <= 20u)
        ? in->chunk_shift : LAZY_DEFAULT_CHUNK_SH;
    size_t csz = (size_t)1u << sh;
    uint32_t ccnt = (uint32_t)((in->seg_size + csz - 1u) >> sh);
    if (!ccnt)
        return -1;
    size_t st_bytes = (ccnt + 4095u) & ~(size_t)4095u;
    long st_mem = svbox_internal_mmap(st_bytes, SV_PROT_READ | SV_PROT_WRITE,
                                      SV_MAP_PRIVATE | SV_MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)st_mem >= (unsigned long)-4095)
        return -1;
    hook_note_internal((uintptr_t)st_mem, st_bytes);

    svbox_sigsafe_lock(&g_lazy_lock);
    if (lazy_ensure_tables_locked() < 0) {
        svbox_sigsafe_unlock(&g_lazy_lock);
        hook_unnote_internal((uintptr_t)st_mem, st_bytes);
        svbox_internal_munmap((void *)(uintptr_t)st_mem, st_bytes);
        return -1;
    }
    struct lazy_exec_seg *slot = NULL;
    for (uint32_t i = 0; i < LAZY_EXEC_MAX_SEGS; i++) {
        if (!g_seg_pool[i].active) {
            slot = &g_seg_pool[i];
            break;
        }
    }
    if (!slot) {
        svbox_sigsafe_unlock(&g_lazy_lock);
        hook_unnote_internal((uintptr_t)st_mem, st_bytes);
        svbox_internal_munmap((void *)(uintptr_t)st_mem, st_bytes);
        return -1;
    }
    memset(slot, 0, sizeof(*slot));
    slot->seg_start = (uintptr_t)in->seg_start;
    slot->seg_size = (size_t)in->seg_size;
    slot->valid_lo = slot->seg_start;
    slot->valid_hi = slot->seg_start + slot->seg_size;
    slot->seq = ++g_lazy_seq;
    slot->vaddr_off = (size_t)in->vaddr_off;
    slot->filesz = (size_t)in->filesz;
    slot->file_off = in->file_off;
    slot->view_addr = (uintptr_t)in->view_addr;
    slot->view_len = (size_t)in->view_len;
    slot->view_pg_rem = (size_t)in->view_pg_rem;
    slot->before_base = (uintptr_t)in->before_base;
    slot->before_size = (size_t)in->before_size;
    slot->after_base = (uintptr_t)in->after_base;
    slot->after_size = (size_t)in->after_size;
    slot->final_prot = in->final_prot;
    slot->chunk_shift = sh;
    slot->chunk_count = ccnt;
    slot->chunk_states = (uint8_t *)(uintptr_t)st_mem;
    slot->chunk_states_bytes = st_bytes;
    slot->dev = in->dev;
    slot->ino = in->ino;
    slot->file_size = in->file_size;
    slot->mtime_sec = in->mtime_sec;
    slot->mtime_nsec = in->mtime_nsec;
    slot->shared_rx_fd = in->shared_rx_fd;
    if (slot->shared_rx_fd >= 0)
        __atomic_fetch_add(&g_lazy_rx_fd_count, 1u, __ATOMIC_RELEASE);
    slot->active = 1;

    /* Route mprotect/munmap/madvise on this segment to slow_path. */
    mem_fp_mark_mprot_slow(slot->seg_start, slot->seg_size);
    mem_fp_mark_tracked(slot->seg_start, slot->seg_size);

    lazy_publish_snap_locked();
    svbox_sigsafe_unlock(&g_lazy_lock);
    integrity_ensure_fault_signal(11 /* SIGSEGV */);
    return 0;
}

void lazy_exec_init_from_config(void)
{
    payload_config_t *cfg = &g_payload_config;
    uint32_t cnt = cfg->init_lazy_seg_count;
    if (cnt > CONFIG_MAX_INIT_LAZY_SEGS)
        cnt = CONFIG_MAX_INIT_LAZY_SEGS;
    for (uint32_t i = 0; i < cnt; i++) {
        const struct init_lazy_seg *ls = &cfg->init_lazy_segs[i];
        if (ls->view_addr && ls->view_len)
            hook_note_internal((uintptr_t)ls->view_addr, (size_t)ls->view_len);
        if (ls->before_base && ls->before_size)
            hook_note_internal((uintptr_t)ls->before_base, (size_t)ls->before_size);
        if (ls->after_base && ls->after_size)
            hook_note_internal((uintptr_t)ls->after_base, (size_t)ls->after_size);
        lazy_register_seg(ls);
    }

    if (cfg->init_brk_buf && cfg->init_brk_count > 0) {
        const uint64_t *sites = (const uint64_t *)(uintptr_t)cfg->init_brk_buf;
        for (uint32_t i = 0; i < cfg->init_brk_count; i++)
            brk_site_add((uintptr_t)sites[i]);
        size_t bytes = cfg->init_brk_bytes ? (size_t)cfg->init_brk_bytes :
                       (((size_t)cfg->init_brk_count * sizeof(uint64_t) + 4095u) & ~(size_t)4095u);
        raw_syscall(__NR_munmap, (long)cfg->init_brk_buf, (long)bytes, 0, 0, 0, 0);
        cfg->init_brk_buf = 0;
        cfg->init_brk_count = 0;
        cfg->init_brk_bytes = 0;
    }
}

/* Carve npages fresh PROT_NONE pages from one pre-reserved island window.
 * Never flips an already-RX stub page back to RW -> zero RWX concurrency hazards. */
static uintptr_t lazy_carve_island(uintptr_t base, size_t size, uint32_t *used_pg_ptr,
                                   uint32_t npages, uintptr_t chunk_lo, uintptr_t chunk_hi)
{
    if (!base || !size || !npages)
        return 0;
    uint32_t total_pg = (uint32_t)(size >> 12);
    uint32_t cur = __atomic_load_n(used_pg_ptr, __ATOMIC_ACQUIRE);
    for (;;) {
        if (cur + npages > total_pg)
            return 0;
        uintptr_t slot_lo = base + ((uintptr_t)cur << 12);
        uintptr_t slot_hi = slot_lo + ((uintptr_t)npages << 12) - STUB_SIZE;
        if (!island_slot_ok(chunk_lo, slot_lo) || !island_slot_ok(chunk_lo, slot_hi) ||
            !island_slot_ok(chunk_hi - 4u, slot_lo) || !island_slot_ok(chunk_hi - 4u, slot_hi))
            return 0;
        if (__atomic_compare_exchange_n(used_pg_ptr, &cur, cur + npages, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return slot_lo;
    }
}

static int lazy_patch_chunk(struct lazy_exec_seg *seg, uintptr_t target_va,
                            uintptr_t write_va, size_t chunk_len,
                            size_t chunk_rel_off)
{
    uint32_t *code = (uint32_t *)write_va;
    uint32_t sites_buf[256];
    uint32_t *list = sites_buf;
    size_t cap = 256u, sites = 0, list_len = 0;

    struct svc_cache_map *cache = NULL;
    struct svc_cache_key ckey;
    int has_key = 0;
    int cache_hit = 0;

    if (!g_payload_config.isolate && g_payload_config.mount_scratch[0] && seg->ino != 0) {
        cache = svc_cache_get(g_payload_config.mount_scratch);
        if (cache) {
            ckey.dev = seg->dev;
            ckey.ino = seg->ino;
            ckey.file_size = seg->file_size;
            ckey.mtime_sec = seg->mtime_sec;
            ckey.mtime_nsec = seg->mtime_nsec;
            ckey.file_off = seg->file_off + chunk_rel_off;
            ckey.map_len = (uint32_t)chunk_len;
            has_key = 1;
            uint32_t hit_cnt = 0;
            if (svc_cache_lookup(cache, &ckey, sites_buf, 256u, &hit_cnt)) {
                sites = hit_cnt;
                cache_hit = 1;
            }
        }
    }

    if (!cache_hit) {
        int scan_rc = island_scan_word_range(code, 0, chunk_len / 4u,
                                             &list, &cap, &sites, &list_len);
        if (scan_rc < 0) {
            if (list_len)
                raw_syscall(__NR_munmap, (long)(uintptr_t)list, (long)list_len, 0, 0, 0, 0);
            return -1;
        }
        if (has_key && sites <= 256u)
            svc_cache_store(cache, &ckey, list, sites);
    }

    if (sites == 0) {
        if (list_len)
            raw_syscall(__NR_munmap, (long)(uintptr_t)list, (long)list_len, 0, 0, 0, 0);
        return 0;
    }

    uintptr_t chunk_hi = target_va + chunk_len;
    size_t stub_bytes = (sites * STUB_SIZE + 4095u) & ~(size_t)4095u;
    uint32_t need_pg = (uint32_t)(stub_bytes >> 12);

    /* Try carving fresh stub pages from pre-reserved after_island, then before_island. */
    uintptr_t island_va = lazy_carve_island(seg->after_base, seg->after_size,
                                            &seg->after_used_pg, need_pg, target_va, chunk_hi);
    if (!island_va)
        island_va = lazy_carve_island(seg->before_base, seg->before_size,
                                      &seg->before_used_pg, need_pg, target_va, chunk_hi);

    if (island_va) {
        if (raw_syscall(__NR_mprotect, (long)island_va, (long)stub_bytes,
                        SV_PROT_READ | SV_PROT_WRITE, 0, 0, 0) < 0) {
            island_va = 0;
        }
    }

    if (island_va) {
        for (size_t k = 0; k < sites; k++) {
            uintptr_t site = target_va + (uintptr_t)list[k] * 4u;
            uintptr_t slot = island_va + k * STUB_SIZE;
            stub_emit((void *)slot, (uintptr_t)&_start, site + 4u);
        }
        island_flush(island_va, sites * STUB_SIZE);
        if (platform_mprotect_exec(island_va, stub_bytes, SV_PROT_READ | SV_PROT_EXEC) < 0) {
            island_va = 0;
        }
    }

    for (size_t k = 0; k < sites; k++) {
        uintptr_t site = target_va + (uintptr_t)list[k] * 4u;
        uint32_t insn;
        if (island_va) {
            uintptr_t slot = island_va + k * STUB_SIZE;
            long off = (long)slot - (long)site;
            insn = 0x14000000u | ((uint32_t)(off >> 2) & 0x03ffffffu);
        } else {
            if (brk_site_add(site) < 0) {
                if (list_len)
                    raw_syscall(__NR_munmap, (long)(uintptr_t)list, (long)list_len, 0, 0, 0, 0);
                return -1;
            }
            insn = SVBOX_BRK_INSN;
        }
        __atomic_store_n(&code[list[k]], insn, __ATOMIC_RELEASE);
    }

    if (list_len)
        raw_syscall(__NR_munmap, (long)(uintptr_t)list, (long)list_len, 0, 0, 0, 0);
    return 0;
}

int lazy_exec_has_reserved_fds(void)
{
    return __atomic_load_n(&g_lazy_rx_fd_count, __ATOMIC_ACQUIRE) != 0;
}

int lazy_exec_fd_is_reserved(int fd)
{
    if (fd < LAZY_RX_FD_BASE || __atomic_load_n(&g_lazy_rx_fd_count, __ATOMIC_ACQUIRE) == 0)
        return 0;
    struct lazy_snap *snaps = __atomic_load_n(&g_snaps, __ATOMIC_ACQUIRE);
    if (!snaps)
        return 0;
    uint32_t idx = __atomic_load_n(&g_snap_idx, __ATOMIC_ACQUIRE) & 3u;
    struct lazy_snap *sn = &snaps[idx];
    uint32_t cnt = sn->count;
    if (cnt > LAZY_EXEC_MAX_SEGS) cnt = LAZY_EXEC_MAX_SEGS;
    for (uint32_t i = 0; i < cnt; i++) {
        struct lazy_exec_seg *s = sn->segs[i];
        if (s && s->active && __atomic_load_n(&s->shared_rx_fd, __ATOMIC_ACQUIRE) == fd)
            return 1;
    }
    return 0;
}

int lazy_exec_collect_reserved_fds(int *out, int cap)
{
    if (!out || cap <= 0 || __atomic_load_n(&g_lazy_rx_fd_count, __ATOMIC_ACQUIRE) == 0)
        return 0;
    struct lazy_snap *snaps = __atomic_load_n(&g_snaps, __ATOMIC_ACQUIRE);
    if (!snaps)
        return 0;
    uint32_t idx = __atomic_load_n(&g_snap_idx, __ATOMIC_ACQUIRE) & 3u;
    struct lazy_snap *sn = &snaps[idx];
    uint32_t cnt = sn->count;
    if (cnt > LAZY_EXEC_MAX_SEGS) cnt = LAZY_EXEC_MAX_SEGS;
    int n = 0;
    for (uint32_t i = 0; i < cnt && n < cap; i++) {
        struct lazy_exec_seg *s = sn->segs[i];
        if (!s || !s->active) continue;
        int fd = __atomic_load_n(&s->shared_rx_fd, __ATOMIC_ACQUIRE);
        if (fd >= 0)
            out[n++] = fd;
    }
    return n;
}

/* Shared file-backed RX chunk materialization:
 * - Pages without any svc #0 stay 100% file-backed MAP_PRIVATE PROT_READ|PROT_EXEC
 *   (Shared_Clean across all processes, zero memcpy, zero anonymous RAM).
 * - Only the specific 4 KiB pages that contain >= 1 svc #0 instruction are mapped
 *   as private anonymous copies, patched (BL stub or BRK), and made RX.
 * - Clean page runs and dirty pages are mapped individually from PROT_NONE so no
 *   unpatched svc #0 instruction is ever executable even for 1 ns. */
static int materialize_chunk_shared_rx(struct lazy_exec_seg *seg, uintptr_t chunk_addr,
                                       size_t chunk_len, size_t rel)
{
    if (seg->shared_rx_fd < 0 || (seg->final_prot & SV_PROT_WRITE))
        return -1;
    if (chunk_len == 0 || (chunk_len & 4095u) || chunk_len > (1u << 20))
        return -1;
    if (rel < seg->vaddr_off || rel + chunk_len > seg->vaddr_off + seg->filesz)
        return -1;
    if (((seg->file_off - seg->vaddr_off) & 4095ull) != 0)
        return -1;

    uint64_t chunk_file_off = seg->file_off + (uint64_t)(rel - seg->vaddr_off);
    const unsigned char *view_src =
        (const unsigned char *)seg->view_addr + seg->view_pg_rem + (rel - seg->vaddr_off);

    uint32_t sites_buf[256];
    uint32_t *list = sites_buf;
    size_t cap = 256u, sites = 0, list_len = 0;

    struct svc_cache_map *cache = NULL;
    struct svc_cache_key ckey;
    int has_key = 0;
    int cache_hit = 0;

    if (!g_payload_config.isolate && g_payload_config.mount_scratch[0] && seg->ino != 0) {
        cache = svc_cache_get(g_payload_config.mount_scratch);
        if (cache) {
            ckey.dev = seg->dev;
            ckey.ino = seg->ino;
            ckey.file_size = seg->file_size;
            ckey.mtime_sec = seg->mtime_sec;
            ckey.mtime_nsec = seg->mtime_nsec;
            ckey.file_off = chunk_file_off;
            ckey.map_len = (uint32_t)chunk_len;
            has_key = 1;
            uint32_t hit_cnt = 0;
            if (svc_cache_lookup(cache, &ckey, sites_buf, 256u, &hit_cnt)) {
                sites = hit_cnt;
                cache_hit = 1;
            }
        }
    }

    if (!cache_hit) {
        int scan_rc = island_scan_word_range((const uint32_t *)view_src, 0, chunk_len / 4u,
                                             &list, &cap, &sites, &list_len);
        if (scan_rc < 0) {
            if (list_len)
                raw_syscall(__NR_munmap, (long)(uintptr_t)list, (long)list_len, 0, 0, 0, 0);
            return -1;
        }
        if (has_key && sites <= 256u)
            svc_cache_store(cache, &ckey, list, sites);
    }

    /* Fast path (99%+ of chunks): zero svc #0 -> single Shared_Clean file RX mmap. */
    if (sites == 0) {
        long m = raw_syscall(__NR_mmap, (long)chunk_addr, (long)chunk_len,
                             (long)seg->final_prot, SV_MAP_PRIVATE | SV_MAP_FIXED,
                             seg->shared_rx_fd, (long)chunk_file_off);
        if (list_len)
            raw_syscall(__NR_munmap, (long)(uintptr_t)list, (long)list_len, 0, 0, 0, 0);
        if (m == (long)chunk_addr)
            return 0;
        /* HongMeng kernel may tear down the MAP_FIXED VMA before returning -EACCES
         * if a tail chunk extends past the ELF PF_X segment boundary. Restore
         * PROT_NONE anonymous backing so the caller's fallback mprotect(RW) works. */
        raw_syscall(__NR_mmap, (long)chunk_addr, (long)chunk_len, SV_PROT_NONE,
                    SV_MAP_PRIVATE | SV_MAP_ANONYMOUS | SV_MAP_FIXED, -1, 0);
        return -1;
    }

    /* Mixed path: clean 4 KiB page runs stay Shared_Clean file-backed RX; only the
     * specific 4 KiB pages with >= 1 svc #0 get private patched anonymous copies. */
    uint32_t npages = (uint32_t)(chunk_len >> 12);
    uint64_t dirty_pg[4] = {0, 0, 0, 0};
    for (size_t k = 0; k < sites; k++) {
        uint32_t pg = list[k] >> 10; /* 1024 uint32 instructions per 4 KiB page */
        if (pg < npages)
            dirty_pg[pg >> 6] |= (1ull << (pg & 63u));
    }

    uintptr_t chunk_hi = chunk_addr + chunk_len;
    size_t stub_bytes = (sites * STUB_SIZE + 4095u) & ~(size_t)4095u;
    uint32_t need_pg = (uint32_t)(stub_bytes >> 12);
    uintptr_t island_va = lazy_carve_island(seg->after_base, seg->after_size,
                                            &seg->after_used_pg, need_pg, chunk_addr, chunk_hi);
    if (!island_va)
        island_va = lazy_carve_island(seg->before_base, seg->before_size,
                                      &seg->before_used_pg, need_pg, chunk_addr, chunk_hi);
    if (island_va) {
        if (raw_syscall(__NR_mprotect, (long)island_va, (long)stub_bytes,
                        SV_PROT_READ | SV_PROT_WRITE, 0, 0, 0) < 0)
            island_va = 0;
    }
    if (island_va) {
        for (size_t k = 0; k < sites; k++) {
            uintptr_t site = chunk_addr + (uintptr_t)list[k] * 4u;
            uintptr_t slot = island_va + k * STUB_SIZE;
            stub_emit((void *)slot, (uintptr_t)&_start, site + 4u);
        }
        island_flush(island_va, sites * STUB_SIZE);
        if (platform_mprotect_exec(island_va, stub_bytes, SV_PROT_READ | SV_PROT_EXEC) < 0)
            island_va = 0;
    }

    int ok = 1;
    uint32_t p = 0;
    while (p < npages && ok) {
        if (!((dirty_pg[p >> 6] >> (p & 63u)) & 1ull)) {
            uint32_t r0 = p;
            while (p < npages && !((dirty_pg[p >> 6] >> (p & 63u)) & 1ull))
                p++;
            size_t rlen = (size_t)(p - r0) << 12;
            uintptr_t rva = chunk_addr + ((uintptr_t)r0 << 12);
            long m = raw_syscall(__NR_mmap, (long)rva, (long)rlen,
                                 (long)seg->final_prot, SV_MAP_PRIVATE | SV_MAP_FIXED,
                                 seg->shared_rx_fd, (long)(chunk_file_off + ((uint64_t)r0 << 12)));
            if (m != (long)rva)
                ok = 0;
        } else {
            uintptr_t pg_va = chunk_addr + ((uintptr_t)p << 12);
            /* Stage, patch, and flip RX in a private page before atomically
             * moving it onto pg_va via mremap so concurrent threads never read
             * zero-filled pages during copy/patch. */
            long stg = raw_syscall(__NR_mmap, 0, 4096L,
                                   SV_PROT_READ | SV_PROT_WRITE,
                                   SV_MAP_PRIVATE | SV_MAP_ANONYMOUS, -1, 0);
            int staged = (stg != 0 && (unsigned long)stg < (unsigned long)-4095);
            uintptr_t w_va = staged ? (uintptr_t)stg : pg_va;
            if (!staged) {
                long m = raw_syscall(__NR_mmap, (long)pg_va, 4096L,
                                     SV_PROT_READ | SV_PROT_WRITE,
                                     SV_MAP_PRIVATE | SV_MAP_ANONYMOUS | SV_MAP_FIXED, -1, 0);
                if (m != (long)pg_va) {
                    ok = 0;
                    break;
                }
            }
            lazy_copy_bytes((unsigned char *)w_va, view_src + ((size_t)p << 12), 4096u);
            uint32_t *pg_words = (uint32_t *)w_va;
            for (size_t k = 0; k < sites; k++) {
                if ((list[k] >> 10) != p)
                    continue;
                uintptr_t site = chunk_addr + (uintptr_t)list[k] * 4u;
                uint32_t insn;
                if (island_va) {
                    uintptr_t slot = island_va + k * STUB_SIZE;
                    long off = (long)slot - (long)site;
                    insn = 0x14000000u | ((uint32_t)(off >> 2) & 0x03ffffffu);
                } else {
                    if (brk_site_add(site) < 0) {
                        ok = 0;
                        break;
                    }
                    insn = SVBOX_BRK_INSN;
                }
                __atomic_store_n(&pg_words[list[k] & 1023u], insn, __ATOMIC_RELEASE);
            }
            if (ok) {
                island_flush(w_va, 4096u);
                if (platform_mprotect_exec(w_va, 4096u, (int)seg->final_prot) < 0) {
                    ok = 0;
                } else if (staged) {
                    long mr = raw_syscall(__NR_mremap, (long)w_va, 4096L, 4096L,
                                          3 /* MREMAP_MAYMOVE|MREMAP_FIXED */, (long)pg_va, 0);
                    if (mr == (long)pg_va) {
                        island_flush(pg_va, 4096u);
                    } else {
                        raw_syscall(__NR_munmap, (long)w_va, 4096L, 0, 0, 0, 0);
                        ok = 0;
                    }
                }
            } else if (staged) {
                raw_syscall(__NR_munmap, (long)w_va, 4096L, 0, 0, 0, 0);
            }
            p++;
        }
    }

    if (list_len)
        raw_syscall(__NR_munmap, (long)(uintptr_t)list, (long)list_len, 0, 0, 0, 0);
    if (!ok) {
        raw_syscall(__NR_mmap, (long)chunk_addr, (long)chunk_len, SV_PROT_NONE,
                    SV_MAP_PRIVATE | SV_MAP_ANONYMOUS | SV_MAP_FIXED, -1, 0);
        return -1;
    }
    return 0;
}

static int materialize_chunk(struct lazy_exec_seg *seg, uint32_t cidx)
{
    uint64_t t0 = prof_enabled() ? prof_cntvct() : 0;
    size_t csz = (size_t)1u << seg->chunk_shift;
    size_t rel = (size_t)cidx << seg->chunk_shift;
    if (rel >= seg->seg_size)
        return -1;
    uintptr_t chunk_addr = seg->seg_start + rel;
    size_t chunk_len = seg->seg_size - rel;
    if (chunk_len > csz)
        chunk_len = csz;

    if (seg->shared_rx_fd >= 0 &&
        materialize_chunk_shared_rx(seg, chunk_addr, chunk_len, rel) == 0) {
        if (prof_enabled())
            prof_record_lazy_fault(chunk_len, prof_cntvct() - t0);
        return 0;
    }

    /* Prepare the populated, patched, final-prot chunk in a private staging
     * buffer and atomically swap it over [chunk_addr, chunk_addr + chunk_len)
     * via mremap(MREMAP_MAYMOVE|MREMAP_FIXED). Other threads reading .rodata
     * or executing code never observe an intermediate zero-filled RW window. */
    size_t f_lo = seg->vaddr_off;
    size_t f_hi = seg->vaddr_off + seg->filesz;
    size_t c_lo = rel;
    size_t c_hi = rel + chunk_len;

    long stg = raw_syscall(__NR_mmap, 0, (long)chunk_len, SV_PROT_READ | SV_PROT_WRITE,
                           SV_MAP_PRIVATE | SV_MAP_ANONYMOUS, -1, 0);
    if (stg != 0 && (unsigned long)stg < (unsigned long)-4095) {
        uintptr_t stg_va = (uintptr_t)stg;
        if (c_hi > f_lo && c_lo < f_hi) {
            size_t ov_lo = c_lo > f_lo ? c_lo : f_lo;
            size_t ov_hi = c_hi < f_hi ? c_hi : f_hi;
            size_t dst_off = ov_lo - c_lo;
            size_t src_off = ov_lo - f_lo;
            size_t copy_len = ov_hi - ov_lo;
            const unsigned char *src = (const unsigned char *)seg->view_addr + seg->view_pg_rem + src_off;
            lazy_copy_bytes((unsigned char *)stg_va + dst_off, src, copy_len);
        }
        if (lazy_patch_chunk(seg, chunk_addr, stg_va, chunk_len, rel) < 0) {
            raw_syscall(__NR_munmap, (long)stg_va, (long)chunk_len, 0, 0, 0, 0);
            return -1;
        }
        island_flush(stg_va, chunk_len);
        if (platform_mprotect_exec(stg_va, chunk_len, (int)seg->final_prot) == 0) {
            long mr = raw_syscall(__NR_mremap, (long)stg_va, (long)chunk_len, (long)chunk_len,
                                  3 /* MREMAP_MAYMOVE|MREMAP_FIXED */, (long)chunk_addr, 0);
            if (mr == (long)chunk_addr) {
                island_flush(chunk_addr, chunk_len);
                if (prof_enabled())
                    prof_record_lazy_fault(chunk_len, prof_cntvct() - t0);
                return 0;
            }
        }
        raw_syscall(__NR_munmap, (long)stg_va, (long)chunk_len, 0, 0, 0, 0);
    }

    /* Fallback if kernel refuses mremap(MREMAP_FIXED) on RX mappings. */
    if (raw_syscall(__NR_mprotect, (long)chunk_addr, (long)chunk_len,
                    SV_PROT_READ | SV_PROT_WRITE, 0, 0, 0) < 0)
        return -1;

    if (c_hi > f_lo && c_lo < f_hi) {
        size_t ov_lo = c_lo > f_lo ? c_lo : f_lo;
        size_t ov_hi = c_hi < f_hi ? c_hi : f_hi;
        size_t dst_off = ov_lo - c_lo;
        size_t src_off = ov_lo - f_lo;
        size_t copy_len = ov_hi - ov_lo;
        const unsigned char *src = (const unsigned char *)seg->view_addr + seg->view_pg_rem + src_off;
        lazy_copy_bytes((unsigned char *)chunk_addr + dst_off, src, copy_len);
    }

    if (lazy_patch_chunk(seg, chunk_addr, chunk_addr, chunk_len, rel) < 0) {
        raw_syscall(__NR_mprotect, (long)chunk_addr, (long)chunk_len, SV_PROT_NONE, 0, 0, 0);
        return -1;
    }

    island_flush(chunk_addr, chunk_len);
    if (platform_mprotect_exec(chunk_addr, chunk_len, (int)seg->final_prot) < 0) {
        raw_syscall(__NR_mprotect, (long)chunk_addr, (long)chunk_len, SV_PROT_NONE, 0, 0, 0);
        return -1;
    }
    if (prof_enabled())
        prof_record_lazy_fault(chunk_len, prof_cntvct() - t0);
    return 0;
}

static int drive_chunk_ready(struct lazy_exec_seg *seg, uint32_t cidx)
{
    uint8_t *stp = &seg->chunk_states[cidx];
    uint8_t cur = __atomic_load_n(stp, __ATOMIC_ACQUIRE);
    if (cur == LAZY_CHUNK_READY)
        return 1;
    if (cur == LAZY_CHUNK_UNLOADED) {
        uint8_t exp = LAZY_CHUNK_UNLOADED;
        if (__atomic_compare_exchange_n(stp, &exp, LAZY_CHUNK_LOADING, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            int rc = materialize_chunk(seg, cidx);
            __atomic_store_n(stp, rc == 0 ? LAZY_CHUNK_READY : LAZY_CHUNK_ERROR, __ATOMIC_RELEASE);
            return rc == 0 ? 1 : 0;
        }
        cur = exp;
    }
    unsigned spins = 0;
    while (cur == LAZY_CHUNK_LOADING) {
        if (++spins < 64u) {
            __asm__ volatile("yield" ::: "memory");
        } else if (spins < 96u) {
            raw_syscall(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
        } else {
            struct { long tv_sec, tv_nsec; } ts = { 0, 50000L }; /* 50 us */
            raw_syscall(__NR_nanosleep, (long)&ts, 0, 0, 0, 0, 0);
        }
        cur = __atomic_load_n(stp, __ATOMIC_ACQUIRE);
    }
    return cur == LAZY_CHUNK_READY ? 1 : 0;
}

/* Parse AArch64 ucontext __reserved (offset 464) for esr_context (ESR_MAGIC).
 * Returns 1 if ESR confirms a Data Abort caused by a WRITE (WnR bit 6 = 1). */
static int uctx_is_write_fault(const void *uctx_p)
{
    if (!uctx_p)
        return 0;
    const unsigned char *p = (const unsigned char *)uctx_p + 464;
    const unsigned char *end = p + 4096;
    while (p + 8 <= end) {
        uint32_t magic = 0, size = 0;
        memcpy(&magic, p, 4);
        memcpy(&size, p + 4, 4);
        if (magic == 0 || size < 8)
            break;
        if (magic == 0x45535201u /* ESR_MAGIC */ && size >= 16 && p + 16 <= end) {
            uint64_t esr = 0;
            memcpy(&esr, p + 8, 8);
            uint32_t ec = (uint32_t)((esr >> 26) & 0x3fu);
            if (ec == 0x24u /* Data Abort from lower EL */ && (esr & (1ull << 6)))
                return 1;
            return 0;
        }
        p += size;
    }
    return 0;
}

static long lazy_segv_worker(long a0, long a1, long a2)
{
    uintptr_t addr = (uintptr_t)a0;
    const void *uctx_p = (const void *)(uintptr_t)a1;
    (void)a2;
    __atomic_fetch_add(&g_lazy_in_fault, 1, __ATOMIC_ACQ_REL);
    long rc = 0;
    struct lazy_exec_seg *seg = lazy_find_seg_rcu(addr);
    if (!seg)
        goto out;
    uint32_t cidx = (uint32_t)((addr - seg->seg_start) >> seg->chunk_shift);
    if (cidx >= seg->chunk_count)
        goto out;
    uint8_t cur = __atomic_load_n(&seg->chunk_states[cidx], __ATOMIC_ACQUIRE);
    if (cur == LAZY_CHUNK_READY) {
        if (!(seg->final_prot & SV_PROT_WRITE) && uctx_is_write_fault(uctx_p))
            goto out;
        /* Absorb at most one stale concurrent-race fault per (tid, pc, addr). */
        uint64_t pc = 0;
        if (uctx_p)
            memcpy(&pc, (const char *)uctx_p + 440, 8);
        long tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
        uint32_t slot = (uint32_t)((unsigned long)tid & (READY_FAULT_SLOTS - 1u));
        if (g_ready_faults[slot].tid == tid &&
            g_ready_faults[slot].pc == (uintptr_t)pc &&
            g_ready_faults[slot].addr == addr) {
            g_ready_faults[slot].tid = 0;
            goto out;
        }
        g_ready_faults[slot].tid = tid;
        g_ready_faults[slot].pc = (uintptr_t)pc;
        g_ready_faults[slot].addr = addr;
        rc = 1;
        goto out;
    }
    rc = drive_chunk_ready(seg, cidx);
out:
    __atomic_fetch_sub(&g_lazy_in_fault, 1, __ATOMIC_ACQ_REL);
    return rc;
}

int lazy_exec_handle_sigsegv(int sig, void *info_p, void *uctx_p)
{
    (void)sig;
    if (!info_p || !uctx_p)
        return 0;
    int si_code = 0;
    uintptr_t si_addr = 0;
    memcpy(&si_code, (const char *)info_p + 8, sizeof(si_code));
    memcpy(&si_addr, (const char *)info_p + 16, sizeof(si_addr));
    /* PROT_NONE faults always report SEGV_ACCERR (2). */
    if (si_code != 2)
        return 0;
    if (!lazy_exec_maybe_fault(si_addr))
        return 0;
    uint64_t gsp = 0;
    memcpy(&gsp, (const char *)uctx_p + 432, 8);
    int r = (int)payload_call_on_stack(lazy_segv_worker, (long)si_addr, (long)(uintptr_t)uctx_p,
                                      0, (uintptr_t)gsp);
    return r;
}

void lazy_exec_materialize(uintptr_t addr, size_t len)
{
    if (!len || !lazy_exec_active())
        return;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t hi = (addr + len + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo || hi <= __atomic_load_n(&g_lazy_min_lo, __ATOMIC_RELAXED) ||
        lo >= __atomic_load_n(&g_lazy_max_hi, __ATOMIC_RELAXED))
        return;
    struct lazy_snap *snaps = __atomic_load_n(&g_snaps, __ATOMIC_ACQUIRE);
    if (!snaps)
        return;
    uint32_t idx = __atomic_load_n(&g_snap_idx, __ATOMIC_ACQUIRE) & 3u;
    struct lazy_snap *sn = &snaps[idx];
    uint32_t cnt = sn->count;
    if (cnt > LAZY_EXEC_MAX_SEGS) cnt = LAZY_EXEC_MAX_SEGS;
    for (uint32_t i = 0; i < cnt; i++) {
        struct lazy_exec_seg *s = sn->segs[i];
        if (!s || !s->active) continue;
        uintptr_t s_lo = s->valid_lo;
        uintptr_t s_hi = s->valid_hi;
        if (hi <= s_lo || lo >= s_hi) continue;
        uintptr_t ov_lo = lo > s_lo ? lo : s_lo;
        uintptr_t ov_hi = hi < s_hi ? hi : s_hi;
        uint32_t c0 = (uint32_t)((ov_lo - s->seg_start) >> s->chunk_shift);
        uint32_t c1 = (uint32_t)((ov_hi - 1u - s->seg_start) >> s->chunk_shift);
        if (c1 >= s->chunk_count) c1 = s->chunk_count - 1u;
        for (uint32_t c = c0; c <= c1; c++)
            drive_chunk_ready(s, c);
    }
}

/* Materialize any NOT-YET-READY chunks overlapping [addr, addr + len).
 * Returns 1 iff at least one chunk actually transitioned to READY (so a true
 * guest EFAULT on an already-loaded page will never trigger a retry). */
static int lazy_materialize_unloaded(uintptr_t addr, size_t len)
{
    if (!addr || !len || !lazy_exec_active())
        return 0;
    if (len > (16ul << 20))
        len = (16ul << 20);
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t end = addr + len;
    if (end < addr)
        return 0;
    uintptr_t hi = (end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo || hi <= __atomic_load_n(&g_lazy_min_lo, __ATOMIC_RELAXED) ||
        lo >= __atomic_load_n(&g_lazy_max_hi, __ATOMIC_RELAXED))
        return 0;
    struct lazy_snap *snaps = __atomic_load_n(&g_snaps, __ATOMIC_ACQUIRE);
    if (!snaps)
        return 0;
    uint32_t idx = __atomic_load_n(&g_snap_idx, __ATOMIC_ACQUIRE) & 3u;
    struct lazy_snap *sn = &snaps[idx];
    uint32_t cnt = sn->count;
    if (cnt > LAZY_EXEC_MAX_SEGS) cnt = LAZY_EXEC_MAX_SEGS;
    int did = 0;
    for (uint32_t i = 0; i < cnt; i++) {
        struct lazy_exec_seg *s = sn->segs[i];
        if (!s || !s->active) continue;
        uintptr_t s_lo = s->valid_lo;
        uintptr_t s_hi = s->valid_hi;
        if (hi <= s_lo || lo >= s_hi) continue;
        uintptr_t ov_lo = lo > s_lo ? lo : s_lo;
        uintptr_t ov_hi = hi < s_hi ? hi : s_hi;
        uint32_t c0 = (uint32_t)((ov_lo - s->seg_start) >> s->chunk_shift);
        uint32_t c1 = (uint32_t)((ov_hi - 1u - s->seg_start) >> s->chunk_shift);
        if (c1 >= s->chunk_count) c1 = s->chunk_count - 1u;
        for (uint32_t c = c0; c <= c1; c++) {
            uint8_t cur = __atomic_load_n(&s->chunk_states[c], __ATOMIC_ACQUIRE);
            if (cur != LAZY_CHUNK_READY && drive_chunk_ready(s, c))
                did = 1;
        }
    }
    return did;
}

static int lazy_pages_mapped(uintptr_t addr, size_t len)
{
    if (addr < 0x10000ul || !len || addr + len < addr)
        return 0;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t hi = (addr + len + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo)
        return 0;
    return raw_syscall(__NR_msync, (long)lo, (long)(hi - lo), 1 /* MS_ASYNC */, 0, 0, 0) == 0;
}

int lazy_exec_fix_efault(long nr, const long a[6])
{
    if (!a || !lazy_exec_active())
        return 0;
    int did = 0;
    /* Scatter/gather syscalls whose iovec entries may point into PROT_NONE .rodata/literal pools. */
    if (nr == __NR_writev || nr == __NR_pwritev || nr == 287 /* __NR_pwritev2 */) {
        uintptr_t iov_va = (uintptr_t)a[1];
        long iovcnt = a[2];
        if (iov_va >= 0x10000ul && iovcnt > 0 && iovcnt <= 1024) {
            size_t iov_bytes = (size_t)iovcnt * 16u;
            if (lazy_materialize_unloaded(iov_va, iov_bytes))
                did = 1;
            if (lazy_pages_mapped(iov_va, iov_bytes)) {
                const uint64_t *iov = (const uint64_t *)iov_va;
                for (long i = 0; i < iovcnt; i++) {
                    uintptr_t base = (uintptr_t)iov[i * 2];
                    size_t len = (size_t)iov[i * 2 + 1];
                    if (len && lazy_materialize_unloaded(base, len))
                        did = 1;
                }
            }
        }
    } else if (nr == __NR_sendmsg && (uintptr_t)a[1] >= 0x10000ul) {
        uintptr_t msg_va = (uintptr_t)a[1];
        if (lazy_materialize_unloaded(msg_va, 56u))
            did = 1;
        if (lazy_pages_mapped(msg_va, 56u)) {
            /* struct msghdr on AArch64: msg_name@0, msg_namelen@8(u32), msg_iov@16, msg_iovlen@24,
             * msg_control@32, msg_controllen@40. */
            const unsigned char *m = (const unsigned char *)msg_va;
            uintptr_t mname = 0, miov = 0, mctrl = 0;
            uint32_t mnamelen = 0;
            size_t miovlen = 0, mctrllen = 0;
            memcpy(&mname, m + 0, 8);
            memcpy(&mnamelen, m + 8, 4);
            memcpy(&miov, m + 16, 8);
            memcpy(&miovlen, m + 24, 8);
            memcpy(&mctrl, m + 32, 8);
            memcpy(&mctrllen, m + 40, 8);
            if (mname && mnamelen && lazy_materialize_unloaded(mname, mnamelen))
                did = 1;
            if (mctrl && mctrllen && lazy_materialize_unloaded(mctrl, mctrllen))
                did = 1;
            if (miov >= 0x10000ul && miovlen > 0 && miovlen <= 1024) {
                if (lazy_materialize_unloaded(miov, miovlen * 16u))
                    did = 1;
                if (lazy_pages_mapped(miov, miovlen * 16u)) {
                    const uint64_t *iov = (const uint64_t *)miov;
                    for (size_t i = 0; i < miovlen; i++) {
                        uintptr_t base = (uintptr_t)iov[i * 2];
                        size_t len = (size_t)iov[i * 2 + 1];
                        if (len && lazy_materialize_unloaded(base, len))
                            did = 1;
                    }
                }
            }
        }
    }
    /* General argument sweep: covers write/pwrite64/sendto/rt_sigaction/ioctl/prctl/setsockopt/etc. */
    for (int i = 0; i < 6; i++) {
        uintptr_t ptr = (uintptr_t)a[i];
        if (!lazy_exec_maybe_fault(ptr))
            continue;
        size_t span = 4096u;
        if (i + 1 < 6) {
            unsigned long maybe_len = (unsigned long)a[i + 1];
            if (maybe_len > 0 && maybe_len <= (16ul << 20))
                span = (size_t)maybe_len;
        }
        if (lazy_materialize_unloaded(ptr, span))
            did = 1;
    }
    return did;
}

void lazy_exec_materialize_partial(uintptr_t addr, size_t len)
{
    if (!len || !lazy_exec_active())
        return;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t end = addr + len;
    if (end < addr)
        return;
    uintptr_t hi = (end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo || hi <= __atomic_load_n(&g_lazy_min_lo, __ATOMIC_RELAXED) ||
        lo >= __atomic_load_n(&g_lazy_max_hi, __ATOMIC_RELAXED))
        return;
    struct lazy_snap *snaps = __atomic_load_n(&g_snaps, __ATOMIC_ACQUIRE);
    if (!snaps)
        return;
    uint32_t idx = __atomic_load_n(&g_snap_idx, __ATOMIC_ACQUIRE) & 3u;
    struct lazy_snap *sn = &snaps[idx];
    uint32_t cnt = sn->count;
    if (cnt > LAZY_EXEC_MAX_SEGS) cnt = LAZY_EXEC_MAX_SEGS;
    for (uint32_t i = 0; i < cnt; i++) {
        struct lazy_exec_seg *s = sn->segs[i];
        if (!s || !s->active) continue;
        uintptr_t s_lo = s->valid_lo;
        uintptr_t s_hi = s->valid_hi;
        if (hi <= s_lo || lo >= s_hi) continue;
        if (lo <= s_lo && hi >= s_hi) continue; /* whole remaining segment removed */
        uintptr_t ov_lo = lo > s_lo ? lo : s_lo;
        uintptr_t ov_hi = hi < s_hi ? hi : s_hi;
        size_t csz = (size_t)1u << s->chunk_shift;
        uint32_t c0 = (uint32_t)((ov_lo - s->seg_start) >> s->chunk_shift);
        uint32_t c1 = (uint32_t)((ov_hi - 1u - s->seg_start) >> s->chunk_shift);
        if (c1 >= s->chunk_count) c1 = s->chunk_count - 1u;
        uintptr_t c0_lo = s->seg_start + ((uintptr_t)c0 << s->chunk_shift);
        uintptr_t c0_hi = c0_lo + csz;
        if (c0_lo < s_lo) c0_lo = s_lo;
        if (c0_hi > s_hi) c0_hi = s_hi;
        if (ov_lo > c0_lo || ov_hi < c0_hi)
            drive_chunk_ready(s, c0);
        if (c1 != c0) {
            uintptr_t c1_lo = s->seg_start + ((uintptr_t)c1 << s->chunk_shift);
            uintptr_t c1_hi = c1_lo + csz;
            if (c1_lo < s_lo) c1_lo = s_lo;
            if (c1_hi > s_hi) c1_hi = s_hi;
            if (ov_lo > c1_lo || ov_hi < c1_hi)
                drive_chunk_ready(s, c1);
        }
    }
}

void lazy_exec_remove(uintptr_t addr, size_t len)
{
    if (!len)
        return;
    brk_sites_remove(addr, len);
    if (!lazy_exec_active())
        return;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t hi = (addr + len + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo || hi <= __atomic_load_n(&g_lazy_min_lo, __ATOMIC_RELAXED) ||
        lo >= __atomic_load_n(&g_lazy_max_hi, __ATOMIC_RELAXED))
        return;

    uintptr_t unmap_ptrs[12];
    size_t unmap_lens[12];
    int unmap_internal[12];
    unsigned unmap_n = 0;
    int close_fds[LAZY_EXEC_MAX_SEGS];
    unsigned close_n = 0;

    svbox_sigsafe_lock(&g_lazy_lock);
    int changed = 0;
    for (uint32_t i = 0; g_seg_pool && i < LAZY_EXEC_MAX_SEGS; i++) {
        struct lazy_exec_seg *s = &g_seg_pool[i];
        if (!s->active) continue;
        uintptr_t s_lo = s->valid_lo;
        uintptr_t s_hi = s->valid_hi;
        if (hi <= s_lo || lo >= s_hi) continue;
        if (lo <= s_lo && hi >= s_hi) {
            s->active = 0;
            changed = 1;
            if (s->shared_rx_fd >= 0) {
                if (close_n < LAZY_EXEC_MAX_SEGS)
                    close_fds[close_n++] = s->shared_rx_fd;
                __atomic_store_n(&s->shared_rx_fd, -1, __ATOMIC_RELEASE);
                __atomic_fetch_sub(&g_lazy_rx_fd_count, 1u, __ATOMIC_RELEASE);
            }
            if (s->view_addr && s->view_len && unmap_n < 12) {
                unmap_ptrs[unmap_n] = s->view_addr;
                unmap_lens[unmap_n] = s->view_len;
                unmap_internal[unmap_n++] = 0;
            }
            if (s->before_base && s->before_size && unmap_n < 12) {
                unmap_ptrs[unmap_n] = s->before_base;
                unmap_lens[unmap_n] = s->before_size;
                unmap_internal[unmap_n++] = 0;
            }
            if (s->after_base && s->after_size && unmap_n < 12) {
                unmap_ptrs[unmap_n] = s->after_base;
                unmap_lens[unmap_n] = s->after_size;
                unmap_internal[unmap_n++] = 0;
            }
            if (s->chunk_states && s->chunk_states_bytes && unmap_n < 12) {
                unmap_ptrs[unmap_n] = (uintptr_t)s->chunk_states;
                unmap_lens[unmap_n] = s->chunk_states_bytes;
                unmap_internal[unmap_n++] = 1;
            }
        } else {
            uintptr_t ov_lo = lo > s_lo ? lo : s_lo;
            uintptr_t ov_hi = hi < s_hi ? hi : s_hi;
            uint32_t c0 = (uint32_t)((ov_lo - s->seg_start) >> s->chunk_shift);
            uint32_t c1 = (uint32_t)((ov_hi - 1u - s->seg_start) >> s->chunk_shift);
            if (c1 >= s->chunk_count) c1 = s->chunk_count - 1u;
            for (uint32_t c = c0; c <= c1; c++)
                __atomic_store_n(&s->chunk_states[c], LAZY_CHUNK_READY, __ATOMIC_RELEASE);
            if (lo <= s_lo && hi > s_lo) {
                s->valid_lo = hi;
                changed = 1;
            } else if (hi >= s_hi && lo < s_hi) {
                s->valid_hi = lo;
                changed = 1;
            }
        }
    }
    if (changed)
        lazy_publish_snap_locked();
    svbox_sigsafe_unlock(&g_lazy_lock);

    if (unmap_n > 0 || close_n > 0) {
        /* Quiesce any concurrent lazy_segv_worker() that loaded the previous
         * RCU snapshot before releasing chunk_states/view_addr/shared_rx_fd. */
        for (unsigned wait = 0; wait < 2000u && __atomic_load_n(&g_lazy_in_fault, __ATOMIC_ACQUIRE) > 0; wait++) {
            if (wait < 64u) {
                __asm__ volatile("yield" ::: "memory");
            } else {
                struct { long tv_sec, tv_nsec; } ts = { 0, 100000L }; /* 100 us */
                raw_syscall(__NR_nanosleep, (long)&ts, 0, 0, 0, 0, 0);
            }
        }
    }

    for (unsigned i = 0; i < unmap_n; i++) {
        hook_unnote_internal(unmap_ptrs[i], unmap_lens[i]);
        if (unmap_internal[i])
            svbox_internal_munmap((void *)unmap_ptrs[i], unmap_lens[i]);
        else
            raw_syscall(__NR_munmap, (long)unmap_ptrs[i], (long)unmap_lens[i], 0, 0, 0, 0);
    }
    for (unsigned i = 0; i < close_n; i++)
        raw_syscall(__NR_close, close_fds[i], 0, 0, 0, 0, 0);
}

void lazy_exec_post_fork(void)
{
    /* Reset any locks or in-flight LOADING chunks inherited from another thread. */
    svbox_sigsafe_lock_reset(&g_lazy_lock);
    svbox_sigsafe_lock_reset(&g_brk_lock);
    if (__atomic_load_n(&g_brk_seq, __ATOMIC_RELAXED) & 1u)
        __atomic_fetch_add(&g_brk_seq, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_lazy_in_fault, 0, __ATOMIC_RELEASE);
    memset(g_ready_faults, 0, sizeof(g_ready_faults));
    if (!g_seg_pool || !lazy_exec_active())
        return;
    for (uint32_t i = 0; i < LAZY_EXEC_MAX_SEGS; i++) {
        struct lazy_exec_seg *s = &g_seg_pool[i];
        if (!s->active || !s->chunk_states) continue;
        size_t csz = (size_t)1u << s->chunk_shift;
        for (uint32_t c = 0; c < s->chunk_count; c++) {
            if (__atomic_load_n(&s->chunk_states[c], __ATOMIC_RELAXED) == LAZY_CHUNK_LOADING) {
                size_t rel = (size_t)c << s->chunk_shift;
                size_t clen = s->seg_size - rel;
                if (clen > csz) clen = csz;
                raw_syscall(__NR_mprotect, (long)(s->seg_start + rel), (long)clen,
                            SV_PROT_NONE, 0, 0, 0);
                __atomic_store_n(&s->chunk_states[c], LAZY_CHUNK_UNLOADED, __ATOMIC_RELEASE);
            }
        }
    }
}

/* Dynamic mmap(PROT_EXEC, MAP_PRIVATE, fd) lazy mapping (dlopen large .so). */
long lazy_exec_map_file(const long a[6])
{
    size_t len = (size_t)a[1];
    int prot = (int)a[2];
    int flags = (int)a[3];
    int fd = (int)a[4];
    long off = a[5];
    if (!lazy_exec_enabled_for_len(len) || fd < 0 || off < 0 || (off & 4095L))
        return -ENOSYS;

    unsigned char st[128];
    if (raw_syscall(__NR_fstat, fd, (long)st, 0, 0, 0, 0) != 0)
        return -ENOSYS;
    uint32_t mode = 0;
    uint64_t dev = 0, ino = 0, fsz = 0;
    int64_t mtime_sec = 0, mtime_nsec = 0;
    memcpy(&dev, st + 0, 8);
    memcpy(&ino, st + 8, 8);
    memcpy(&mode, st + 16, 4);
    memcpy(&fsz, st + 48, 8);
    memcpy(&mtime_sec, st + 88, 8);
    memcpy(&mtime_nsec, st + 96, 8);
    if ((mode & 0170000u) != 0100000u || (uint64_t)off >= fsz)
        return -ENOSYS;

    size_t map_len = (len + 4095u) & ~(size_t)4095u;
    size_t filesz = (size_t)(fsz - (uint64_t)off);
    if (filesz > map_len) filesz = map_len;
    size_t view_len = (filesz + 4095u) & ~(size_t)4095u;
    if (!view_len)
        return -ENOSYS;

    long view = raw_syscall(__NR_mmap, 0, (long)view_len, SV_PROT_READ, SV_MAP_PRIVATE, fd, off);
    if (view < 0 && view > -4096)
        return -ENOSYS;

    long mapped = raw_syscall(__NR_mmap, a[0], (long)map_len, SV_PROT_NONE,
                              flags | SV_MAP_ANONYMOUS, -1, 0);
    if (mapped < 0 && mapped > -4096) {
        raw_syscall(__NR_munmap, view, (long)view_len, 0, 0, 0, 0);
        return mapped;
    }

    size_t island_sz = (map_len >= (64ul << 20)) ? (1ul << 20) : (256ul << 10);
    struct island after = {0, 0, 0}, before = {0, 0, 0};
    island_place_prot(&after, (uintptr_t)mapped, (uintptr_t)mapped + map_len, island_sz, 1, SV_PROT_NONE);
    if (map_len > (120ul << 20) || !after.base)
        island_place_prot(&before, (uintptr_t)mapped, (uintptr_t)mapped + map_len, island_sz, -1, SV_PROT_NONE);

    hook_note_internal((uintptr_t)view, view_len);
    if (after.base) hook_note_internal(after.base, after.size);
    if (before.base) hook_note_internal(before.base, before.size);

    struct init_lazy_seg desc;
    memset(&desc, 0, sizeof(desc));
    desc.seg_start = (uint64_t)(uintptr_t)mapped;
    desc.seg_size = (uint64_t)map_len;
    desc.vaddr_off = 0;
    desc.filesz = (uint64_t)filesz;
    desc.file_off = (uint64_t)off;
    desc.view_addr = (uint64_t)(uintptr_t)view;
    desc.view_len = (uint64_t)view_len;
    desc.view_pg_rem = 0;
    desc.before_base = (uint64_t)before.base;
    desc.before_size = (uint64_t)before.size;
    desc.after_base = (uint64_t)after.base;
    desc.after_size = (uint64_t)after.size;
    desc.dev = dev;
    desc.ino = ino;
    desc.file_size = fsz;
    desc.mtime_sec = mtime_sec;
    desc.mtime_nsec = mtime_nsec;
    desc.final_prot = (uint32_t)(prot | SV_PROT_READ);
    desc.chunk_shift = lazy_exec_default_chunk_shift();
    desc.shared_rx_fd = -1;
    if (!g_payload_config.shared_rx_disabled && !(prot & SV_PROT_WRITE)) {
        long rxp = raw_syscall(__NR_mmap, 0, 4096L, SV_PROT_READ | SV_PROT_EXEC,
                               SV_MAP_PRIVATE, fd, off);
        if (!(rxp < 0 && rxp > -4096)) {
            raw_syscall(__NR_munmap, rxp, 4096L, 0, 0, 0, 0);
            long rxfd = raw_syscall(__NR_fcntl, fd, 1030 /* F_DUPFD_CLOEXEC */,
                                    LAZY_RX_FD_BASE, 0, 0, 0);
            if (rxfd >= 0)
                desc.shared_rx_fd = (int32_t)rxfd;
        }
    }

    if (flags & SV_MAP_FIXED)
        lazy_exec_remove((uintptr_t)mapped, map_len);

    if (lazy_register_seg(&desc) < 0) {
        if (desc.shared_rx_fd >= 0)
            raw_syscall(__NR_close, desc.shared_rx_fd, 0, 0, 0, 0, 0);
        hook_unnote_internal((uintptr_t)view, view_len);
        raw_syscall(__NR_munmap, view, (long)view_len, 0, 0, 0, 0);
        if (after.base) {
            hook_unnote_internal(after.base, after.size);
            raw_syscall(__NR_munmap, (long)after.base, (long)after.size, 0, 0, 0, 0);
        }
        if (before.base) {
            hook_unnote_internal(before.base, before.size);
            raw_syscall(__NR_munmap, (long)before.base, (long)before.size, 0, 0, 0, 0);
        }
        raw_syscall(__NR_munmap, mapped, (long)map_len, 0, 0, 0, 0);
        return -ENOSYS;
    }

    vma_track_add((uintptr_t)mapped, map_len, (uint64_t)off, fd);
    return mapped;
}

/* Shared file-backed RX mapping with per-page svc #0 anonymous overlay for
 * small (< 1 MiB) read-only executable file mappings (shared libraries).
 * Clean pages stay 100% file-backed Shared_Clean; only 4 KiB pages with
 * >= 1 svc #0 become private patched anonymous pages. Fail-closed. */
long lazy_exec_map_shared_eager(const long a[6])
{
    if (g_payload_config.shared_rx_disabled || g_payload_config.ro_exec_policy != 0)
        return -ENOSYS;
    size_t len = (size_t)a[1];
    int prot = (int)a[2];
    int flags = (int)a[3];
    int fd = (int)a[4];
    long off = a[5];
    if (len == 0 || fd < 0 || off < 0 || (off & 4095L))
        return -ENOSYS;
    if ((prot & SV_PROT_WRITE) || !(prot & SV_PROT_EXEC))
        return -ENOSYS;
    size_t map_len = (len + 4095u) & ~(size_t)4095u;
    if (map_len == 0 || map_len > (1u << 20))
        return -ENOSYS;

    unsigned char st[128];
    if (raw_syscall(__NR_fstat, fd, (long)st, 0, 0, 0, 0) != 0)
        return -ENOSYS;
    uint32_t mode = 0;
    uint64_t dev = 0, ino = 0, fsz = 0;
    int64_t mtime_sec = 0, mtime_nsec = 0;
    memcpy(&dev, st + 0, 8);
    memcpy(&ino, st + 8, 8);
    memcpy(&mode, st + 16, 4);
    memcpy(&fsz, st + 48, 8);
    memcpy(&mtime_sec, st + 88, 8);
    memcpy(&mtime_nsec, st + 96, 8);
    if ((mode & 0170000u) != 0100000u || (uint64_t)off >= fsz)
        return -ENOSYS;
    uint64_t fsz_pg = (fsz + 4095ull) & ~4095ull;
    if ((uint64_t)off + (uint64_t)map_len > fsz_pg)
        return -ENOSYS;

    /* Probe 1 page to confirm kernel permits file-backed PROT_READ|PROT_EXEC. */
    long rxp = raw_syscall(__NR_mmap, 0, 4096L, SV_PROT_READ | SV_PROT_EXEC,
                           SV_MAP_PRIVATE, fd, off);
    if (rxp < 0 && rxp > -4096)
        return -ENOSYS;
    raw_syscall(__NR_munmap, rxp, 4096L, 0, 0, 0, 0);

    uint32_t sites_buf[1024];
    uint32_t *list = sites_buf;
    size_t cap = 1024u, sites = 0, list_len = 0;
    struct svc_cache_map *cache = NULL;
    struct svc_cache_key ckey;
    int has_key = 0, cache_hit = 0;

    if (!g_payload_config.isolate && g_payload_config.mount_scratch[0] && ino != 0) {
        cache = svc_cache_get(g_payload_config.mount_scratch);
        if (cache) {
            ckey.dev = dev;
            ckey.ino = ino;
            ckey.file_size = fsz;
            ckey.mtime_sec = mtime_sec;
            ckey.mtime_nsec = mtime_nsec;
            ckey.file_off = (uint64_t)off;
            ckey.map_len = (uint32_t)map_len;
            has_key = 1;
            uint32_t hit_cnt = 0;
            if (svc_cache_lookup(cache, &ckey, sites_buf, 1024u, &hit_cnt)) {
                sites = hit_cnt;
                cache_hit = 1;
            }
        }
    }

    long view = -1;
    if (!cache_hit) {
        view = raw_syscall(__NR_mmap, 0, (long)map_len, SV_PROT_READ, SV_MAP_PRIVATE, fd, off);
        if (view < 0 && view > -4096)
            return -ENOSYS;
        int scan_rc = island_scan_word_range((const uint32_t *)(uintptr_t)view, 0, map_len / 4u,
                                             &list, &cap, &sites, &list_len);
        if (scan_rc < 0) {
            raw_syscall(__NR_munmap, view, (long)map_len, 0, 0, 0, 0);
            if (list_len)
                raw_syscall(__NR_munmap, (long)(uintptr_t)list, (long)list_len, 0, 0, 0, 0);
            return -ENOSYS;
        }
        if (has_key && sites <= 1024u)
            svc_cache_store(cache, &ckey, list, sites);
    }

    /* Fast path (~90% of small .so): zero svc #0 -> single Shared_Clean RX mmap. */
    if (sites == 0) {
        if (view >= 0)
            raw_syscall(__NR_munmap, view, (long)map_len, 0, 0, 0, 0);
        if (list_len)
            raw_syscall(__NR_munmap, (long)(uintptr_t)list, (long)list_len, 0, 0, 0, 0);
        long mapped = raw_syscall(__NR_mmap, a[0], (long)len, prot, flags, fd, off);
        if (mapped < 0 && mapped > -4096)
            return -ENOSYS;
        if (flags & SV_MAP_FIXED)
            lazy_exec_remove((uintptr_t)mapped, map_len);
        vma_track_add((uintptr_t)mapped, len, (uint64_t)off, fd);
        return mapped;
    }

    /* Mixed path: clean 4 KiB page runs stay file-backed Shared_Clean RX; only
     * dirty 4 KiB pages with svc #0 become private patched anonymous pages. */
    if (view < 0) {
        view = raw_syscall(__NR_mmap, 0, (long)map_len, SV_PROT_READ, SV_MAP_PRIVATE, fd, off);
        if (view < 0 && view > -4096) {
            if (list_len)
                raw_syscall(__NR_munmap, (long)(uintptr_t)list, (long)list_len, 0, 0, 0, 0);
            return -ENOSYS;
        }
    }

    uint32_t npages = (uint32_t)(map_len >> 12);
    uint64_t dirty_pg[4] = {0, 0, 0, 0};
    for (size_t k = 0; k < sites; k++) {
        uint32_t pg = list[k] >> 10;
        if (pg < npages)
            dirty_pg[pg >> 6] |= (1ull << (pg & 63u));
    }

    long mapped = raw_syscall(__NR_mmap, a[0], (long)map_len, SV_PROT_NONE,
                              (flags & ~0x40L) | SV_MAP_ANONYMOUS, -1, 0);
    if (mapped < 0 && mapped > -4096) {
        raw_syscall(__NR_munmap, view, (long)map_len, 0, 0, 0, 0);
        if (list_len)
            raw_syscall(__NR_munmap, (long)(uintptr_t)list, (long)list_len, 0, 0, 0, 0);
        return -ENOSYS;
    }

    const unsigned char *view_src = (const unsigned char *)(uintptr_t)view;
    int ok = 1;
    uint32_t p = 0;
    while (p < npages && ok) {
        if (!((dirty_pg[p >> 6] >> (p & 63u)) & 1ull)) {
            uint32_t r0 = p;
            while (p < npages && !((dirty_pg[p >> 6] >> (p & 63u)) & 1ull))
                p++;
            size_t rlen = (size_t)(p - r0) << 12;
            uintptr_t rva = (uintptr_t)mapped + ((uintptr_t)r0 << 12);
            long m = raw_syscall(__NR_mmap, (long)rva, (long)rlen, prot,
                                 SV_MAP_PRIVATE | SV_MAP_FIXED, fd,
                                 (long)((uint64_t)off + ((uint64_t)r0 << 12)));
            if (m != (long)rva)
                ok = 0;
        } else {
            uintptr_t pg_va = (uintptr_t)mapped + ((uintptr_t)p << 12);
            long m = raw_syscall(__NR_mmap, (long)pg_va, 4096L,
                                 SV_PROT_READ | SV_PROT_WRITE,
                                 SV_MAP_PRIVATE | SV_MAP_ANONYMOUS | SV_MAP_FIXED, -1, 0);
            if (m != (long)pg_va) {
                ok = 0;
                break;
            }
            lazy_copy_bytes((unsigned char *)pg_va, view_src + ((size_t)p << 12), 4096u);
            if (install_hook_prot((void *)pg_va, 4096u, (void *)&_start,
                                  SV_PROT_READ | SV_PROT_WRITE) < 0) {
                ok = 0;
                break;
            }
            island_flush(pg_va, 4096u);
            if (platform_mprotect_exec(pg_va, 4096u, prot) < 0) {
                ok = 0;
                break;
            }
            p++;
        }
    }

    raw_syscall(__NR_munmap, view, (long)map_len, 0, 0, 0, 0);
    if (list_len)
        raw_syscall(__NR_munmap, (long)(uintptr_t)list, (long)list_len, 0, 0, 0, 0);

    if (!ok) {
        if (flags & SV_MAP_FIXED)
            raw_syscall(__NR_mmap, mapped, (long)map_len, SV_PROT_NONE,
                        SV_MAP_PRIVATE | SV_MAP_ANONYMOUS | SV_MAP_FIXED, -1, 0);
        else
            raw_syscall(__NR_munmap, mapped, (long)map_len, 0, 0, 0, 0);
        return -ENOSYS;
    }

    if (flags & SV_MAP_FIXED)
        lazy_exec_remove((uintptr_t)mapped, map_len);
    vma_track_add((uintptr_t)mapped, len, (uint64_t)off, fd);
    return mapped;
}

/* ---- BRK #0x5B00 (SIGTRAP) syscall dispatcher ---- */

static int brk_is_slow_syscall(long nr)
{
    extern int g_ns_pid_active;
    extern int g_dac_signal_guard;
    if (__atomic_load_n(&g_ns_pid_active, __ATOMIC_RELAXED)) {
        if (nr == __NR_getpid || nr == __NR_getppid || nr == __NR_gettid ||
            nr == __NR_wait4 || nr == __NR_waitid || nr == __NR_kill ||
            nr == __NR_tgkill || nr == __NR_tkill || nr == __NR_getpgid ||
            nr == __NR_setpgid || nr == __NR_getsid)
            return 1;
    }
    if (__atomic_load_n(&g_dac_signal_guard, __ATOMIC_RELAXED)) {
        if (nr == __NR_kill || nr == __NR_tgkill || nr == __NR_tkill ||
            nr == __NR_ptrace)
            return 1;
    }
    if (g_payload_config.guard != GUARD_NONE) {
#define SLOW_SYSCALL(n) if (nr == (n)) return 1;
#include "fd_runtime_syscalls.inc"
#undef SLOW_SYSCALL
    }
#define SLOW_SYSCALL(n) if (nr == (n)) return 1;
#include "slow_syscalls.inc"
#undef SLOW_SYSCALL
    return 0;
}

/* Layout matching entry.S:brk_clone_thread_svc child restore block. */
struct brk_clone_frame {
    uint64_t regs[31];       /* +0   (248 B) */
    uint64_t orig_sp;        /* +248 */
    uint64_t ret_pc;         /* +256 */
    uint64_t sigmask;        /* +264 */
    uint32_t fpsr;           /* +272 */
    uint32_t fpcr;           /* +276 */
    uint64_t _pad;           /* +280 */
    unsigned char vregs[512];/* +288 (q0..q31, 16-byte aligned) */
};                           /* total = 800 B */

static void copy_fpsimd_from_uctx(const void *uctx_p, struct brk_clone_frame *f)
{
    f->fpsr = 0;
    f->fpcr = 0;
    memset(f->vregs, 0, sizeof(f->vregs));
    if (!uctx_p)
        return;
    const unsigned char *p = (const unsigned char *)uctx_p + 464;
    const unsigned char *end = p + 4096;
    while (p + 8 <= end) {
        uint32_t magic = 0, size = 0;
        memcpy(&magic, p, 4);
        memcpy(&size, p + 4, 4);
        if (magic == 0 || size < 8)
            break;
        if (magic == 0x46508001u /* FPSIMD_MAGIC */ && size >= 528 && p + 528 <= end) {
            memcpy(&f->fpsr, p + 8, 4);
            memcpy(&f->fpcr, p + 12, 4);
            memcpy(f->vregs, p + 16, 512);
            return;
        }
        p += size;
    }
}

struct brk_pt_regs {
    unsigned long regs[30];
    unsigned long lr;
    unsigned long guest_pc;
};

static long brk_dispatch_worker(long a0, long a1, long a2)
{
    long nr = a0;
    unsigned char *uc = (unsigned char *)(uintptr_t)a1;
    uint64_t *uregs = (uint64_t *)(uc + 184);

    if (!brk_is_slow_syscall(nr) && seccomp_emu_fast_allow(nr)) {
        long ret;
        if (__atomic_load_n(&g_guest_seccomp_installed, __ATOMIC_ACQUIRE) &&
            !__atomic_load_n(&g_seccomp_active, __ATOMIC_ACQUIRE))
            ret = brk_fast_passthrough_call(nr, uregs);
        else
            ret = raw_syscall(nr, (long)uregs[0], (long)uregs[1], (long)uregs[2],
                              (long)uregs[3], (long)uregs[4], (long)uregs[5]);
        uregs[0] = (uint64_t)ret;
        return 1;
    }

    struct brk_pt_regs pr;
    for (int i = 0; i < 30; i++)
        pr.regs[i] = (unsigned long)uregs[i];
    pr.lr = (unsigned long)uregs[30];
    pr.guest_pc = (unsigned long)a2;

    long ret = syscall_dispatcher(nr, &pr);
    uregs[0] = (uint64_t)ret;

    /* rt_sigreturn restores current->blocked from uc_sigmask (+40). */
    if (nr == __NR_rt_sigprocmask && ret == 0 && uregs[1] != 0) {
        unsigned long cur_mask = 0;
        if (raw_syscall(__NR_rt_sigprocmask, 0, 0, (long)&cur_mask, 8, 0, 0) == 0) {
            cur_mask &= ~(1ul << (5 - 1)); /* keep SIGTRAP unblocked */
            if (lazy_exec_active())
                cur_mask &= ~(1ul << (11 - 1));
            if (g_payload_config.seccomp_backstop || g_payload_config.trap_sigsys)
                cur_mask &= ~(1ul << (31 - 1));
            memcpy(uc + 40, &cur_mask, 8);
        }
    }
    return 1;
}

int brk_handle_sigtrap(int sig, void *info_p, void *uctx_p)
{
    (void)sig;
    (void)info_p;
    if (!uctx_p)
        return 0;
    unsigned char *uc = (unsigned char *)uctx_p;
    uint64_t pc = 0;
    memcpy(&pc, uc + 440, 8);
    if (!brk_intercept_maybe_trap((uintptr_t)pc))
        return 0;
    if (!brk_site_contains((uintptr_t)pc))
        return 0;
    uint32_t insn = 0;
    memcpy(&insn, (const void *)(uintptr_t)pc, 4);
    if (insn != SVBOX_BRK_INSN)
        return 0;

    uint64_t t0 = prof_enabled() ? prof_cntvct() : 0;
    uint64_t *uregs = (uint64_t *)(uc + 184);
    uint64_t gsp = 0;
    memcpy(&gsp, uc + 432, 8);
    long nr = (long)(uint32_t)uregs[8];

    if (nr == __NR_rt_sigreturn) {
        /* Switch directly onto outer signal's rt_sigframe at gsp and sigreturn. */
        __asm__ volatile(
            "mov sp, %0\n"
            "mov x8, #139\n"
            "svc #0\n"
            :
            : "r"(gsp)
            : "x8", "memory"
        );
        return 1;
    }
    if (nr == __NR_exit_group && seccomp_emu_fast_allow(nr)) {
        if (prof_enabled())
            prof_flush_exit();
        raw_syscall(__NR_exit_group, (long)uregs[0], 0, 0, 0, 0, 0);
        return 1;
    }
    if (nr == __NR_exit && seccomp_emu_fast_allow(nr)) {
        raw_syscall(__NR_exit, (long)uregs[0], 0, 0, 0, 0, 0);
        return 1;
    }
    if (nr == __NR_clone) {
        if (!seccomp_emu_fast_allow(__NR_clone)) {
            unsigned long cregs[31];
            for (int i = 0; i < 31; i++) cregs[i] = (unsigned long)uregs[i];
            long sc_ret = 0;
            if (seccomp_emu_eval(__NR_clone, cregs, (uintptr_t)(pc + 4u), &sc_ret)) {
                uregs[0] = (uint64_t)sc_ret;
                uint64_t next_pc = pc + 4u;
                memcpy(uc + 440, &next_pc, 8);
                if (__atomic_load_n(&g_seccomp_pending_traps, __ATOMIC_ACQUIRE) != 0)
                    seccomp_emu_deliver_trap_uctx(uctx_p);
                if (prof_enabled())
                    prof_record_brk(nr, prof_cntvct() - t0);
                return 1;
            }
        }
        unsigned long flags = (unsigned long)uregs[0];
        unsigned long orig_stack = (unsigned long)uregs[1];
        if ((flags & 0x10000ul /* CLONE_THREAD */) && orig_stack != 0) {
            uintptr_t tramp_sp = ((uintptr_t)orig_stack - CLONE_CHILD_KEEP - sizeof(struct brk_clone_frame)) & ~(uintptr_t)15ul;
            struct brk_clone_frame *cf = (struct brk_clone_frame *)tramp_sp;
            for (int i = 0; i < 31; i++)
                cf->regs[i] = uregs[i];
            cf->regs[0] = 0;
            cf->orig_sp = orig_stack;
            cf->ret_pc = pc + 4u;
            uint64_t sm = 0;
            memcpy(&sm, uc + 40, 8);
            sm &= ~(1ull << (5 - 1));
            if (lazy_exec_active()) sm &= ~(1ull << (11 - 1));
            if (g_payload_config.seccomp_backstop || g_payload_config.trap_sigsys)
                sm &= ~(1ull << (31 - 1));
            cf->sigmask = sm;
            copy_fpsimd_from_uctx(uctx_p, cf);
            long ret = brk_clone_thread_svc(flags, tramp_sp,
                                            (unsigned long)uregs[2],
                                            (unsigned long)uregs[3],
                                            (unsigned long)uregs[4]);
            uregs[0] = (uint64_t)ret;
            uint64_t next_pc = pc + 4u;
            memcpy(uc + 440, &next_pc, 8);
            if (prof_enabled())
                prof_record_brk(nr, prof_cntvct() - t0);
            return 1;
        }
        /* Non-thread fork / vfork: keep current stack for rt_sigreturn. */
        unsigned long orig_flags = flags;
        unsigned long ns_flags = orig_flags & 0x7e020080ul;
        unsigned long new_flags = orig_flags & ~0x7e020080ul;
        if (new_flags & 0x4000ul /* CLONE_VFORK */)
            new_flags &= ~(0x100ul /* CLONE_VM */ | 0x4000ul /* CLONE_VFORK */);
        long ret = raw_syscall(__NR_clone, (long)new_flags, 0,
                               (long)uregs[2], (long)uregs[3], (long)uregs[4], 0);
        if (ret > 0 && !(orig_flags & 0x100ul)) {
            extern long ns_pid_clone_parent(unsigned long flags, long real_child_pid);
            long vp = ns_pid_clone_parent(orig_flags, ret);
            if (vp > 0) ret = vp;
        }
        uregs[0] = (uint64_t)ret;
        if (ret == 0) {
            extern void ns_domain_enter_child(unsigned long ns_flags, int is_fork);
            if (orig_stack != 0)
                memcpy(uc + 432, &orig_stack, 8);
            broker_clone_finish(orig_flags, 0);
            payload_stack_clone_finish(orig_flags, 0);
            hybrid_arena_clone_finish(orig_flags, 0);
            if (!(new_flags & 0x100ul)) {
                extern void clone_reset_child_locks(void);
                clone_reset_child_locks();
                ns_domain_enter_child(ns_flags, 1);
            }
        }
        uint64_t next_pc = pc + 4u;
        memcpy(uc + 440, &next_pc, 8);
        if (prof_enabled())
            prof_record_brk(nr, prof_cntvct() - t0);
        return 1;
    }

    payload_call_on_stack(brk_dispatch_worker, nr, (long)(uintptr_t)uctx_p,
                          (long)(pc + 4u), (uintptr_t)gsp);
    uint64_t next_pc = pc + 4u;
    memcpy(uc + 440, &next_pc, 8);
    if (__builtin_expect(__atomic_load_n(&g_seccomp_pending_traps, __ATOMIC_ACQUIRE) != 0, 0))
        seccomp_emu_deliver_trap_uctx(uctx_p);
    if (prof_enabled())
        prof_record_brk(nr, prof_cntvct() - t0);
    return 1;
}
