/* SPDX-License-Identifier: MIT */
/* Generic unsigned executable range tracker, strict exec-deny logger, shared
 * memfd arena allocator, and freestanding bridge ELF loader. Zero libc deps. */
#include <asm/unistd.h>
#include <elf.h>
#include <errno.h>
#include <string.h>
#include "config.h"
#include "dispatch.h"
#include "elf_abi.h"
#include "hook_runtime.h"
#include "hybrid_exec.h"
#include "payload_stack.h"
#include "payload_util.h"
#include "platform.h"
#include "sigsafe_lock.h"

#define HYBRID_MAX_RANGES 256
#define HYBRID_MAX_DENY_SEEN 32
#define HYBRID_ARENA_LEGACY_BYTES (512ul * 1024ul * 1024ul)
#define HYBRID_ARENA_CTRL_BYTES   (4ul * 1024ul * 1024ul)
#define HYBRID_ARENA_CTRL_PAGES   (HYBRID_ARENA_CTRL_BYTES >> 12)
#define HYBRID_ARENA_MAX_ALLOC    (512ul * 1024ul * 1024ul)
#define HYBRID_ARENA_MAX_PAGES    (1048576u) /* 4 GiB / 4 KiB */
#define HYBRID_ARENA_BM_WORDS     (HYBRID_ARENA_MAX_PAGES / 64u) /* 16384 words = 128 KiB */
#define HYBRID_ARENA_SUM_WORDS    (HYBRID_ARENA_BM_WORDS / 64u)  /* 256 words = 2 KiB */

#define PROT_NONE_           SV_PROT_NONE
#define PROT_READ_           SV_PROT_READ
#define PROT_WRITE_          SV_PROT_WRITE
#define PROT_EXEC_           SV_PROT_EXEC
#define MAP_SHARED_          SV_MAP_SHARED
#define MAP_PRIVATE_         SV_MAP_PRIVATE
#define MAP_FIXED_           SV_MAP_FIXED
#define MAP_ANON_            SV_MAP_ANONYMOUS
#define MAP_FIXED_NOREPLACE_ SV_MAP_FIXED_NOREPLACE
#define MFD_CLOEXEC_         SV_MFD_CLOEXEC
#define FALLOC_FL_KEEP_SIZE_  0x01
#define FALLOC_FL_PUNCH_HOLE_ 0x02
#define CLONE_VM_    0x00000100ul

#ifndef __NR_fallocate
#define __NR_fallocate 47
#endif

extern uint32_t fake_ids_effective(int group);

typedef int (*hybrid_bridge_entry_fn)(const struct svbox_hybrid_host_api *api,
                                      int op, void *uctx_p,
                                      const struct hybrid_exec_range *range);

struct hybrid_range_snap {
    uint32_t count;
    uintptr_t min_lo;
    uintptr_t max_hi;
    struct hybrid_exec_range items[HYBRID_MAX_RANGES];
};
/* 4-slot wait-free RCU snapshot ring (lazily allocated via svbox_internal_mmap
 * on first hybrid_exec_add so non-hybrid processes pay zero .bss/VA cost).
 * Readers (including SIGSEGV handlers) never acquire any lock. */
static struct hybrid_range_snap *g_range_snaps;
static uint32_t g_range_snap_idx;
static struct svbox_sigsafe_lock g_range_lock;

static int g_bridge_state; /* 0 = unloaded, 1 = loaded, -1 = unavailable */
static struct svbox_sigsafe_lock g_bridge_lock;
static hybrid_bridge_entry_fn g_bridge_entry;
static uintptr_t g_bridge_lo;
static uintptr_t g_bridge_hi;

static struct svbox_sigsafe_lock g_arena_lock;
static int g_arena_fd = -1;
static uintptr_t g_arena_base;
static size_t g_arena_size;
static uint32_t g_arena_total_pages;
static uint32_t g_arena_used_pages;
static int g_arena_managed;        /* 1 = managed low-VA window active */
static int g_arena_fork_disabled;  /* 1 = detached after non-CLONE_VM fork */
static uint32_t g_arena_cursor = HYBRID_ARENA_CTRL_PAGES;
static uint64_t *g_arena_page_bm;
static uint64_t g_arena_full_sum[HYBRID_ARENA_SUM_WORDS];

static struct {
    long pid;
    uint64_t hash;
} g_deny_seen[HYBRID_MAX_DENY_SEEN];
static uint32_t g_deny_next;
static struct svbox_sigsafe_lock g_deny_lock;

static inline void spin_lock(struct svbox_sigsafe_lock *lk)
{
    svbox_sigsafe_lock(lk);
}

static inline void spin_unlock(struct svbox_sigsafe_lock *lk)
{
    svbox_sigsafe_unlock(lk);
}

static size_t app_str(char *buf, size_t cap, size_t pos, const char *s)
{
    while (s && *s && pos + 1 < cap)
        buf[pos++] = *s++;
    return pos;
}

static size_t app_dec(char *buf, size_t cap, size_t pos, int64_t v)
{
    char tmp[24];
    int n = 0;
    uint64_t u;
    if (v < 0) {
        if (pos + 1 < cap) buf[pos++] = '-';
        u = (uint64_t)(-v);
    } else {
        u = (uint64_t)v;
    }
    do {
        tmp[n++] = (char)('0' + (u % 10u));
        u /= 10u;
    } while (u && n < 22);
    while (n > 0 && pos + 1 < cap)
        buf[pos++] = tmp[--n];
    return pos;
}

static size_t app_hex(char *buf, size_t cap, size_t pos, uint64_t v)
{
    static const char hx[] = "0123456789abcdef";
    char tmp[20];
    int n = 0;
    do {
        tmp[n++] = hx[v & 0xfu];
        v >>= 4;
    } while (v && n < 16);
    pos = app_str(buf, cap, pos, "0x");
    while (n > 0 && pos + 1 < cap)
        buf[pos++] = tmp[--n];
    return pos;
}

static uint64_t fnv1a_cstr(const char *s)
{
    uint64_t h = 14695981039346656037ull;
    while (s && *s) {
        h ^= (uint8_t)*s++;
        h *= 1099511628211ull;
    }
    return h;
}

static void read_self_comm(char comm[24])
{
    memset(comm, 0, 24);
    long fd = raw_syscall(__NR_openat, -100, (long)"/proc/self/comm", 0x80000, 0, 0, 0);
    if (fd >= 0) {
        long nr = raw_syscall(__NR_read, fd, (long)comm, 23, 0, 0, 0);
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        if (nr > 0) {
            comm[nr] = '\0';
            while (nr > 0 && (comm[nr - 1] == '\n' || comm[nr - 1] == '\r'))
                comm[--nr] = '\0';
        }
    }
    if (!comm[0]) {
        comm[0] = '?';
        comm[1] = '\0';
    }
}

static void log_line_to_file(const char *file_path, const char *tag, const char *path,
                             uint64_t a, uint64_t b)
{
    if (!file_path || !file_path[0])
        return;
    long pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    char comm[24];
    read_self_comm(comm);
    char out[512];
    size_t pos = 0;
    pos = app_str(out, sizeof(out), pos, tag ? tag : "EVENT");
    pos = app_str(out, sizeof(out), pos, "\t");
    pos = app_dec(out, sizeof(out), pos, pid);
    pos = app_str(out, sizeof(out), pos, "\t");
    pos = app_str(out, sizeof(out), pos, comm);
    pos = app_str(out, sizeof(out), pos, "\t");
    pos = app_str(out, sizeof(out), pos, path ? path : "");
    pos = app_str(out, sizeof(out), pos, "\t");
    pos = app_hex(out, sizeof(out), pos, a);
    pos = app_str(out, sizeof(out), pos, "\t");
    pos = app_hex(out, sizeof(out), pos, b);
    pos = app_str(out, sizeof(out), pos, "\n");
    long lfd = raw_syscall(__NR_openat, -100, (long)file_path,
                           0x80441 /* O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC */, 0666, 0, 0);
    if (lfd >= 0) {
        long sz = raw_syscall(__NR_lseek, lfd, 0, 2 /* SEEK_END */, 0, 0, 0);
        if (sz >= 0 && sz < 524288)
            raw_syscall(__NR_write, lfd, (long)out, (long)pos, 0, 0, 0);
        raw_syscall(__NR_close, lfd, 0, 0, 0, 0, 0);
    }
}

void hybrid_exec_log_deny(const char *guest_path, uint64_t off, uint64_t len)
{
    if (!g_payload_config.exec_deny_log[0])
        return;
    long pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    uint64_t h = fnv1a_cstr(guest_path ? guest_path : "<anon>");
    spin_lock(&g_deny_lock);
    for (int i = 0; i < HYBRID_MAX_DENY_SEEN; i++) {
        if (g_deny_seen[i].pid == pid && g_deny_seen[i].hash == h) {
            spin_unlock(&g_deny_lock);
            return;
        }
    }
    uint32_t slot = g_deny_next++ % HYBRID_MAX_DENY_SEEN;
    g_deny_seen[slot].pid = pid;
    g_deny_seen[slot].hash = h;
    spin_unlock(&g_deny_lock);
    log_line_to_file(g_payload_config.exec_deny_log, "DENY",
                     guest_path ? guest_path : "<anon>", off, len);
}

void hybrid_exec_log_event(const char *tag, const char *path, uint64_t a, uint64_t b)
{
    if (g_payload_config.exec_deny_log[0])
        log_line_to_file(g_payload_config.exec_deny_log, tag, path, a, b);
}

static void host_api_log_event(const char *tag, const char *path, uint64_t a, uint64_t b)
{
    if (g_payload_config.exec_deny_log[0])
        log_line_to_file(g_payload_config.exec_deny_log, tag, path, a, b);
}

static inline void arena_bm_set_range(uint32_t first, uint32_t count)
{
    uint32_t end = first + count;
    uint32_t p = first;
    while (p < end) {
        uint32_t w = p >> 6;
        uint32_t b = p & 63u;
        uint32_t rem = end - p;
        uint32_t take = 64u - b;
        if (take > rem) take = rem;
        uint64_t mask = (take == 64u) ? ~0ull : (((1ull << take) - 1ull) << b);
        uint64_t newly = mask & ~g_arena_page_bm[w];
        g_arena_page_bm[w] |= mask;
        g_arena_used_pages += (uint32_t)__builtin_popcountll(newly);
        if (g_arena_page_bm[w] == ~0ull)
            g_arena_full_sum[w >> 6] |= (1ull << (w & 63u));
        p += take;
    }
}

static inline void arena_bm_clear_range(uint32_t first, uint32_t count)
{
    uint32_t end = first + count;
    uint32_t p = first;
    while (p < end) {
        uint32_t w = p >> 6;
        uint32_t b = p & 63u;
        uint32_t rem = end - p;
        uint32_t take = 64u - b;
        if (take > rem) take = rem;
        uint64_t mask = (take == 64u) ? ~0ull : (((1ull << take) - 1ull) << b);
        uint64_t freed = mask & g_arena_page_bm[w];
        g_arena_page_bm[w] &= ~mask;
        uint32_t fc = (uint32_t)__builtin_popcountll(freed);
        g_arena_used_pages = (g_arena_used_pages >= fc) ? (g_arena_used_pages - fc) : 0u;
        if (g_arena_page_bm[w] != ~0ull)
            g_arena_full_sum[w >> 6] &= ~(1ull << (w & 63u));
        p += take;
    }
}

static uint32_t arena_bm_alloc_pages(uint32_t n_pages)
{
    if (!n_pages || n_pages > g_arena_total_pages)
        return 0u;
    uint32_t total = g_arena_total_pages;
    uint32_t start = g_arena_cursor;
    if (start < HYBRID_ARENA_CTRL_PAGES || start >= total)
        start = HYBRID_ARENA_CTRL_PAGES;

    for (int pass = 0; pass < 2; pass++) {
        uint32_t p = (pass == 0) ? start : HYBRID_ARENA_CTRL_PAGES;
        uint32_t limit = (pass == 0) ? total : start;
        uint32_t run_start = 0u;
        uint32_t run_len = 0u;
        while (p < limit) {
            uint32_t w = p >> 6;
            uint32_t b = p & 63u;
            /* Fast skip completely full 64-word (16 MiB) summary chunks when aligned */
            if (b == 0 && (w & 63u) == 0 && run_len == 0 &&
                g_arena_full_sum[w >> 6] == ~0ull) {
                p += 4096u;
                continue;
            }
            uint64_t word = g_arena_page_bm[w];
            if (b == 0 && word == ~0ull) {
                run_len = 0u;
                p += 64u;
                continue;
            }
            if (b == 0 && word == 0ull) {
                if (run_len == 0u) run_start = p;
                uint32_t add = 64u;
                if (p + add > limit) add = limit - p;
                run_len += add;
                if (run_len >= n_pages) {
                    arena_bm_set_range(run_start, n_pages);
                    g_arena_cursor = run_start + n_pages;
                    return run_start;
                }
                p += add;
                continue;
            }
            /* Bit-level scan within partially occupied 64-page word */
            uint64_t shifted = word >> b;
            uint32_t avail = 64u - b;
            if (p + avail > limit) avail = limit - p;
            if (shifted & 1ull) {
                /* Occupied bit: skip contiguous 1s */
                uint64_t inv = ~shifted;
                uint32_t ones = inv ? (uint32_t)__builtin_ctzll(inv) : avail;
                if (ones > avail) ones = avail;
                run_len = 0u;
                p += ones;
            } else {
                /* Free bit: count contiguous 0s */
                uint32_t zeros = shifted ? (uint32_t)__builtin_ctzll(shifted) : avail;
                if (zeros > avail) zeros = avail;
                if (run_len == 0u) run_start = p;
                run_len += zeros;
                if (run_len >= n_pages) {
                    arena_bm_set_range(run_start, n_pages);
                    g_arena_cursor = run_start + n_pages;
                    return run_start;
                }
                p += zeros;
            }
        }
    }
    return 0u;
}

static uint32_t arena_bm_try_alloc_at(uint32_t first, uint32_t n_pages)
{
    if (!n_pages || first < HYBRID_ARENA_CTRL_PAGES ||
        first > g_arena_total_pages || n_pages > g_arena_total_pages - first)
        return 0u;
    uint32_t p = first;
    uint32_t end = first + n_pages;
    while (p < end) {
        uint32_t w = p >> 6;
        uint32_t b = p & 63u;
        uint32_t rem = end - p;
        uint32_t take = 64u - b;
        if (take > rem) take = rem;
        uint64_t mask = (take == 64u) ? ~0ull : (((1ull << take) - 1ull) << b);
        if (g_arena_page_bm[w] & mask)
            return 0u;
        p += take;
    }
    arena_bm_set_range(first, n_pages);
    if (end > g_arena_cursor && end < g_arena_total_pages)
        g_arena_cursor = end;
    return first;
}

static uintptr_t arena_reserve_aligned(int mfd, size_t sz, uintptr_t preferred)
{
    static const uintptr_t k_cands[] = {
        0x0000000100000000ull,
        0x0000000200000000ull,
        0x0000000300000000ull,
        0x0000000400000000ull,
        0x0000001000000000ull,
        0x0000002000000000ull,
    };
    const size_t align_4g = 0x100000000ull;

    if (preferred && (preferred & (align_4g - 1ull)) == 0) {
        long r = raw_syscall(__NR_mmap, (long)preferred, (long)sz, PROT_NONE_,
                             MAP_SHARED_ | MAP_FIXED_NOREPLACE_, mfd, 0);
        if ((unsigned long)r == (unsigned long)preferred)
            return preferred;
        if (r > 0 && (unsigned long)r < (unsigned long)-4095)
            raw_syscall(__NR_munmap, r, (long)sz, 0, 0, 0, 0);
    }
    for (size_t i = 0; i < sizeof(k_cands) / sizeof(k_cands[0]); i++) {
        uintptr_t cand = k_cands[i];
        long r = raw_syscall(__NR_mmap, (long)cand, (long)sz, PROT_NONE_,
                             MAP_SHARED_ | MAP_FIXED_NOREPLACE_, mfd, 0);
        if ((unsigned long)r == (unsigned long)cand)
            return cand;
        if (r > 0 && (unsigned long)r < (unsigned long)-4095)
            raw_syscall(__NR_munmap, r, (long)sz, 0, 0, 0, 0);
    }
    /* Portable fallback when MAP_FIXED_NOREPLACE is unavailable: reserve 2*4GiB,
     * carve a naturally 4 GiB-aligned slice, and trim head/tail. */
    size_t span = sz + align_4g;
    long raw = raw_syscall(__NR_mmap, 0, (long)span, PROT_NONE_,
                           MAP_PRIVATE_ | MAP_ANON_, -1, 0);
    if (raw <= 0 || (unsigned long)raw >= (unsigned long)-4095)
        return 0;
    uintptr_t raw_u = (uintptr_t)raw;
    uintptr_t aligned = (raw_u + align_4g - 1ull) & ~(align_4g - 1ull);
    long r = raw_syscall(__NR_mmap, (long)aligned, (long)sz, PROT_NONE_,
                         MAP_SHARED_ | MAP_FIXED_, mfd, 0);
    if ((unsigned long)r != (unsigned long)aligned) {
        raw_syscall(__NR_munmap, raw, (long)span, 0, 0, 0, 0);
        return 0;
    }
    if (aligned > raw_u)
        raw_syscall(__NR_munmap, (long)raw_u, (long)(aligned - raw_u), 0, 0, 0, 0);
    uintptr_t tail = aligned + sz;
    uintptr_t raw_end = raw_u + span;
    if (raw_end > tail)
        raw_syscall(__NR_munmap, (long)tail, (long)(raw_end - tail), 0, 0, 0, 0);
    return aligned;
}

static int arena_init_managed_locked(void)
{
    if (g_arena_managed && g_arena_fd >= 0)
        return 1;
    if (g_arena_fork_disabled || g_payload_config.hybrid_arena_gb == 0)
        return 0;
    if (g_arena_fd >= 0)
        return 0; /* legacy arena already created for this process */
    uint32_t gb = g_payload_config.hybrid_arena_gb;
    if (gb > 4u) gb = 4u;
    size_t sz = (size_t)gb << 30;
    long mfd = raw_syscall(__NR_memfd_create, (long)"svbox-arena", MFD_CLOEXEC_, 0, 0, 0, 0);
    if (mfd < 0)
        return 0;
    if (raw_syscall(__NR_ftruncate, mfd, (long)sz, 0, 0, 0, 0) != 0) {
        raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
        return 0;
    }
    uintptr_t base = arena_reserve_aligned((int)mfd, sz,
                                           (uintptr_t)g_payload_config.hybrid_arena_base);
    if (!base) {
        raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
        return 0;
    }
    /* Make reserved [0, 4 MiB - 4 KiB) control window read-write for bridge/IPC
     * headers, keeping the final 4 KiB page PROT_NONE as a VMA-merge guard so
     * kernel never merges the hidden control region with user allocations. */
    if (raw_syscall(__NR_mprotect, (long)base, (long)(HYBRID_ARENA_CTRL_BYTES - 4096ul),
                    PROT_READ_ | PROT_WRITE_, 0, 0, 0) != 0) {
        raw_syscall(__NR_munmap, (long)base, (long)sz, 0, 0, 0, 0);
        raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
        return 0;
    }
    if (!g_arena_page_bm) {
        size_t bm_bytes = (size_t)HYBRID_ARENA_BM_WORDS * sizeof(uint64_t);
        long bm_addr = svbox_internal_mmap(bm_bytes, PROT_READ_ | PROT_WRITE_,
                                           MAP_PRIVATE_ | MAP_ANON_, -1, 0);
        if (bm_addr < 0 && bm_addr >= -4095) {
            raw_syscall(__NR_munmap, (long)base, (long)sz, 0, 0, 0, 0);
            raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
            return 0;
        }
        g_arena_page_bm = (uint64_t *)(uintptr_t)bm_addr;
        hook_note_internal((uintptr_t)bm_addr, bm_bytes);
    } else {
        memset(g_arena_page_bm, 0, (size_t)HYBRID_ARENA_BM_WORDS * sizeof(uint64_t));
    }
    memset(g_arena_full_sum, 0, sizeof(g_arena_full_sum));
    g_arena_total_pages = (uint32_t)(sz >> 12);
    g_arena_used_pages = 0u;
    arena_bm_set_range(0u, HYBRID_ARENA_CTRL_PAGES);
    g_arena_cursor = HYBRID_ARENA_CTRL_PAGES;
    g_arena_fd = (int)mfd;
    g_arena_base = base;
    g_arena_size = sz;
    __atomic_store_n(&g_arena_managed, 1, __ATOMIC_RELEASE);
    return 1;
}

void hybrid_arena_on_uid_change(uint32_t eff_uid)
{
    if (g_payload_config.hybrid_arena_gb == 0 || g_arena_fork_disabled)
        return;
    if (eff_uid < g_payload_config.hybrid_arena_min_uid)
        return;
    if (__atomic_load_n(&g_arena_managed, __ATOMIC_ACQUIRE))
        return;
    spin_lock(&g_arena_lock);
    int created = (!g_arena_managed) ? arena_init_managed_locked() : 0;
    uintptr_t base = g_arena_base;
    size_t sz = g_arena_size;
    spin_unlock(&g_arena_lock);
    if (created)
        hybrid_exec_log_event("ARENA_INIT", "managed_low_va", (uint64_t)base, (uint64_t)sz);
}

int hybrid_arena_is_active(void)
{
    if (__atomic_load_n(&g_arena_managed, __ATOMIC_ACQUIRE))
        return 1;
    if (g_payload_config.hybrid_arena_gb == 0 || g_arena_fork_disabled)
        return 0;
    if (g_payload_config.hybrid_arena_min_uid > 0 &&
        fake_ids_effective(0) < g_payload_config.hybrid_arena_min_uid)
        return 0;
    if (__atomic_load_n(&g_arena_fd, __ATOMIC_RELAXED) < 0) {
        spin_lock(&g_arena_lock);
        int created = (!g_arena_managed) ? arena_init_managed_locked() : 0;
        uintptr_t base = g_arena_base;
        size_t sz = g_arena_size;
        spin_unlock(&g_arena_lock);
        if (created)
            hybrid_exec_log_event("ARENA_INIT", "managed_low_va", (uint64_t)base, (uint64_t)sz);
        return __atomic_load_n(&g_arena_managed, __ATOMIC_ACQUIRE);
    }
    return 0;
}

int hybrid_arena_contains(uintptr_t addr, size_t len)
{
    if (!__atomic_load_n(&g_arena_managed, __ATOMIC_ACQUIRE) || !len)
        return 0;
    uintptr_t base = g_arena_base;
    uintptr_t hi = base + g_arena_size;
    uintptr_t end = addr + len;
    if (end < addr)
        return 0;
    return addr >= base + HYBRID_ARENA_CTRL_BYTES && end <= hi;
}

int hybrid_arena_has_allocated(uintptr_t addr, size_t len)
{
    if (!__atomic_load_n(&g_arena_managed, __ATOMIC_ACQUIRE) || !len)
        return 0;
    uintptr_t base = g_arena_base;
    uintptr_t lo_bound = base + HYBRID_ARENA_CTRL_BYTES;
    uintptr_t hi_bound = base + g_arena_size;
    uintptr_t end = addr + len;
    if (end <= addr || end <= lo_bound || addr >= hi_bound)
        return 0;
    uintptr_t ov_lo = addr > lo_bound ? addr : lo_bound;
    uintptr_t ov_hi = end < hi_bound ? end : hi_bound;
    uint32_t p = (uint32_t)((ov_lo - base) >> 12);
    uint32_t pend = (uint32_t)((ov_hi - base + 4095ul) >> 12);
    if (pend > g_arena_total_pages) pend = g_arena_total_pages;
    spin_lock(&g_arena_lock);
    int any = 0;
    while (p < pend) {
        uint32_t w = p >> 6;
        uint32_t b = p & 63u;
        uint32_t rem = pend - p;
        uint32_t take = 64u - b;
        if (take > rem) take = rem;
        uint64_t mask = (take == 64u) ? ~0ull : (((1ull << take) - 1ull) << b);
        if (g_arena_page_bm[w] & mask) {
            any = 1;
            break;
        }
        p += take;
    }
    spin_unlock(&g_arena_lock);
    return any;
}

static void arena_punch_hole_locked(uint64_t off, size_t len)
{
    if (g_arena_fd < 0 || !len)
        return;
    raw_syscall(__NR_fallocate, g_arena_fd,
                FALLOC_FL_PUNCH_HOLE_ | FALLOC_FL_KEEP_SIZE_,
                (long)off, (long)len, 0, 0);
}

long hybrid_arena_mmap_anon(uintptr_t hint, size_t len, int prot, int flags)
{
    if (!len || !hybrid_arena_is_active())
        return -ENOSYS;
    if (prot & PROT_EXEC_)
        return -ENOSYS;
    if ((flags & MAP_SHARED_) && !(flags & MAP_FIXED_))
        return -ENOSYS;
    size_t alen = (len + 4095ul) & ~4095ul;
    if (!alen || alen > HYBRID_ARENA_MAX_ALLOC)
        return -ENOSYS;

    /* Case 1: MAP_FIXED anonymous mapping targeting inside managed arena */
    if (flags & MAP_FIXED_) {
        uintptr_t base = g_arena_base;
        uintptr_t end = hint + alen;
        if ((hint & 4095ul) != 0 || end < hint ||
            hint < base + HYBRID_ARENA_CTRL_BYTES || end > base + g_arena_size)
            return -ENOSYS;
        uint32_t first = (uint32_t)((hint - base) >> 12);
        uint32_t npages = (uint32_t)(alen >> 12);
        spin_lock(&g_arena_lock);
        if (!g_arena_managed || g_arena_fd < 0) {
            spin_unlock(&g_arena_lock);
            return -ENOSYS;
        }
        uint64_t off = (uint64_t)(hint - base);
        /* Punch hole first to guarantee MAP_ANON fresh zero-filled pages. */
        arena_punch_hole_locked(off, alen);
        long r = raw_syscall(__NR_mmap, (long)hint, (long)alen, prot,
                             MAP_SHARED_ | MAP_FIXED_, g_arena_fd, (long)off);
        if ((unsigned long)r == (unsigned long)hint)
            arena_bm_set_range(first, npages);
        spin_unlock(&g_arena_lock);
        return r;
    }

    /* Case 2: Non-fixed private anonymous mapping -> allocate inside 4 GiB arena.
     * - Leave PROT_NONE|MAP_NORESERVE virtual-only guard/stack reservations to the kernel
     *   so guard pages never merge with unallocated arena holes and self-unmapping thread
     *   teardowns stay decoupled from shared arena munmap/PUNCH_HOLE locking.
     * - Preserve explicit low-32-bit (< 4 GiB) hints (e.g. compressed-pointer heaps
     *   that explicitly reject addresses >= 4 GiB).
     * - For all other non-fixed hints (hint == 0 or hint >= 4 GiB, e.g. Boehm GC /
     *   contiguous heap allocators passing hint = prev_end), POSIX treats hint as
     *   advisory: try allocating right at hint if inside arena & free, otherwise
     *   allocate anywhere free inside the 4 GiB arena! */
    /* Leave small PROT_NONE|MAP_NORESERVE (< 4 MiB, e.g. Bionic 1 MiB thread stacks
     * & guard pages) to the kernel so self-unmapping thread teardowns stay decoupled
     * from shared arena locking, while allowing large virtual heap arenas
     * (4 MiB..256 MiB, e.g. Unity / IL2CPP Boehm GC reservations) into the 4 GiB Arena! */
    if (prot == 0 && (flags & 0x4000 /* MAP_NORESERVE */) &&
        (alen < (4ul * 1024ul * 1024ul) || alen > (256ul * 1024ul * 1024ul)))
        return -ENOSYS;
    if (flags & MAP_FIXED_NOREPLACE_)
        return -ENOSYS;
    if (hint != 0 && hint < 0x100000000ull)
        return -ENOSYS;
    uint32_t npages = (uint32_t)(alen >> 12);
    spin_lock(&g_arena_lock);
    if (!g_arena_managed || g_arena_fd < 0) {
        spin_unlock(&g_arena_lock);
        return -ENOSYS;
    }
    uint32_t first = 0u;
    if (hint != 0) {
        uintptr_t h = hint & ~4095ul;
        if (h >= g_arena_base + HYBRID_ARENA_CTRL_BYTES && h < g_arena_base + g_arena_size) {
            first = arena_bm_try_alloc_at((uint32_t)((h - g_arena_base) >> 12), npages);
        }
    }
    if (!first)
        first = arena_bm_alloc_pages(npages);
    if (!first) {
        spin_unlock(&g_arena_lock);
        return -ENOSYS; /* arena full -> fall back gracefully to kernel mmap */
    }
    uint64_t off = (uint64_t)first << 12;
    uintptr_t dst = g_arena_base + (uintptr_t)off;
    long r = raw_syscall(__NR_mmap, (long)dst, (long)alen, prot,
                         MAP_SHARED_ | MAP_FIXED_, g_arena_fd, (long)off);
    if ((unsigned long)r != (unsigned long)dst) {
        arena_bm_clear_range(first, npages);
        spin_unlock(&g_arena_lock);
        return -ENOSYS;
    }
    spin_unlock(&g_arena_lock);
    return (long)dst;
}

static int arena_pread_fill(int fd, void *dst, size_t len, uint64_t file_off)
{
    uint8_t *p = (uint8_t *)dst;
    size_t done = 0;
    while (done < len) {
        long r = raw_syscall(__NR_pread64, fd, (long)(p + done), (long)(len - done),
                             (long)(file_off + done), 0, 0);
        if (r == -EINTR) continue;
        if (r == 0) break; /* EOF: remaining tail stays zeroed */
        if (r < 0) return -1;
        done += (size_t)r;
    }
    return 0;
}

long hybrid_arena_mmap_file(uintptr_t hint, size_t len, int prot, int flags,
                            int fd, uint64_t file_off)
{
    if (!len || fd < 0 || !hybrid_arena_is_active())
        return -ENOSYS;
    if (prot & PROT_EXEC_)
        return -ENOSYS;
    if ((file_off & 4095ull) != 0)
        return -ENOSYS;
    size_t alen = (len + 4095ul) & ~4095ul;
    if (!alen || alen > HYBRID_ARENA_MAX_ALLOC)
        return -ENOSYS;
    /* Only stage regular files into the shared arena; device/pipe/special fds
     * must pass through directly to the host kernel. */
    unsigned char st_buf[128];
    if (raw_syscall(__NR_fstat, fd, (long)st_buf, 0, 0, 0, 0) != 0)
        return -ENOSYS;
    uint32_t st_mode = 0;
    memcpy(&st_mode, st_buf + 16, sizeof(st_mode)); /* aarch64 struct stat st_mode offset = 16 */
    if ((st_mode & 0170000u) != 0100000u /* S_IFREG */)
        return -ENOSYS;

    if (flags & MAP_FIXED_) {
        uintptr_t base = g_arena_base;
        uintptr_t end = hint + alen;
        if ((hint & 4095ul) != 0 || end < hint ||
            hint < base + HYBRID_ARENA_CTRL_BYTES || end > base + g_arena_size)
            return -ENOSYS;
        uint32_t first = (uint32_t)((hint - base) >> 12);
        uint32_t npages = (uint32_t)(alen >> 12);
        uint64_t off = (uint64_t)(hint - base);
        spin_lock(&g_arena_lock);
        if (!g_arena_managed || g_arena_fd < 0) {
            spin_unlock(&g_arena_lock);
            return -ENOSYS;
        }
        arena_punch_hole_locked(off, alen);
        long r = raw_syscall(__NR_mmap, (long)hint, (long)alen,
                             PROT_READ_ | PROT_WRITE_, MAP_SHARED_ | MAP_FIXED_,
                             g_arena_fd, (long)off);
        if ((unsigned long)r == (unsigned long)hint)
            arena_bm_set_range(first, npages);
        spin_unlock(&g_arena_lock);
        if ((unsigned long)r != (unsigned long)hint)
            return -ENOSYS;
        if (arena_pread_fill(fd, (void *)hint, alen, file_off) < 0)
            return -EIO;
        if (prot != (PROT_READ_ | PROT_WRITE_))
            raw_syscall(__NR_mprotect, (long)hint, (long)alen, prot, 0, 0, 0);
        return (long)hint;
    }

    if (flags & MAP_FIXED_NOREPLACE_)
        return -ENOSYS;
    if (hint != 0 && hint < 0x100000000ull)
        return -ENOSYS;
    uint32_t npages = (uint32_t)(alen >> 12);
    spin_lock(&g_arena_lock);
    if (!g_arena_managed || g_arena_fd < 0) {
        spin_unlock(&g_arena_lock);
        return -ENOSYS;
    }
    uint32_t first = 0u;
    if (hint != 0) {
        uintptr_t h = hint & ~4095ul;
        if (h >= g_arena_base + HYBRID_ARENA_CTRL_BYTES && h < g_arena_base + g_arena_size) {
            first = arena_bm_try_alloc_at((uint32_t)((h - g_arena_base) >> 12), npages);
        }
    }
    if (!first)
        first = arena_bm_alloc_pages(npages);
    if (!first) {
        spin_unlock(&g_arena_lock);
        return -ENOSYS;
    }
    uint64_t off = (uint64_t)first << 12;
    uintptr_t dst = g_arena_base + (uintptr_t)off;
    long r = raw_syscall(__NR_mmap, (long)dst, (long)alen,
                         PROT_READ_ | PROT_WRITE_, MAP_SHARED_ | MAP_FIXED_,
                         g_arena_fd, (long)off);
    if ((unsigned long)r != (unsigned long)dst) {
        arena_bm_clear_range(first, npages);
        spin_unlock(&g_arena_lock);
        return -ENOSYS;
    }
    spin_unlock(&g_arena_lock);
    if (arena_pread_fill(fd, (void *)dst, alen, file_off) < 0) {
        long dummy = 0;
        hybrid_arena_munmap(dst, alen, &dummy);
        return -EIO;
    }
    if (prot != (PROT_READ_ | PROT_WRITE_))
        raw_syscall(__NR_mprotect, (long)dst, (long)alen, prot, 0, 0, 0);
    return (long)dst;
}

int hybrid_arena_munmap(uintptr_t addr, size_t len, long *rc_out)
{
    if (!__atomic_load_n(&g_arena_managed, __ATOMIC_ACQUIRE) || !len || (addr & 4095ul) != 0)
        return 0;
    size_t alen = (len + 4095ul) & ~4095ul;
    uintptr_t end = addr + alen;
    if (end <= addr)
        return 0;
    uintptr_t lo_bound = g_arena_base + HYBRID_ARENA_CTRL_BYTES;
    uintptr_t hi_bound = g_arena_base + g_arena_size;
    if (end <= lo_bound || addr >= hi_bound)
        return 0;

    uintptr_t ov_lo = addr > lo_bound ? addr : lo_bound;
    uintptr_t ov_hi = end < hi_bound ? end : hi_bound;
    size_t ov_len = (size_t)(ov_hi - ov_lo);

    long rc = 0;
    if (addr < ov_lo) {
        long r = raw_syscall(__NR_munmap, (long)addr, (long)(ov_lo - addr), 0, 0, 0, 0);
        if (r < 0 && rc == 0) rc = r;
    }
    if (end > ov_hi) {
        long r = raw_syscall(__NR_munmap, (long)ov_hi, (long)(end - ov_hi), 0, 0, 0, 0);
        if (r < 0 && rc == 0) rc = r;
    }

    spin_lock(&g_arena_lock);
    if (g_arena_managed && g_arena_fd >= 0) {
        uint64_t off = (uint64_t)(ov_lo - g_arena_base);
        /* Keep the 4 GiB VA reservation intact with PROT_NONE and punch hole
         * so 100% of backing physical RAM is returned to the kernel. */
        raw_syscall(__NR_mmap, (long)ov_lo, (long)ov_len, PROT_NONE_,
                    MAP_SHARED_ | MAP_FIXED_, g_arena_fd, (long)off);
        arena_punch_hole_locked(off, ov_len);
        uint32_t first = (uint32_t)(off >> 12);
        uint32_t npages = (uint32_t)(ov_len >> 12);
        arena_bm_clear_range(first, npages);
        if (first < g_arena_cursor)
            g_arena_cursor = first;
    }
    spin_unlock(&g_arena_lock);

    if (rc_out) *rc_out = rc;
    return 1;
}

int hybrid_arena_madvise(uintptr_t addr, size_t len, int advice, long *rc_out)
{
    if (!__atomic_load_n(&g_arena_managed, __ATOMIC_ACQUIRE) || !len || (addr & 4095ul) != 0)
        return 0;
    if (advice != 4 /* MADV_DONTNEED */ &&
        advice != 8 /* MADV_FREE */ &&
        advice != 24 /* MADV_DONTNEED_LOCKED */)
        return 0;
    size_t alen = (len + 4095ul) & ~4095ul;
    uintptr_t end = addr + alen;
    if (end <= addr)
        return 0;
    uintptr_t lo_bound = g_arena_base + HYBRID_ARENA_CTRL_BYTES;
    uintptr_t hi_bound = g_arena_base + g_arena_size;
    if (end <= lo_bound || addr >= hi_bound)
        return 0;

    uintptr_t ov_lo = addr > lo_bound ? addr : lo_bound;
    uintptr_t ov_hi = end < hi_bound ? end : hi_bound;

    /* Preserve file-backed private copies and registered unsigned code ranges:
     * only punch holes on genuinely anonymous non-exec sub-ranges so
     * MADV_DONTNEED never wipes read-only or dirty file pages to zeroes. */
    uintptr_t cur = ov_lo;
    while (cur < ov_hi) {
        uintptr_t v_lo = 0, v_hi = 0;
        uintptr_t e_lo = 0, e_hi = 0;
        int has_v = vma_track_next_overlap(cur, ov_hi, &v_lo, &v_hi);
        int has_e = hybrid_exec_next_overlap(cur, ov_hi, &e_lo, &e_hi);
        uintptr_t skip_lo = ov_hi, skip_hi = ov_hi;
        if (has_v) {
            if (v_lo < cur) v_lo = cur;
            if (v_hi > ov_hi) v_hi = ov_hi;
            skip_lo = v_lo;
            skip_hi = v_hi;
        }
        if (has_e) {
            if (e_lo < cur) e_lo = cur;
            if (e_hi > ov_hi) e_hi = ov_hi;
            if (!has_v || e_lo < skip_lo || (e_lo == skip_lo && e_hi > skip_hi)) {
                skip_lo = e_lo;
                skip_hi = e_hi;
            }
        }
        if (skip_lo > cur) {
            spin_lock(&g_arena_lock);
            if (g_arena_managed && g_arena_fd >= 0) {
                arena_punch_hole_locked((uint64_t)(cur - g_arena_base),
                                        (size_t)(skip_lo - cur));
            }
            spin_unlock(&g_arena_lock);
        }
        if (skip_hi <= cur)
            break;
        cur = skip_hi;
    }

    if (addr >= lo_bound && end <= hi_bound) {
        if (rc_out) *rc_out = 0;
        return 1;
    }
    return 0; /* let caller handle non-arena portions */
}

static uintptr_t arena_parse_hex(const char **pp, const char *end)
{
    uintptr_t v = 0;
    const char *p = *pp;
    while (p < end) {
        char c = *p;
        if (c >= '0' && c <= '9') v = (v << 4) | (uintptr_t)(c - '0');
        else if (c >= 'a' && c <= 'f') v = (v << 4) | (uintptr_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (v << 4) | (uintptr_t)(c - 'A' + 10);
        else break;
        p++;
    }
    *pp = p;
    return v;
}

void hybrid_arena_clone_finish(unsigned long flags, long result)
{
    /* Only act in the child of a non-CLONE_VM fork() when parent owned a shared arena. */
    if (result != 0 || (flags & CLONE_VM_))
        return;
    /* Clear potentially parent-held locks in child address space. */
    memset(&g_arena_lock, 0, sizeof(g_arena_lock));
    memset(&g_range_lock, 0, sizeof(g_range_lock));
    memset(&g_bridge_lock, 0, sizeof(g_bridge_lock));
    memset(&g_deny_lock, 0, sizeof(g_deny_lock));
    if (g_arena_fd < 0)
        return;

    int old_fd = g_arena_fd;
    uintptr_t base = g_arena_base;
    size_t sz = g_arena_size;
    int was_managed = g_arena_managed;

    g_arena_fd = -1;
    g_arena_base = 0;
    g_arena_size = 0;
    g_arena_total_pages = 0;
    __atomic_store_n(&g_arena_managed, 0, __ATOMIC_RELEASE);
    g_arena_fork_disabled = 1;

    if (!was_managed || !base || !sz) {
        raw_syscall(__NR_close, old_fd, 0, 0, 0, 0, 0);
        return;
    }

    /* Snapshot every readable shared VMA in [base + CTRL, base + sz) into
     * private anonymous memory so parent and child are 100% isolated.
     * Stream in 64-VMA passes so processes with thousands of VMAs never truncate. */
    uintptr_t lo_bound = base + HYBRID_ARENA_CTRL_BYTES;
    uintptr_t hi_bound = base + sz;
    const size_t k_chunk = 2ul * 1024ul * 1024ul;
    long bounce = raw_syscall(__NR_mmap, 0, (long)k_chunk,
                              PROT_READ_ | PROT_WRITE_, MAP_PRIVATE_ | MAP_ANON_, -1, 0);

    /* Detach reserved control area [base, base + CTRL) in child. */
    raw_syscall(__NR_munmap, (long)base, (long)HYBRID_ARENA_CTRL_BYTES, 0, 0, 0, 0);

    for (int pass = 0; pass < 256; pass++) {
        struct {
            uintptr_t lo;
            uintptr_t hi;
            int prot;
        } vmas[64];
        uint32_t vcnt = 0;

        long mfd = raw_syscall(__NR_openat, -100, (long)"/proc/self/maps",
                               0x80000 /* O_RDONLY|O_CLOEXEC */, 0, 0, 0);
        if (mfd < 0)
            break;
        char buf[4096];
        char line[256];
        size_t lpos = 0;
        for (;;) {
            long nr = raw_syscall(__NR_read, mfd, (long)buf, sizeof(buf), 0, 0, 0);
            if (nr <= 0) break;
            for (long i = 0; i < nr && vcnt < 64u; i++) {
                if (buf[i] == '\n') {
                    const char *p = line;
                    const char *lend = line + lpos;
                    uintptr_t vlo = arena_parse_hex(&p, lend);
                    if (p < lend && *p == '-') {
                        p++;
                        uintptr_t vhi = arena_parse_hex(&p, lend);
                        while (p < lend && *p == ' ') p++;
                        if (p + 4 <= lend && vhi > vlo && vlo >= lo_bound && vhi <= hi_bound &&
                            p[3] == 's') {
                            int prot = 0;
                            if (p[0] == 'r') prot |= PROT_READ_;
                            if (p[1] == 'w') prot |= PROT_WRITE_;
                            if (p[2] == 'x') prot |= PROT_EXEC_;
                            vmas[vcnt].lo = vlo;
                            vmas[vcnt].hi = vhi;
                            vmas[vcnt].prot = prot;
                            vcnt++;
                        }
                    }
                    lpos = 0;
                } else if (lpos + 1 < sizeof(line)) {
                    line[lpos++] = buf[i];
                }
            }
            if (vcnt >= 64u)
                break;
        }
        raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
        if (vcnt == 0)
            break;

        for (uint32_t i = 0; i < vcnt; i++) {
            uintptr_t vlo = vmas[i].lo;
            uintptr_t vhi = vmas[i].hi;
            int prot = vmas[i].prot;
            if (!(prot & PROT_READ_)) {
                raw_syscall(__NR_munmap, (long)vlo, (long)(vhi - vlo), 0, 0, 0, 0);
                continue;
            }
            if (bounce <= 0 || (unsigned long)bounce >= (unsigned long)-4095)
                continue;
            for (uintptr_t cur = vlo; cur < vhi; cur += k_chunk) {
                size_t step = (size_t)(vhi - cur);
                if (step > k_chunk) step = k_chunk;
                memcpy((void *)bounce, (const void *)cur, step);
                long mr = raw_syscall(__NR_mmap, (long)cur, (long)step,
                                      PROT_READ_ | PROT_WRITE_,
                                      MAP_PRIVATE_ | MAP_ANON_ | MAP_FIXED_, -1, 0);
                if ((unsigned long)mr == (unsigned long)cur) {
                    memcpy((void *)cur, (const void *)bounce, step);
                    if (prot != (PROT_READ_ | PROT_WRITE_))
                        raw_syscall(__NR_mprotect, (long)cur, (long)step, prot, 0, 0, 0);
                }
            }
        }
    }
    if (bounce > 0 && (unsigned long)bounce < (unsigned long)-4095)
        raw_syscall(__NR_munmap, bounce, (long)k_chunk, 0, 0, 0, 0);
    raw_syscall(__NR_close, old_fd, 0, 0, 0, 0, 0);
}

static int host_api_get_arena(int *memfd_out, uintptr_t *base_out, size_t *size_out)
{
    if (memfd_out) *memfd_out = -1;
    if (base_out) *base_out = 0;
    if (size_out) *size_out = 0;
    spin_lock(&g_arena_lock);
    if (g_arena_fd < 0) {
        int managed_ok = 0;
        if (g_payload_config.hybrid_arena_gb > 0 && !g_arena_fork_disabled &&
            fake_ids_effective(0) >= g_payload_config.hybrid_arena_min_uid) {
            managed_ok = arena_init_managed_locked();
        }
        if (!managed_ok) {
            long mfd = raw_syscall(__NR_memfd_create, (long)"svbox-arena", MFD_CLOEXEC_, 0, 0, 0, 0);
            if (mfd >= 0) {
                if (raw_syscall(__NR_ftruncate, mfd, (long)HYBRID_ARENA_LEGACY_BYTES, 0, 0, 0, 0) == 0) {
                    long addr = raw_syscall(__NR_mmap, 0, (long)HYBRID_ARENA_LEGACY_BYTES,
                                            PROT_READ_ | PROT_WRITE_, MAP_SHARED_, mfd, 0);
                    if (addr > 0 && (unsigned long)addr < (unsigned long)-4095) {
                        g_arena_fd = (int)mfd;
                        g_arena_base = (uintptr_t)addr;
                        g_arena_size = HYBRID_ARENA_LEGACY_BYTES;
                    } else {
                        raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
                    }
                } else {
                    raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
                }
            }
        }
    }
    int fd = g_arena_fd;
    uintptr_t base = g_arena_base;
    size_t sz = g_arena_size;
    spin_unlock(&g_arena_lock);
    if (fd < 0)
        return -1;
    if (memfd_out) *memfd_out = fd;
    if (base_out) *base_out = base;
    if (size_out) *size_out = sz;
    return 0;
}

static long host_api_dispatch_guest_syscall(long nr, long a[6])
{
    return dispatch_syscall(nr, a);
}

static void host_api_bind_live_cpu(uint64_t *sp_ptr, const uint64_t *regs_ptr,
                                   uint64_t **prev_sp_out, const uint64_t **prev_regs_out)
{
    payload_stack_bind_live_cpu(sp_ptr, regs_ptr, prev_sp_out, prev_regs_out);
}

static struct svbox_hybrid_host_api g_host_api;

static int pread_exact(int fd, void *dst, size_t len, uint64_t off)
{
    uint8_t *p = (uint8_t *)dst;
    size_t done = 0;
    while (done < len) {
        long r = raw_syscall(__NR_pread64, fd, (long)(p + done), (long)(len - done),
                             (long)(off + done), 0, 0);
        if (r == -EINTR) continue;
        if (r <= 0) return -1;
        done += (size_t)r;
    }
    return 0;
}

static int hybrid_bridge_ensure_loaded(void)
{
    int st = __atomic_load_n(&g_bridge_state, __ATOMIC_ACQUIRE);
    if (st != 0)
        return st > 0;
    spin_lock(&g_bridge_lock);
    st = __atomic_load_n(&g_bridge_state, __ATOMIC_ACQUIRE);
    if (st != 0) {
        spin_unlock(&g_bridge_lock);
        return st > 0;
    }
    const char *path = g_payload_config.hybrid_bridge;
    if (!path[0]) {
        __atomic_store_n(&g_bridge_state, -1, __ATOMIC_RELEASE);
        spin_unlock(&g_bridge_lock);
        return 0;
    }
    long fd = raw_syscall(__NR_openat, -100, (long)path, 0x80000 /* O_RDONLY|O_CLOEXEC */, 0, 0, 0);
    if (fd < 0) {
        __atomic_store_n(&g_bridge_state, -1, __ATOMIC_RELEASE);
        spin_unlock(&g_bridge_lock);
        return 0;
    }
    Elf64_Ehdr eh;
    if (pread_exact((int)fd, &eh, sizeof(eh), 0) < 0 ||
        eh.e_ident[0] != 0x7f || eh.e_ident[1] != 'E' ||
        eh.e_ident[2] != 'L' || eh.e_ident[3] != 'F' ||
        eh.e_ident[4] != ELFCLASS64 || eh.e_phnum == 0 || eh.e_phnum > 16) {
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        __atomic_store_n(&g_bridge_state, -1, __ATOMIC_RELEASE);
        spin_unlock(&g_bridge_lock);
        return 0;
    }
    Elf64_Phdr phs[16];
    if (pread_exact((int)fd, phs, sizeof(Elf64_Phdr) * eh.e_phnum, eh.e_phoff) < 0) {
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        __atomic_store_n(&g_bridge_state, -1, __ATOMIC_RELEASE);
        spin_unlock(&g_bridge_lock);
        return 0;
    }
    uintptr_t min_va = ~(uintptr_t)0, max_va = 0;
    uintptr_t dyn_va = 0;
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        if (phs[i].p_type == PT_LOAD) {
            uintptr_t lo = (uintptr_t)(phs[i].p_vaddr & ~4095ull);
            uintptr_t hi = (uintptr_t)((phs[i].p_vaddr + phs[i].p_memsz + 4095ull) & ~4095ull);
            if (lo < min_va) min_va = lo;
            if (hi > max_va) max_va = hi;
        } else if (phs[i].p_type == PT_DYNAMIC) {
            dyn_va = (uintptr_t)phs[i].p_vaddr;
        }
    }
    if (min_va >= max_va || (max_va - min_va) > (16ul << 20)) {
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        __atomic_store_n(&g_bridge_state, -1, __ATOMIC_RELEASE);
        spin_unlock(&g_bridge_lock);
        return 0;
    }
    size_t span = (size_t)(max_va - min_va);
    long base_r = raw_syscall(__NR_mmap, (long)HYBRID_BRIDGE_FIXED_BASE, (long)span,
                              0 /* PROT_NONE */, MAP_PRIVATE_ | MAP_ANON_, -1, 0);
    if ((unsigned long)base_r >= (unsigned long)-4095) {
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        __atomic_store_n(&g_bridge_state, -1, __ATOMIC_RELEASE);
        spin_unlock(&g_bridge_lock);
        return 0;
    }
    uintptr_t load_bias = (uintptr_t)base_r - min_va;
    int map_ok = 1;
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        if (phs[i].p_type != PT_LOAD || phs[i].p_memsz == 0)
            continue;
        uintptr_t v_lo = (uintptr_t)(phs[i].p_vaddr & ~4095ull);
        uintptr_t v_hi = (uintptr_t)((phs[i].p_vaddr + phs[i].p_memsz + 4095ull) & ~4095ull);
        uintptr_t dst = load_bias + v_lo;
        size_t slen = (size_t)(v_hi - v_lo);
        int prot = 0;
        if (phs[i].p_flags & PF_R) prot |= PROT_READ_;
        if (phs[i].p_flags & PF_W) prot |= PROT_WRITE_;
        if (phs[i].p_flags & PF_X) prot |= PROT_EXEC_;
        if (!(prot & PROT_WRITE_)) {
            /* Direct file-backed signed mapping first (zero anonymous mprotect(+X)). */
            uint64_t f_off = phs[i].p_offset & ~4095ull;
            long mr = raw_syscall(__NR_mmap, (long)dst, (long)slen, prot,
                                  MAP_PRIVATE_ | MAP_FIXED_, fd, (long)f_off);
            if ((unsigned long)mr >= (unsigned long)-4095) {
                /* Dev fallback for unsigned bridge ELF on WCM-capable hosts. */
                long am = raw_syscall(__NR_mmap, (long)dst, (long)slen,
                                      PROT_READ_ | PROT_WRITE_,
                                      MAP_PRIVATE_ | MAP_ANON_ | MAP_FIXED_, -1, 0);
                if ((unsigned long)am >= (unsigned long)-4095 ||
                    (phs[i].p_filesz > 0 &&
                     pread_exact((int)fd, (void *)(load_bias + phs[i].p_vaddr),
                                 (size_t)phs[i].p_filesz, phs[i].p_offset) < 0) ||
                    platform_mprotect_exec((long)dst, slen, prot) < 0) {
                    log_line_to_file(g_payload_config.exec_deny_log, "BRIDGE_ERR",
                                     g_payload_config.hybrid_bridge, (uint64_t)i, (uint64_t)(-mr));
                    map_ok = 0;
                    break;
                }
            }
        } else {
            long mr = raw_syscall(__NR_mmap, (long)dst, (long)slen,
                                  PROT_READ_ | PROT_WRITE_,
                                  MAP_PRIVATE_ | MAP_ANON_ | MAP_FIXED_, -1, 0);
            if ((unsigned long)mr >= (unsigned long)-4095) {
                map_ok = 0;
                break;
            }
            if (phs[i].p_filesz > 0 &&
                pread_exact((int)fd, (void *)(load_bias + phs[i].p_vaddr),
                            (size_t)phs[i].p_filesz, phs[i].p_offset) < 0) {
                map_ok = 0;
                break;
            }
        }
    }
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    if (!map_ok) {
        raw_syscall(__NR_munmap, base_r, (long)span, 0, 0, 0, 0);
        __atomic_store_n(&g_bridge_state, -1, __ATOMIC_RELEASE);
        spin_unlock(&g_bridge_lock);
        return 0;
    }
    /* Apply R_AARCH64_RELATIVE (1027) relocations from PT_DYNAMIC if present. */
    if (dyn_va) {
        const Elf64_Dyn *dyn = (const Elf64_Dyn *)(load_bias + dyn_va);
        uintptr_t rela_va = 0;
        size_t rela_sz = 0;
        for (int k = 0; k < 64 && dyn[k].d_tag != DT_NULL; k++) {
            if (dyn[k].d_tag == DT_RELA) rela_va = (uintptr_t)dyn[k].d_un.d_ptr;
            else if (dyn[k].d_tag == DT_RELASZ) rela_sz = (size_t)dyn[k].d_un.d_val;
        }
        if (rela_va && rela_sz) {
            const Elf64_Rela *rela = (const Elf64_Rela *)(load_bias + rela_va);
            size_t cnt = rela_sz / sizeof(Elf64_Rela);
            for (size_t k = 0; k < cnt; k++) {
                if ((rela[k].r_info & 0xffffffffu) == 1027u /* R_AARCH64_RELATIVE */) {
                    uintptr_t *slot = (uintptr_t *)(load_bias + rela[k].r_offset);
                    *slot = (uintptr_t)((intptr_t)load_bias + rela[k].r_addend);
                }
            }
        }
    }

    g_host_api.version = SVBOX_HYBRID_API_VERSION;
    g_host_api.flags = (uint32_t)g_payload_config.ro_exec_policy;
    g_host_api.raw_syscall = raw_syscall;
    g_host_api.dispatch_guest_syscall = host_api_dispatch_guest_syscall;
    g_host_api.find_range = hybrid_exec_find;
    g_host_api.get_arena = host_api_get_arena;
    g_host_api.log_event = host_api_log_event;
    g_host_api.rpc_sock_path = g_payload_config.hybrid_rpc_sock;
    g_host_api.bind_live_cpu = host_api_bind_live_cpu;

    hybrid_bridge_entry_fn fn = (hybrid_bridge_entry_fn)(load_bias + eh.e_entry);
    if (fn(&g_host_api, HYBRID_OP_INIT, NULL, NULL) != 0) {
        raw_syscall(__NR_munmap, base_r, (long)span, 0, 0, 0, 0);
        __atomic_store_n(&g_bridge_state, -1, __ATOMIC_RELEASE);
        spin_unlock(&g_bridge_lock);
        return 0;
    }
    g_bridge_lo = (uintptr_t)base_r;
    g_bridge_hi = (uintptr_t)base_r + span;
    g_bridge_entry = fn;
    __atomic_store_n(&g_bridge_state, 1, __ATOMIC_RELEASE);
    spin_unlock(&g_bridge_lock);
    return 1;
}

int hybrid_exec_active(void)
{
    return g_payload_config.ro_exec_policy == 2;
}

static void range_snap_recompute_bounds(struct hybrid_range_snap *snap)
{
    uintptr_t mn = ~(uintptr_t)0;
    uintptr_t mx = 0;
    for (uint32_t i = 0; i < snap->count; i++) {
        if (snap->items[i].lo < mn) mn = snap->items[i].lo;
        if (snap->items[i].hi > mx) mx = snap->items[i].hi;
    }
    snap->min_lo = mn;
    snap->max_hi = mx;
}

void hybrid_exec_add(uintptr_t lo, size_t len, uint64_t file_off, int fd, const char *path)
{
    if (!len || !hybrid_exec_active())
        return;
    uintptr_t hi = lo + len;
    if (hi <= lo)
        return;
    struct hybrid_exec_range rec;
    memset(&rec, 0, sizeof(rec));
    rec.lo = lo;
    rec.hi = hi;
    rec.file_off = file_off;
    /* Never compute lo - file_off blindly: for APK-embedded .so (extractNativeLibs=false),
     * file_off includes the ZIP member offset and lo - file_off lands in PROT_NONE! */
    rec.elf_base = vma_track_find_elf_base(lo, len, file_off, fd);
    if (path && path[0]) {
        size_t pl = strlen(path);
        if (pl >= sizeof(rec.path)) pl = sizeof(rec.path) - 1;
        memcpy(rec.path, path, pl);
        rec.path[pl] = '\0';
    }

    struct hybrid_range_snap *snaps = __atomic_load_n(&g_range_snaps, __ATOMIC_ACQUIRE);
    if (!snaps) {
        size_t sbytes = 4u * sizeof(struct hybrid_range_snap);
        long saddr = svbox_internal_mmap(sbytes, PROT_READ_ | PROT_WRITE_,
                                         MAP_PRIVATE_ | MAP_ANON_, -1, 0);
        if (saddr < 0 && saddr >= -4095)
            return;
        struct hybrid_range_snap *cand = (struct hybrid_range_snap *)(uintptr_t)saddr;
        struct hybrid_range_snap *expected = NULL;
        if (!__atomic_compare_exchange_n(&g_range_snaps, &expected, cand, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            svbox_internal_munmap(cand, sbytes);
            snaps = expected;
        } else {
            hook_note_internal((uintptr_t)cand, sbytes);
            snaps = cand;
        }
    }

    spin_lock(&g_range_lock);
    uint32_t cur_idx = g_range_snap_idx & 3u;
    uint32_t nxt_idx = (cur_idx + 1u) & 3u;
    struct hybrid_range_snap *cur = &snaps[cur_idx];
    struct hybrid_range_snap *nxt = &snaps[nxt_idx];
    nxt->count = cur->count;
    if (cur->count > 0)
        memcpy(nxt->items, cur->items, cur->count * sizeof(struct hybrid_exec_range));
    int replaced = 0;
    for (uint32_t i = 0; i < nxt->count; i++) {
        if (nxt->items[i].lo == lo && nxt->items[i].hi == hi) {
            /* Preserve verified ELF base & file path on synthetic <mprotect-*> updates. */
            if (!rec.elf_base && nxt->items[i].elf_base)
                rec.elf_base = nxt->items[i].elf_base;
            if (rec.path[0] == '<' && nxt->items[i].path[0] && nxt->items[i].path[0] != '<')
                memcpy(rec.path, nxt->items[i].path, sizeof(rec.path));
            nxt->items[i] = rec;
            replaced = 1;
            break;
        }
    }
    if (!replaced && nxt->count < HYBRID_MAX_RANGES) {
        nxt->items[nxt->count++] = rec;
    }
    range_snap_recompute_bounds(nxt);
    __atomic_store_n(&g_range_snap_idx, nxt_idx, __ATOMIC_RELEASE);
    spin_unlock(&g_range_lock);

    hybrid_exec_ensure_sigsegv();
    if (hybrid_bridge_ensure_loaded() && g_bridge_entry) {
        g_bridge_entry(&g_host_api, HYBRID_OP_RANGE_ADD, NULL, &rec);
    }
}

void hybrid_exec_remove(uintptr_t lo, size_t len)
{
    if (!len)
        return;
    uintptr_t hi = lo + len;
    if (hi <= lo)
        return;
    /* Lock-free fast-path: normal heap/stack munmaps never overlap unsigned exec ranges. */
    struct hybrid_range_snap *snaps = __atomic_load_n(&g_range_snaps, __ATOMIC_ACQUIRE);
    if (!snaps)
        return;
    const struct hybrid_range_snap *fast = &snaps[__atomic_load_n(&g_range_snap_idx, __ATOMIC_ACQUIRE) & 3u];
    uint32_t fcnt = fast->count;
    if (fcnt == 0 || hi <= fast->min_lo || lo >= fast->max_hi)
        return;
    int any_ov = 0;
    for (uint32_t i = 0; i < fcnt; i++) {
        if (fast->items[i].lo < hi && fast->items[i].hi > lo) {
            any_ov = 1;
            break;
        }
    }
    if (!any_ov)
        return;

    struct hybrid_exec_range removed[8];
    uint32_t rem_cnt = 0;
    spin_lock(&g_range_lock);
    uint32_t cur_idx = g_range_snap_idx & 3u;
    uint32_t nxt_idx = (cur_idx + 1u) & 3u;
    struct hybrid_range_snap *cur = &snaps[cur_idx];
    struct hybrid_range_snap *nxt = &snaps[nxt_idx];
    uint32_t w = 0;
    for (uint32_t i = 0; i < cur->count; i++) {
        if (cur->items[i].lo < hi && cur->items[i].hi > lo) {
            if (rem_cnt < 8)
                removed[rem_cnt++] = cur->items[i];
            continue;
        }
        nxt->items[w++] = cur->items[i];
    }
    if (rem_cnt > 0) {
        nxt->count = w;
        range_snap_recompute_bounds(nxt);
        __atomic_store_n(&g_range_snap_idx, nxt_idx, __ATOMIC_RELEASE);
    }
    spin_unlock(&g_range_lock);

    if (rem_cnt > 0 && __atomic_load_n(&g_bridge_state, __ATOMIC_ACQUIRE) > 0 && g_bridge_entry) {
        for (uint32_t i = 0; i < rem_cnt; i++)
            g_bridge_entry(&g_host_api, HYBRID_OP_RANGE_DEL, NULL, &removed[i]);
    }
}

int hybrid_exec_find(uintptr_t pc, struct hybrid_exec_range *out)
{
    const struct hybrid_range_snap *snaps = __atomic_load_n(&g_range_snaps, __ATOMIC_ACQUIRE);
    if (!snaps)
        return 0;
    const struct hybrid_range_snap *snap = &snaps[__atomic_load_n(&g_range_snap_idx, __ATOMIC_ACQUIRE) & 3u];
    uint32_t cnt = snap->count;
    if (cnt == 0 || pc < snap->min_lo || pc >= snap->max_hi)
        return 0;
    for (uint32_t i = 0; i < cnt; i++) {
        if (pc >= snap->items[i].lo && pc < snap->items[i].hi) {
            if (out) *out = snap->items[i];
            return 1;
        }
    }
    return 0;
}

int hybrid_exec_overlaps(uintptr_t lo, size_t len)
{
    if (!len)
        return 0;
    uintptr_t hi = lo + len;
    if (hi <= lo)
        return 0;
    const struct hybrid_range_snap *snaps = __atomic_load_n(&g_range_snaps, __ATOMIC_ACQUIRE);
    if (!snaps)
        return 0;
    const struct hybrid_range_snap *snap = &snaps[__atomic_load_n(&g_range_snap_idx, __ATOMIC_ACQUIRE) & 3u];
    uint32_t cnt = snap->count;
    if (cnt == 0 || hi <= snap->min_lo || lo >= snap->max_hi)
        return 0;
    for (uint32_t i = 0; i < cnt; i++) {
        if (snap->items[i].lo < hi && snap->items[i].hi > lo)
            return 1;
    }
    return 0;
}

int hybrid_exec_next_overlap(uintptr_t start, uintptr_t end,
                             uintptr_t *ov_lo, uintptr_t *ov_hi)
{
    if (end <= start)
        return 0;
    const struct hybrid_range_snap *snaps = __atomic_load_n(&g_range_snaps, __ATOMIC_ACQUIRE);
    if (!snaps)
        return 0;
    const struct hybrid_range_snap *snap = &snaps[__atomic_load_n(&g_range_snap_idx, __ATOMIC_ACQUIRE) & 3u];
    uint32_t cnt = snap->count;
    if (cnt == 0 || end <= snap->min_lo || start >= snap->max_hi)
        return 0;
    int found = 0;
    uintptr_t best_lo = 0, best_hi = 0;
    for (uint32_t i = 0; i < cnt; i++) {
        uintptr_t s = snap->items[i].lo, e = snap->items[i].hi;
        if (e <= start || s >= end)
            continue;
        if (s < start) s = start;
        if (e > end) e = end;
        if (!found || s < best_lo || (s == best_lo && e > best_hi)) {
            best_lo = s;
            best_hi = e;
            found = 1;
        }
    }
    if (found) {
        if (ov_lo) *ov_lo = best_lo;
        if (ov_hi) *ov_hi = best_hi;
    }
    return found;
}

extern long payload_call_on_stack(long (*fn)(long, long, long),
                                  long a0, long a1, long a2, void *guest_sp);

static long hybrid_exec_bridge_dispatch_on_stack(long uctx_l, long range_l, long unused_l)
{
    (void)unused_l;
    void *uctx_p = (void *)(uintptr_t)uctx_l;
    const struct hybrid_exec_range *range = (const struct hybrid_exec_range *)(uintptr_t)range_l;
    if (!hybrid_bridge_ensure_loaded() || !g_bridge_entry) {
        log_line_to_file(g_payload_config.exec_deny_log, "NO_BRIDGE", range->path,
                         range->lo, (uint64_t)g_bridge_state);
        return 0;
    }
    return g_bridge_entry(&g_host_api, HYBRID_OP_FAULT, uctx_p, range) == 1 ? 1 : 0;
}

int hybrid_exec_handle_sigsegv(int sig, void *info_p, void *uctx_p)
{
    if (sig != 11 || !info_p || !uctx_p || !hybrid_exec_active())
        return 0;
    int si_code = 0;
    uintptr_t si_addr = 0;
    memcpy(&si_code, (const char *)info_p + 8, sizeof(si_code));
    memcpy(&si_addr, (const char *)info_p + 16, sizeof(si_addr));
    if (si_code != 2 /* SEGV_ACCERR */ || si_addr < 0x1000ul)
        return 0;
    uint64_t pc = 0;
    memcpy(&pc, (const char *)uctx_p + 440, 8);
    if ((uintptr_t)pc != si_addr)
        return 0;
    struct hybrid_exec_range range;
    if (!hybrid_exec_find((uintptr_t)pc, &range)) {
        log_line_to_file(g_payload_config.exec_deny_log, "NO_RANGE", "<segv-accerr>", pc, si_addr);
        return 0;
    }
    uint64_t guest_sp = 0;
    memcpy(&guest_sp, (const char *)uctx_p + 432, 8);
    return (int)payload_call_on_stack(hybrid_exec_bridge_dispatch_on_stack,
                                      (long)(uintptr_t)uctx_p,
                                      (long)(uintptr_t)&range, 0,
                                      (void *)(uintptr_t)guest_sp);
}

int hybrid_exec_translate_bridge_fault(void *uctx_p)
{
    if (!uctx_p || !hybrid_exec_active() ||
        __atomic_load_n(&g_bridge_state, __ATOMIC_ACQUIRE) <= 0 || !g_bridge_entry)
        return 0;
    uint64_t pc = 0;
    memcpy(&pc, (const char *)uctx_p + 440, 8);
    if ((uintptr_t)pc < g_bridge_lo || (uintptr_t)pc >= g_bridge_hi)
        return 0;
    if (g_bridge_entry(&g_host_api, HYBRID_OP_TRANSLATE_FAULT, uctx_p, NULL) == 1) {
        payload_stack_release_current();
        return 1;
    }
    return 0;
}
