#include <elf.h>
#include <stddef.h>
#include <stdint.h>

#include "hook_runtime.h"
#include "config.h"
#include "lazy_exec.h"
#include "mem_fastpath.h"
#include "platform.h"
#include "sigsafe_lock.h"
#include "stub.h"
#include "syscall_nums.h"

/*
 * Run-time hooking: code that becomes executable (shared libraries, JIT
 * output) is scanned for svc instructions, which are replaced by branches
 * to stubs calling the payload. Uses a page-granular shared region pool so
 * small shared libraries and JIT allocations reuse protected VA regions and
 * reclaim stub pages when guest code is munmapped. Raw syscalls only.
 */

#define PROT_NONE   0x0
#define PROT_READ   0x1
#define PROT_WRITE  0x2
#define PROT_EXEC   0x4
#ifndef PROT_BTI
#define PROT_BTI    0x10
#endif

extern long raw_syscall(long sys_no, long a1, long a2, long a3, long a4, long a5, long a6);

#define ISLAND_HAS_POOL 1
static uintptr_t island_pool_alloc(uintptr_t lo, uintptr_t hi, size_t len);
static void island_pool_free(uintptr_t base, size_t len);
static void island_pool_record(uintptr_t code_lo, size_t code_len, uintptr_t island_base, size_t island_len);

#include "stub_island.h"

static long svc_cache_openat(const char *path, int flags, int mode)
{
    return raw_syscall(__NR_openat, -100 /* AT_FDCWD */, (long)path, flags, mode, 0, 0);
}
static long svc_cache_fstat(int fd, void *st_buf)
{
    return raw_syscall(__NR_fstat, fd, (long)st_buf, 0, 0, 0, 0);
}
static long svc_cache_ftruncate(int fd, long len)
{
    return raw_syscall(__NR_ftruncate, fd, len, 0, 0, 0, 0);
}
static long svc_cache_mmap_shared(int fd, size_t len)
{
    return svbox_internal_mmap(len, PROT_READ | PROT_WRITE, 0x01 /* MAP_SHARED */, fd, 0);
}
static long svc_cache_munmap(void *addr, size_t len)
{
    svbox_internal_munmap(addr, len);
    return 0;
}
static long svc_cache_close(int fd)
{
    return raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
}
static int svc_cache_note_protected(uintptr_t base, size_t len)
{
    return island_note(base, len);
}

#include "svc_cache.h"

long island_mmap(uintptr_t addr, size_t len, int prot, int flags)
{
    return raw_syscall(__NR_mmap, (long)addr, (long)len, prot, flags, -1, 0);
}
long island_munmap(uintptr_t addr, size_t len)
{
    return raw_syscall(__NR_munmap, (long)addr, (long)len, 0, 0, 0, 0);
}
long island_mprotect(uintptr_t addr, size_t len, int prot)
{
    return platform_mprotect_exec(addr, len, prot);
}
long island_pread(int fd, void *buf, size_t len, long offset)
{
    return raw_syscall(__NR_pread64, fd, (long)buf, (long)len, offset, 0, 0);
}

/* Memory the guest's own mm calls must not unmap, remap or reprotect: the
 * payload image and the loader image with its islands (fixed before the
 * guest runs: the config the loader wrote), and the islands made at run
 * time (appended lock-free; fork copies them). */
#define PROTECTED_MAX 4096
static uintptr_t protected_lo[PROTECTED_MAX], protected_hi[PROTECTED_MAX];
static unsigned protected_count;
extern char __ehdr_start[], _end[];

static int protected_add(uintptr_t lo, uintptr_t hi)
{
    if (hi > lo)
        mem_fp_mark_protected(lo, (size_t)(hi - lo));
    uint64_t abase = g_payload_config.internal_arena_base;
    uint64_t asize = g_payload_config.internal_arena_size;
    if (abase && asize && lo >= (uintptr_t)abase && hi <= (uintptr_t)(abase + asize))
        return 0;
    unsigned n = __atomic_load_n(&protected_count, __ATOMIC_ACQUIRE);
    do {
        if (n >= PROTECTED_MAX) return -1;
    } while (!__atomic_compare_exchange_n(&protected_count, &n, n + 1, 0,
                                          __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    protected_lo[n] = lo;
    __atomic_store_n(&protected_hi[n], hi, __ATOMIC_RELEASE);
    return 0;
}

/* ---- High-VA internal runtime allocator (above 4 GiB) ---- */
#define INTERNAL_ARENA_MAX_PAGES 65536u /* 256 MiB / 4 KiB */
#define INTERNAL_ARENA_WORDS     (INTERNAL_ARENA_MAX_PAGES / 64u)
static uint64_t g_arena_bits[INTERNAL_ARENA_WORDS];
static struct svbox_sigsafe_lock g_arena_lock;
static unsigned g_arena_rover;

static inline void arena_lock(void)
{
    svbox_sigsafe_lock(&g_arena_lock);
}
static inline void arena_unlock(void)
{
    svbox_sigsafe_unlock(&g_arena_lock);
}

static int arena_bit_get(unsigned p)
{
    return (int)((g_arena_bits[p >> 6] >> (p & 63)) & 1ull);
}
static void arena_bits_set(unsigned start, unsigned count)
{
    for (unsigned i = 0; i < count; i++) {
        unsigned p = start + i;
        g_arena_bits[p >> 6] |= (1ull << (p & 63));
    }
}
static void arena_bits_clear(unsigned start, unsigned count)
{
    for (unsigned i = 0; i < count; i++) {
        unsigned p = start + i;
        g_arena_bits[p >> 6] &= ~(1ull << (p & 63));
    }
}

static int arena_find_run_locked(unsigned total_pages, unsigned start_at, unsigned limit,
                                 unsigned need, unsigned *out_start)
{
    unsigned run = 0;
    unsigned run_start = start_at;
    unsigned p = start_at;
    while (p < limit) {
        if (run == 0 && (p & 63u) == 0 && p + 64u <= limit && g_arena_bits[p >> 6] == ~0ull) {
            p += 64u;
            run_start = p;
            continue;
        }
        if (arena_bit_get(p)) {
            p++;
            run = 0;
            run_start = p;
        } else {
            if (run == 0)
                run_start = p;
            run++;
            p++;
            if (run == need) {
                *out_start = run_start;
                return 1;
            }
        }
    }
    (void)total_pages;
    return 0;
}

long svbox_internal_mmap(size_t len, int prot, int flags, int fd, long off)
{
    if (!len)
        return -22; /* -EINVAL */
    uint64_t abase = g_payload_config.internal_arena_base;
    uint64_t asize = g_payload_config.internal_arena_size;
    if (abase && asize) {
        unsigned total_pages = (unsigned)(asize >> 12);
        if (total_pages > INTERNAL_ARENA_MAX_PAGES)
            total_pages = INTERNAL_ARENA_MAX_PAGES;
        size_t need_sz = (len + 4095u) & ~(size_t)4095u;
        unsigned need = (unsigned)(need_sz >> 12);
        if (need > 0 && need <= total_pages) {
            unsigned start = 0;
            int found = 0;
            arena_lock();
            unsigned rov = g_arena_rover;
            if (rov >= total_pages) rov = 0;
            if (arena_find_run_locked(total_pages, rov, total_pages, need, &start) ||
                (rov > 0 && arena_find_run_locked(total_pages, 0,
                                                  (rov + need < total_pages ? rov + need : total_pages),
                                                  need, &start))) {
                arena_bits_set(start, need);
                g_arena_rover = (start + need) % total_pages;
                found = 1;
            }
            arena_unlock();
            if (found) {
                uintptr_t target = (uintptr_t)abase + ((uintptr_t)start << 12);
                long rc = raw_syscall(__NR_mmap, (long)target, (long)need_sz, prot,
                                      flags | 0x10 /* MAP_FIXED */, fd, off);
                if (rc == (long)target)
                    return rc;
                arena_lock();
                arena_bits_clear(start, need);
                arena_unlock();
                if (rc < 0 && rc > -4096)
                    return rc;
            }
        }
    }
    return raw_syscall(__NR_mmap, 0x3f70000000L, (long)len, prot, flags, fd, off);
}

void svbox_internal_munmap(void *addr, size_t len)
{
    if (!addr || !len)
        return;
    uintptr_t a = (uintptr_t)addr;
    uint64_t abase = g_payload_config.internal_arena_base;
    uint64_t asize = g_payload_config.internal_arena_size;
    if (abase && asize && a >= (uintptr_t)abase && a < (uintptr_t)(abase + asize)) {
        size_t sz = (len + 4095u) & ~(size_t)4095u;
        unsigned start = (unsigned)((a - (uintptr_t)abase) >> 12);
        unsigned count = (unsigned)(sz >> 12);
        unsigned total_pages = (unsigned)(asize >> 12);
        if (total_pages > INTERNAL_ARENA_MAX_PAGES)
            total_pages = INTERNAL_ARENA_MAX_PAGES;
        if (start < total_pages) {
            if (count > total_pages - start)
                count = total_pages - start;
            /* Re-park VA slot as PROT_NONE|MAP_NORESERVE so compat32 high-VA
             * reservations never steal it while physical pages are released. */
            raw_syscall(__NR_mmap, (long)a, (long)((size_t)count << 12), PROT_NONE,
                        0x02 /* MAP_PRIVATE */ | 0x20 /* MAP_ANONYMOUS */ |
                        0x10 /* MAP_FIXED */ | 0x4000 /* MAP_NORESERVE */, -1, 0);
            arena_lock();
            arena_bits_clear(start, count);
            arena_unlock();
            return;
        }
    }
    raw_syscall(__NR_munmap, (long)a, (long)len, 0, 0, 0, 0);
}

int island_note(uintptr_t base, size_t len)
{
    return protected_add(base, base + len);
}

int hook_note_internal(uintptr_t base, size_t len)
{
    return protected_add(base, base + len);
}

void hook_unnote_internal(uintptr_t base, size_t len)
{
    uintptr_t hi = base + len;
    unsigned n = __atomic_load_n(&protected_count, __ATOMIC_ACQUIRE);
    if (n > PROTECTED_MAX) n = PROTECTED_MAX;
    for (unsigned i = 0; i < n; i++) {
        if (protected_lo[i] == base &&
            __atomic_load_n(&protected_hi[i], __ATOMIC_ACQUIRE) == hi) {
            __atomic_store_n(&protected_hi[i], 0, __ATOMIC_RELEASE);
            break;
        }
    }
}

/* ---- Virtualized VMA tracking for copied executable file mappings ---- */
#define VMA_TRACK_MAX 2048u

struct vma_slot {
    uintptr_t start;
    uintptr_t end;
    uint64_t  file_off;
    uint64_t  dev;
    uint64_t  ino;
    uint8_t   is_guest_path;
    uint8_t   is_exec_copy;
    char      host_path[256];
};

static struct vma_slot *g_vmas;
static unsigned g_vma_hi; /* high-water slot index */
static struct svbox_sigsafe_lock g_vma_lock;
static uint32_t g_vma_seq; /* seqlock for lock-free fast-path checks */
static uintptr_t g_vma_min_start = ~(uintptr_t)0;
static uintptr_t g_vma_max_end = 0;

static struct vma_slot *vma_ensure_table(void)
{
    struct vma_slot *tbl = __atomic_load_n(&g_vmas, __ATOMIC_ACQUIRE);
    if (tbl)
        return tbl;
    size_t bytes = VMA_TRACK_MAX * sizeof(struct vma_slot);
    long addr = svbox_internal_mmap(bytes, 3 /* PROT_READ|PROT_WRITE */,
                                    0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
    if (addr < 0 && addr >= -4095)
        return NULL;
    struct vma_slot *cand = (struct vma_slot *)(uintptr_t)addr;
    struct vma_slot *expected = NULL;
    if (!__atomic_compare_exchange_n(&g_vmas, &expected, cand, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        svbox_internal_munmap(cand, bytes);
        return expected;
    }
    hook_note_internal((uintptr_t)cand, bytes);
    return cand;
}

static inline void vma_lock(void)
{
    svbox_sigsafe_lock(&g_vma_lock);
    __atomic_fetch_add(&g_vma_seq, 1u, __ATOMIC_RELEASE);
}
static inline void vma_unlock(void)
{
    __atomic_fetch_add(&g_vma_seq, 1u, __ATOMIC_RELEASE);
    svbox_sigsafe_unlock(&g_vma_lock);
}

static inline void vma_note_bounds_locked(uintptr_t s, uintptr_t e)
{
    if (e > s)
        mem_fp_mark_tracked(s, (size_t)(e - s));
    uintptr_t cur_min = __atomic_load_n(&g_vma_min_start, __ATOMIC_RELAXED);
    uintptr_t cur_max = __atomic_load_n(&g_vma_max_end, __ATOMIC_RELAXED);
    if (s < cur_min) __atomic_store_n(&g_vma_min_start, s, __ATOMIC_RELEASE);
    if (e > cur_max) __atomic_store_n(&g_vma_max_end, e, __ATOMIC_RELEASE);
}

static void vma_remove_locked(uintptr_t u_lo, uintptr_t u_hi)
{
    if (!g_vmas)
        return;
    unsigned hi = g_vma_hi;
    for (unsigned i = 0; i < hi; i++) {
        uintptr_t s = g_vmas[i].start, e = g_vmas[i].end;
        if (!e || u_hi <= s || u_lo >= e)
            continue;
        if (u_lo <= s && u_hi >= e) {
            g_vmas[i].start = 0;
            g_vmas[i].end = 0;
        } else if (u_lo <= s) {
            g_vmas[i].file_off += (uint64_t)(u_hi - s);
            g_vmas[i].start = u_hi;
        } else if (u_hi >= e) {
            g_vmas[i].end = u_lo;
        } else {
            /* Split in middle: keep left half in place, try to store right half. */
            uint64_t right_off = g_vmas[i].file_off + (uint64_t)(u_hi - s);
            g_vmas[i].end = u_lo;
            for (unsigned j = 0; j < VMA_TRACK_MAX; j++) {
                if (!g_vmas[j].end) {
                    g_vmas[j] = g_vmas[i];
                    g_vmas[j].start = u_hi;
                    g_vmas[j].end = e;
                    g_vmas[j].file_off = right_off;
                    if (j + 1 > g_vma_hi) g_vma_hi = j + 1;
                    break;
                }
            }
        }
    }
}

void vma_track_remove(uintptr_t start, size_t len)
{
    if (!len || !__atomic_load_n(&g_vma_hi, __ATOMIC_ACQUIRE))
        return;
    uintptr_t u_lo = start & ~(ISLAND_PAGE - 1);
    uintptr_t u_hi = (start + len + ISLAND_PAGE - 1) & ~(ISLAND_PAGE - 1);
    if (u_hi <= u_lo)
        return;
    /* Lock-free seqlock fast-path: anonymous JIT/heap munmaps almost never
     * overlap tracked executable file copies. Avoid global spinlock contention. */
    uint32_t seq0 = __atomic_load_n(&g_vma_seq, __ATOMIC_ACQUIRE);
    if ((seq0 & 1u) == 0) {
        uintptr_t bmin = __atomic_load_n(&g_vma_min_start, __ATOMIC_RELAXED);
        uintptr_t bmax = __atomic_load_n(&g_vma_max_end, __ATOMIC_RELAXED);
        if (u_hi <= bmin || u_lo >= bmax) {
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&g_vma_seq, __ATOMIC_RELAXED) == seq0)
                return;
        } else {
            unsigned hi = __atomic_load_n(&g_vma_hi, __ATOMIC_RELAXED);
            int hit = 0;
            for (unsigned i = 0; i < hi; i++) {
                uintptr_t e = g_vmas[i].end;
                if (e && u_hi > g_vmas[i].start && u_lo < e) {
                    hit = 1;
                    break;
                }
            }
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (!hit && __atomic_load_n(&g_vma_seq, __ATOMIC_RELAXED) == seq0)
                return;
        }
    }
    vma_lock();
    vma_remove_locked(u_lo, u_hi);
    vma_unlock();
}

void vma_track_add(uintptr_t start, size_t len, uint64_t file_off, int fd)
{
    if (!len || fd < 0)
        return;
    uintptr_t u_lo = start & ~(ISLAND_PAGE - 1);
    uintptr_t u_hi = (start + len + ISLAND_PAGE - 1) & ~(ISLAND_PAGE - 1);
    if (u_hi <= u_lo)
        return;

    /* Resolve host path + (dev, ino) directly from fd before taking lock. */
    unsigned char st[128];
    uint64_t dev = 0, ino = 0;
    if (raw_syscall(__NR_fstat, fd, (long)st, 0, 0, 0, 0) == 0) {
        __builtin_memcpy(&dev, st + 0, 8);
        __builtin_memcpy(&ino, st + 8, 8);
    }
    char link_path[32];
    const char *pfx = "/proc/self/fd/";
    size_t lp = 0;
    while (pfx[lp]) { link_path[lp] = pfx[lp]; lp++; }
    char digs[12];
    int dn = 0, fdv = fd;
    do { digs[dn++] = (char)('0' + (fdv % 10)); fdv /= 10; } while (fdv > 0 && dn < 12);
    while (dn > 0) link_path[lp++] = digs[--dn];
    link_path[lp] = '\0';

    char hpath[256];
    long rlen = raw_syscall(__NR_readlinkat, -100 /* AT_FDCWD */, (long)link_path,
                            (long)hpath, (long)(sizeof(hpath) - 1), 0, 0);
    if (rlen > 0 && hpath[0] == '/')
        hpath[rlen] = '\0';
    else {
        hpath[0] = '\0';
        rlen = 0;
    }

    if (!vma_ensure_table())
        return;

    vma_lock();
    vma_remove_locked(u_lo, u_hi);
    unsigned slot = VMA_TRACK_MAX;
    for (unsigned i = 0; i < g_vma_hi; i++) {
        if (!g_vmas[i].end) { slot = i; break; }
    }
    if (slot == VMA_TRACK_MAX && g_vma_hi < VMA_TRACK_MAX)
        slot = g_vma_hi++;
    if (slot < VMA_TRACK_MAX) {
        g_vmas[slot].start = u_lo;
        g_vmas[slot].end = u_hi;
        g_vmas[slot].file_off = file_off;
        g_vmas[slot].dev = dev;
        g_vmas[slot].ino = ino;
        g_vmas[slot].is_guest_path = 0;
        g_vmas[slot].is_exec_copy = 1;
        __builtin_memcpy(g_vmas[slot].host_path, hpath, (size_t)rlen + 1);
        vma_note_bounds_locked(u_lo, u_hi);
    }
    vma_unlock();
}

void vma_track_add_host(uintptr_t start, size_t len, uint64_t file_off,
                        uint64_t dev, uint64_t ino, const char *host_path)
{
    if (!len || !host_path || !host_path[0])
        return;
    uintptr_t u_lo = start & ~(ISLAND_PAGE - 1);
    uintptr_t u_hi = (start + len + ISLAND_PAGE - 1) & ~(ISLAND_PAGE - 1);
    if (u_hi <= u_lo)
        return;
    size_t plen = 0;
    while (host_path[plen] && plen + 1 < sizeof(g_vmas[0].host_path))
        plen++;

    if (!vma_ensure_table())
        return;

    vma_lock();
    vma_remove_locked(u_lo, u_hi);
    unsigned slot = VMA_TRACK_MAX;
    for (unsigned i = 0; i < g_vma_hi; i++) {
        if (!g_vmas[i].end) { slot = i; break; }
    }
    if (slot == VMA_TRACK_MAX && g_vma_hi < VMA_TRACK_MAX)
        slot = g_vma_hi++;
    if (slot < VMA_TRACK_MAX) {
        g_vmas[slot].start = u_lo;
        g_vmas[slot].end = u_hi;
        g_vmas[slot].file_off = file_off;
        g_vmas[slot].dev = dev;
        g_vmas[slot].ino = ino;
        g_vmas[slot].is_guest_path = 0;
        g_vmas[slot].is_exec_copy = 1;
        __builtin_memcpy(g_vmas[slot].host_path, host_path, plen);
        g_vmas[slot].host_path[plen] = '\0';
        vma_note_bounds_locked(u_lo, u_hi);
    }
    vma_unlock();
}

void vma_track_add_guest(uintptr_t start, size_t len, uint64_t file_off,
                         uint64_t dev, uint64_t ino, const char *guest_path)
{
    if (!len || !guest_path || !guest_path[0])
        return;
    uintptr_t u_lo = start & ~(ISLAND_PAGE - 1);
    uintptr_t u_hi = (start + len + ISLAND_PAGE - 1) & ~(ISLAND_PAGE - 1);
    if (u_hi <= u_lo)
        return;
    size_t plen = 0;
    while (guest_path[plen] && plen + 1 < sizeof(g_vmas[0].host_path))
        plen++;

    if (!vma_ensure_table())
        return;

    vma_lock();
    vma_remove_locked(u_lo, u_hi);
    unsigned slot = VMA_TRACK_MAX;
    for (unsigned i = 0; i < g_vma_hi; i++) {
        if (!g_vmas[i].end) { slot = i; break; }
    }
    if (slot == VMA_TRACK_MAX && g_vma_hi < VMA_TRACK_MAX)
        slot = g_vma_hi++;
    if (slot < VMA_TRACK_MAX) {
        g_vmas[slot].start = u_lo;
        g_vmas[slot].end = u_hi;
        g_vmas[slot].file_off = file_off;
        g_vmas[slot].dev = dev;
        g_vmas[slot].ino = ino;
        g_vmas[slot].is_guest_path = 1;
        g_vmas[slot].is_exec_copy = 0;
        __builtin_memcpy(g_vmas[slot].host_path, guest_path, plen);
        g_vmas[slot].host_path[plen] = '\0';
        vma_note_bounds_locked(u_lo, u_hi);
    }
    vma_unlock();
}

int vma_track_lookup(uintptr_t start, uintptr_t end, struct vma_info *out)
{
    if (!out || end <= start)
        return 0;
    if (__atomic_load_n(&g_vma_hi, __ATOMIC_ACQUIRE) > 0) {
        vma_lock();
        unsigned hi = g_vma_hi;
        for (unsigned i = 0; i < hi; i++) {
            if (g_vmas[i].end && g_vmas[i].host_path[0] &&
                start >= g_vmas[i].start && end <= g_vmas[i].end) {
                out->start = g_vmas[i].start;
                out->end = g_vmas[i].end;
                out->file_off = g_vmas[i].file_off;
                out->dev = g_vmas[i].dev;
                out->ino = g_vmas[i].ino;
                out->is_guest_path = g_vmas[i].is_guest_path;
                out->is_exec_copy = g_vmas[i].is_exec_copy;
                __builtin_memcpy(out->path, g_vmas[i].host_path, sizeof(out->path));
                vma_unlock();
                return 1;
            }
        }
        vma_unlock();
    }
    /* Fall back to initial loader-mapped ELF segments (prog and interp). */
    uint32_t icnt = g_payload_config.init_vma_count;
    if (icnt > CONFIG_MAX_INIT_VMAS) icnt = CONFIG_MAX_INIT_VMAS;
    for (uint32_t i = 0; i < icnt; i++) {
        const struct init_vma *iv = &g_payload_config.init_vmas[i];
        if (iv->end && start >= (uintptr_t)iv->start && end <= (uintptr_t)iv->end) {
            const char *src = iv->is_interp ? g_payload_config.exec_interp_path
                                            : g_payload_config.exec_exe;
            if (!src[0])
                return 0;
            out->start = (uintptr_t)iv->start;
            out->end = (uintptr_t)iv->end;
            out->file_off = iv->file_off;
            out->dev = iv->dev;
            out->ino = iv->ino;
            out->is_guest_path = iv->is_interp ? 0 : 1;
            out->is_exec_copy = 1;
            size_t n = 0;
            while (src[n] && n + 1 < sizeof(out->path)) {
                out->path[n] = src[n];
                n++;
            }
            out->path[n] = '\0';
            return 1;
        }
    }
    return 0;
}

int vma_track_next_entry(uintptr_t start, uintptr_t end, struct vma_info *out)
{
    if (!out || end <= start)
        return 0;
    int found = 0;
    struct vma_info best;
    if (__atomic_load_n(&g_vma_hi, __ATOMIC_ACQUIRE) > 0) {
        int need_lock = 1;
        uint32_t seq0 = __atomic_load_n(&g_vma_seq, __ATOMIC_ACQUIRE);
        if ((seq0 & 1u) == 0) {
            uintptr_t bmin = __atomic_load_n(&g_vma_min_start, __ATOMIC_RELAXED);
            uintptr_t bmax = __atomic_load_n(&g_vma_max_end, __ATOMIC_RELAXED);
            if (end <= bmin || start >= bmax) {
                __atomic_thread_fence(__ATOMIC_ACQUIRE);
                if (__atomic_load_n(&g_vma_seq, __ATOMIC_RELAXED) == seq0)
                    need_lock = 0;
            }
        }
        if (need_lock) {
            vma_lock();
            unsigned hi = g_vma_hi;
            for (unsigned i = 0; i < hi; i++) {
                uintptr_t s = g_vmas[i].start, e = g_vmas[i].end;
                if (!e || !g_vmas[i].host_path[0] || e <= start || s >= end)
                    continue;
                if (!found || s < best.start || (s == best.start && e > best.end)) {
                    best.start = s;
                    best.end = e;
                    best.file_off = g_vmas[i].file_off;
                    best.dev = g_vmas[i].dev;
                    best.ino = g_vmas[i].ino;
                    best.is_guest_path = g_vmas[i].is_guest_path;
                    best.is_exec_copy = g_vmas[i].is_exec_copy;
                    __builtin_memcpy(best.path, g_vmas[i].host_path, sizeof(best.path));
                    found = 1;
                }
            }
            vma_unlock();
        }
    }
    uint32_t icnt = g_payload_config.init_vma_count;
    if (icnt > CONFIG_MAX_INIT_VMAS) icnt = CONFIG_MAX_INIT_VMAS;
    for (uint32_t i = 0; i < icnt; i++) {
        const struct init_vma *iv = &g_payload_config.init_vmas[i];
        uintptr_t s = (uintptr_t)iv->start, e = (uintptr_t)iv->end;
        if (!e || e <= start || s >= end)
            continue;
        const char *src = iv->is_interp ? g_payload_config.exec_interp_path
                                        : g_payload_config.exec_exe;
        if (!src[0])
            continue;
        if (!found || s < best.start || (s == best.start && e > best.end)) {
            best.start = s;
            best.end = e;
            best.file_off = iv->file_off;
            best.dev = iv->dev;
            best.ino = iv->ino;
            best.is_guest_path = iv->is_interp ? 0 : 1;
            best.is_exec_copy = 1;
            size_t n = 0;
            while (src[n] && n + 1 < sizeof(best.path)) {
                best.path[n] = src[n];
                n++;
            }
            best.path[n] = '\0';
            found = 1;
        }
    }
    if (found)
        *out = best;
    return found;
}

int vma_track_next_overlap(uintptr_t start, uintptr_t end,
                           uintptr_t *ov_lo, uintptr_t *ov_hi)
{
    if (end <= start)
        return 0;
    int found = 0;
    uintptr_t best_lo = 0, best_hi = 0;
    if (__atomic_load_n(&g_vma_hi, __ATOMIC_ACQUIRE) > 0) {
        int need_lock = 1;
        uint32_t seq0 = __atomic_load_n(&g_vma_seq, __ATOMIC_ACQUIRE);
        if ((seq0 & 1u) == 0) {
            uintptr_t bmin = __atomic_load_n(&g_vma_min_start, __ATOMIC_RELAXED);
            uintptr_t bmax = __atomic_load_n(&g_vma_max_end, __ATOMIC_RELAXED);
            if (end <= bmin || start >= bmax) {
                __atomic_thread_fence(__ATOMIC_ACQUIRE);
                if (__atomic_load_n(&g_vma_seq, __ATOMIC_RELAXED) == seq0)
                    need_lock = 0;
            }
        }
        if (need_lock) {
            vma_lock();
            unsigned hi = g_vma_hi;
            for (unsigned i = 0; i < hi; i++) {
                uintptr_t s = g_vmas[i].start, e = g_vmas[i].end;
                if (!e || !g_vmas[i].is_exec_copy || e <= start || s >= end)
                    continue;
                if (!found || s < best_lo || (s == best_lo && e > best_hi)) {
                    best_lo = s;
                    best_hi = e;
                    found = 1;
                }
            }
            vma_unlock();
        }
    }
    uint32_t icnt = g_payload_config.init_vma_count;
    if (icnt > CONFIG_MAX_INIT_VMAS) icnt = CONFIG_MAX_INIT_VMAS;
    for (uint32_t i = 0; i < icnt; i++) {
        uintptr_t s = (uintptr_t)g_payload_config.init_vmas[i].start;
        uintptr_t e = (uintptr_t)g_payload_config.init_vmas[i].end;
        if (!e || e <= start || s >= end)
            continue;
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

static int verify_elf64_covers_text(uintptr_t base, uintptr_t map_end, uintptr_t text_lo)
{
    if (base < 0x10000ul || map_end < base + sizeof(Elf64_Ehdr))
        return 0;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)base;
    if (eh->e_ident[0] != 0x7fu || eh->e_ident[1] != 'E' ||
        eh->e_ident[2] != 'L' || eh->e_ident[3] != 'F' ||
        eh->e_ident[4] != ELFCLASS64 || eh->e_phnum == 0 || eh->e_phnum > 64)
        return 0;
    uint64_t ph_end = eh->e_phoff + (uint64_t)eh->e_phnum * sizeof(Elf64_Phdr);
    if (eh->e_phoff < sizeof(Elf64_Ehdr) || ph_end > (uint64_t)(map_end - base))
        return 0;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(base + (uintptr_t)eh->e_phoff);
    uintptr_t min_vaddr = ~(uintptr_t)0;
    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD && ph[i].p_vaddr < min_vaddr)
            min_vaddr = (uintptr_t)ph[i].p_vaddr;
    }
    if (min_vaddr == ~(uintptr_t)0)
        return 0;
    uintptr_t bias = base - (min_vaddr & ~4095ul);
    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0)
            continue;
        uintptr_t seg_lo = bias + ((uintptr_t)ph[i].p_vaddr & ~4095ul);
        uintptr_t seg_hi = bias + (((uintptr_t)ph[i].p_vaddr + (uintptr_t)ph[i].p_memsz + 4095ul) & ~4095ul);
        if (text_lo >= seg_lo && text_lo < seg_hi)
            return 1;
    }
    return 0;
}

uintptr_t vma_track_find_elf_base(uintptr_t text_lo, size_t text_len,
                                  uint64_t text_file_off, int fd)
{
    /* Fast path: PT_LOAD[0] itself is executable (starts directly with \x7fELF). */
    if (text_lo >= 0x10000ul && text_len >= sizeof(Elf64_Ehdr)) {
        const unsigned char *p = (const unsigned char *)text_lo;
        if (p[0] == 0x7fu && p[1] == 'E' && p[2] == 'L' && p[3] == 'F' &&
            p[4] == ELFCLASS64)
            return text_lo;
    }
    if (fd < 0 || text_lo < 0x10000ul)
        return 0;

    unsigned char st[128];
    if (raw_syscall(__NR_fstat, fd, (long)st, 0, 0, 0, 0) != 0)
        return 0;
    uint64_t dev = 0, ino = 0;
    __builtin_memcpy(&dev, st + 0, 8);
    __builtin_memcpy(&ino, st + 8, 8);

    /* Collect up to 8 closest tracked readable VMAs of the same file (dev, ino)
     * mapped below text_lo; handles both standalone .so (zip_off=0) and
     * APK-embedded .so (extractNativeLibs=false, non-zero zip_off). */
    uintptr_t cand_s[8];
    uintptr_t cand_e[8];
    unsigned cand_n = 0;

    vma_lock();
    unsigned hi = g_vma_hi;
    for (unsigned i = 0; i < hi; i++) {
        uintptr_t s = g_vmas[i].start, e = g_vmas[i].end;
        if (!e || s >= text_lo || e > text_lo)
            continue;
        if (text_lo - s > (64ul * 1024ul * 1024ul))
            continue;
        if (e - s < sizeof(Elf64_Ehdr))
            continue;
        if (g_vmas[i].dev != dev || g_vmas[i].ino != ino)
            continue;
        if (g_vmas[i].file_off > text_file_off)
            continue;
        /* Insert sorted by descending start (closest below text_lo first). */
        unsigned pos = cand_n;
        while (pos > 0 && cand_s[pos - 1] < s) {
            if (pos < 8) {
                cand_s[pos] = cand_s[pos - 1];
                cand_e[pos] = cand_e[pos - 1];
            }
            pos--;
        }
        if (pos < 8) {
            cand_s[pos] = s;
            cand_e[pos] = e;
            if (cand_n < 8) cand_n++;
        }
    }
    vma_unlock();

    for (unsigned i = 0; i < cand_n; i++) {
        if (verify_elf64_covers_text(cand_s[i], cand_e[i], text_lo))
            return cand_s[i];
    }
    return 0;
}

int hook_fixed_runtime_overlap(uintptr_t addr, size_t len)
{
    if (!len) return 0;
    uintptr_t end = addr + len < addr ? (uintptr_t)-1 : addr + len;
    if (addr < (((uintptr_t)_end + 4095) & ~(uintptr_t)4095) && end > (uintptr_t)__ehdr_start)
        return 1;
    for (uint32_t i = 0; i < g_payload_config.protected_count && i < 64; i++)
        if (addr < g_payload_config.protected_ranges[i][1] &&
            end > g_payload_config.protected_ranges[i][0])
            return 1;
    return 0;
}

int hook_protected_overlap(uintptr_t addr, size_t len)
{
    if (hook_fixed_runtime_overlap(addr, len))
        return 1;
    if (!len) return 0;
    uintptr_t end = addr + len < addr ? (uintptr_t)-1 : addr + len;
    unsigned n = __atomic_load_n(&protected_count, __ATOMIC_ACQUIRE);
    if (n > PROTECTED_MAX) n = PROTECTED_MAX;
    for (unsigned i = 0; i < n; i++) {
        uintptr_t hi = __atomic_load_n(&protected_hi[i], __ATOMIC_ACQUIRE);
        if (hi && addr < hi && end > protected_lo[i]) return 1;
    }
    return 0;
}

/* ---- Page-granular Shared Region Stub Pool + munmap reclamation ---- */
#define POOL_MAX_REGIONS 64
#define POOL_PAGES       64u
#define POOL_BYTES       (POOL_PAGES * ISLAND_PAGE) /* 256 KiB per region */
#define POOL_MAX_ALLOC   (16u * ISLAND_PAGE)        /* 64 KiB max single pooled carve */
#define POOL_TRACK_MAX   1024

struct stub_pool_region {
    uintptr_t base;
    uint64_t  used_mask; /* bit i = page i is allocated */
};

struct stub_code_track {
    uintptr_t code_lo;
    uintptr_t code_hi;
    uintptr_t island_base;
    size_t    island_len;
};

static struct svbox_sigsafe_lock g_pool_lock;
static struct stub_pool_region g_pools[POOL_MAX_REGIONS];
static unsigned g_pool_count = 0;
static struct stub_code_track g_tracks[POOL_TRACK_MAX];
static unsigned g_track_active = 0;

static void pool_lock(void)
{
    svbox_sigsafe_lock(&g_pool_lock);
}

static void pool_unlock(void)
{
    svbox_sigsafe_unlock(&g_pool_lock);
}

static int pool_range_ok(uintptr_t lo, uintptr_t hi, uintptr_t pbase, size_t plen)
{
    if (!hi || hi <= lo) return 0;
    uintptr_t first_site = lo;
    uintptr_t last_site = (hi - 4) & ~(uintptr_t)3;
    uintptr_t first_slot = pbase;
    uintptr_t last_slot = pbase + plen - STUB_SIZE;
    return island_slot_ok(first_site, first_slot) &&
           island_slot_ok(first_site, last_slot) &&
           island_slot_ok(last_site, first_slot) &&
           island_slot_ok(last_site, last_slot);
}

static uintptr_t pool_carve_locked(struct stub_pool_region *r, uintptr_t lo, uintptr_t hi,
                                   unsigned npages, size_t len)
{
    uint64_t want_mask = (npages >= 64u) ? ~0ull : ((1ull << npages) - 1ull);
    for (unsigned p = 0; p + npages <= POOL_PAGES; p++) {
        uint64_t m = want_mask << p;
        if ((r->used_mask & m) == 0) {
            uintptr_t addr = r->base + (uintptr_t)p * ISLAND_PAGE;
            if (pool_range_ok(lo, hi, addr, len)) {
                r->used_mask |= m;
                return addr;
            }
        }
    }
    return 0;
}

static uintptr_t island_pool_alloc(uintptr_t lo, uintptr_t hi, size_t len)
{
    if (!len || len > POOL_MAX_ALLOC || (len & (ISLAND_PAGE - 1)))
        return 0;
    unsigned npages = (unsigned)(len / ISLAND_PAGE);
    uintptr_t addr = 0;

    pool_lock();
    for (unsigned i = 0; i < g_pool_count; i++) {
        addr = pool_carve_locked(&g_pools[i], lo, hi, npages, len);
        if (addr) break;
    }
    pool_unlock();

    if (addr) {
        if (raw_syscall(__NR_mprotect, (long)addr, (long)len, PROT_READ | PROT_WRITE, 0, 0, 0) < 0) {
            island_pool_free(addr, len);
            return 0;
        }
        return addr;
    }

    /* Try to reserve a new 256 KiB PROT_NONE region nearby (after, then before). */
    struct island reg = {0, 0, 0};
    if (!island_place_prot(&reg, lo, hi, POOL_BYTES, 1, PROT_NONE) &&
        !island_place_prot(&reg, lo, hi, POOL_BYTES, -1, PROT_NONE))
        return 0;

    if (island_note(reg.base, POOL_BYTES) != 0) {
        island_munmap(reg.base, POOL_BYTES);
        return 0;
    }

    pool_lock();
    if (g_pool_count < POOL_MAX_REGIONS) {
        struct stub_pool_region *r = &g_pools[g_pool_count++];
        r->base = reg.base;
        r->used_mask = 0;
        addr = pool_carve_locked(r, lo, hi, npages, len);
    }
    pool_unlock();

    if (!addr) {
        /* Region is already in protected_ranges; leave it PROT_NONE if pool table full. */
        return 0;
    }
    if (raw_syscall(__NR_mprotect, (long)addr, (long)len, PROT_READ | PROT_WRITE, 0, 0, 0) < 0) {
        island_pool_free(addr, len);
        return 0;
    }
    return addr;
}

static void island_pool_free(uintptr_t base, size_t len)
{
    if (!base || !len || (base & (ISLAND_PAGE - 1)) || (len & (ISLAND_PAGE - 1)))
        return;
    unsigned npages = (unsigned)(len / ISLAND_PAGE);
    if (npages == 0 || npages > POOL_PAGES)
        return;
    /* Drop permissions before returning pages to the free bitmap. */
    raw_syscall(__NR_mprotect, (long)base, (long)len, PROT_NONE, 0, 0, 0);
    pool_lock();
    for (unsigned i = 0; i < g_pool_count; i++) {
        uintptr_t rb = g_pools[i].base;
        if (base >= rb && base + len <= rb + POOL_BYTES) {
            unsigned p = (unsigned)((base - rb) / ISLAND_PAGE);
            uint64_t m = (npages >= 64u) ? ~0ull : (((1ull << npages) - 1ull) << p);
            g_pools[i].used_mask &= ~m;
            break;
        }
    }
    pool_unlock();
}

static void island_pool_record(uintptr_t code_lo, size_t code_len, uintptr_t island_base, size_t island_len)
{
    if (!code_len || !island_base || !island_len)
        return;
    mem_fp_mark_tracked(code_lo, code_len);
    pool_lock();
    for (unsigned i = 0; i < POOL_TRACK_MAX; i++) {
        if (!g_tracks[i].island_base) {
            g_tracks[i].code_lo = code_lo;
            g_tracks[i].code_hi = code_lo + code_len;
            g_tracks[i].island_base = island_base;
            g_tracks[i].island_len = island_len;
            __atomic_fetch_add(&g_track_active, 1u, __ATOMIC_RELEASE);
            break;
        }
    }
    pool_unlock();
}

void hook_on_munmap(uintptr_t addr, size_t len)
{
    if (!len)
        return;
    vma_track_remove(addr, len);
    if (__atomic_load_n(&g_track_active, __ATOMIC_ACQUIRE) == 0)
        return;
    uintptr_t u_lo = addr & ~(ISLAND_PAGE - 1);
    uintptr_t u_hi = (addr + len + ISLAND_PAGE - 1) & ~(ISLAND_PAGE - 1);
    if (u_hi <= u_lo)
        return;

    uintptr_t free_bases[16];
    size_t free_lens[16];
    unsigned free_n = 0;

    pool_lock();
    for (unsigned i = 0; i < POOL_TRACK_MAX; i++) {
        if (g_tracks[i].island_base &&
            u_lo <= g_tracks[i].code_lo && u_hi >= g_tracks[i].code_hi) {
            if (free_n < 16) {
                free_bases[free_n] = g_tracks[i].island_base;
                free_lens[free_n] = g_tracks[i].island_len;
                free_n++;
            }
            g_tracks[i].island_base = 0;
            g_tracks[i].island_len = 0;
            __atomic_fetch_sub(&g_track_active, 1u, __ATOMIC_RELEASE);
        }
    }
    pool_unlock();

    for (unsigned i = 0; i < free_n; i++)
        island_pool_free(free_bases[i], free_lens[i]);
}

static int runtime_brk_cb(uintptr_t site, void *ctx)
{
    (void)ctx;
    return brk_site_add(site);
}

long install_hook_prot(void *target_base, size_t target_size, void *payload_entry, int prot)
{
    if (!target_base || !payload_entry || target_size < 4)
        return 0;
    /* Other threads may already run this code: keep it executable while
     * patching (each branch is a single aligned store). */
    return island_hook_code_hybrid((uintptr_t)target_base, target_size, (uintptr_t)payload_entry,
                                   PROT_READ | PROT_WRITE | PROT_EXEC, prot,
                                   NULL, 0, NULL, 0, NULL,
                                   runtime_brk_cb, NULL);
}

long install_hook_file(void *target_base, size_t target_size, void *payload_entry, int prot,
                       int fd, unsigned long file_off)
{
    if (!target_base || !payload_entry || target_size < 4)
        return 0;
    /* Code that may already run stays executable while patched; fresh code
     * (final prot without exec) is patched through a plain writable view. */
    int writable = (prot & PROT_EXEC) ? PROT_READ | PROT_WRITE | PROT_EXEC : PROT_READ | PROT_WRITE;

    struct svc_cache_map *cache = NULL;
    struct svc_cache_key key;
    int has_key = 0;
    uint32_t cached_sites[1024];

    if (!g_payload_config.isolate && g_payload_config.mount_scratch[0] && fd >= 0) {
        cache = svc_cache_get(g_payload_config.mount_scratch);
        if (cache && svc_cache_key_from_fd(fd, (uint64_t)file_off, target_size, &key) == 0) {
            has_key = 1;
            uint32_t hit_cnt = 0;
            if (svc_cache_lookup(cache, &key, cached_sites, 1024u, &hit_cnt)) {
                if (hit_cnt == 0)
                    return 0;
                return island_hook_sites_hybrid((uintptr_t)target_base, target_size,
                                                (uintptr_t)payload_entry, writable, prot,
                                                cached_sites, hit_cnt,
                                                runtime_brk_cb, NULL);
            }
        }
    }

    struct island_code code[ISLAND_CODE_MAX];
    int ranges = g_payload_config.seccomp_backstop ?
        island_code_ranges(fd, file_off, target_size, code) : 0;
    if (ranges < 0) {
        if (has_key)
            svc_cache_store(cache, &key, NULL, 0);
        return 0;
    }

    size_t found_sites = 0;
    long rc = island_hook_code_hybrid((uintptr_t)target_base, target_size, (uintptr_t)payload_entry,
                                      writable, prot, code, ranges,
                                      has_key ? cached_sites : NULL, 1024u, &found_sites,
                                      runtime_brk_cb, NULL);
    if (rc >= 0 && has_key && found_sites <= 1024u)
        svc_cache_store(cache, &key, cached_sites, found_sites);
    return rc;
}

/* ---- Verified-clean JIT RX cache (skips rescan when no PROT_WRITE intervened) ---- */
#define RX_CACHE_SLOTS 64u
struct rx_cache_entry {
    uintptr_t lo;
    uintptr_t hi;
};
static struct rx_cache_entry g_rx_cache[RX_CACHE_SLOTS];
static uint32_t g_rx_cache_next;
static struct svbox_sigsafe_lock g_rx_cache_lock;

int hook_rx_cache_check(uintptr_t addr, size_t len)
{
    if (!len)
        return 0;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t raw_end = addr + len;
    if (raw_end < addr)
        return 0;
    uintptr_t hi = (raw_end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo)
        return 0;
    int hit = 0;
    svbox_sigsafe_lock(&g_rx_cache_lock);
    for (uint32_t i = 0; i < RX_CACHE_SLOTS; i++) {
        if (g_rx_cache[i].hi && lo >= g_rx_cache[i].lo && hi <= g_rx_cache[i].hi) {
            hit = 1;
            break;
        }
    }
    svbox_sigsafe_unlock(&g_rx_cache_lock);
    return hit;
}

void hook_rx_cache_add(uintptr_t addr, size_t len)
{
    if (!len)
        return;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t raw_end = addr + len;
    if (raw_end < addr)
        return;
    uintptr_t hi = (raw_end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo)
        return;
    /* Route future mprotect(..., PROT_WRITE) on this bucket to slow_path so
     * cache invalidation is guaranteed before any write to JIT pages. */
    mem_fp_mark_mprot_slow(lo, (size_t)(hi - lo));
    mem_fp_mark_tracked(lo, (size_t)(hi - lo));
    svbox_sigsafe_lock(&g_rx_cache_lock);
    for (uint32_t i = 0; i < RX_CACHE_SLOTS; i++) {
        if (g_rx_cache[i].lo == lo && g_rx_cache[i].hi == hi) {
            svbox_sigsafe_unlock(&g_rx_cache_lock);
            return;
        }
    }
    uint32_t slot = g_rx_cache_next++ & (RX_CACHE_SLOTS - 1u);
    g_rx_cache[slot].lo = lo;
    g_rx_cache[slot].hi = hi;
    svbox_sigsafe_unlock(&g_rx_cache_lock);
}

void hook_rx_cache_invalidate(uintptr_t addr, size_t len)
{
    if (!len)
        return;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t raw_end = addr + len;
    if (raw_end < addr)
        return;
    uintptr_t hi = (raw_end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo)
        return;
    svbox_sigsafe_lock(&g_rx_cache_lock);
    for (uint32_t i = 0; i < RX_CACHE_SLOTS; i++) {
        if (g_rx_cache[i].hi && g_rx_cache[i].hi > lo && g_rx_cache[i].lo < hi) {
            g_rx_cache[i].lo = 0;
            g_rx_cache[i].hi = 0;
        }
    }
    svbox_sigsafe_unlock(&g_rx_cache_lock);
}

/* ---- Untouched PROT_NONE anonymous reservation tracker ---- */
#define ZERO_ANON_SLOTS 64u
#define ZERO_ANON_MIN   (256u * 1024u)
#define ZERO_ANON_MAX   (512u * 1024u * 1024u)

struct zero_anon_entry {
    uintptr_t lo;
    uintptr_t hi;
};
static struct zero_anon_entry g_zero_anon[ZERO_ANON_SLOTS];
static uint32_t g_zero_anon_active;
static struct svbox_sigsafe_lock g_zero_anon_lock;

void hook_runtime_post_fork(void)
{
    svbox_sigsafe_lock_reset(&g_arena_lock);
    svbox_sigsafe_lock_reset(&g_vma_lock);
    if (__atomic_load_n(&g_vma_seq, __ATOMIC_RELAXED) & 1u)
        __atomic_fetch_add(&g_vma_seq, 1u, __ATOMIC_RELEASE);
    svbox_sigsafe_lock_reset(&g_pool_lock);
    svbox_sigsafe_lock_reset(&g_rx_cache_lock);
    svbox_sigsafe_lock_reset(&g_zero_anon_lock);
}

static void zero_anon_carve_locked(uintptr_t lo, uintptr_t hi)
{
    for (uint32_t i = 0; i < ZERO_ANON_SLOTS; i++) {
        uintptr_t s = g_zero_anon[i].lo;
        uintptr_t e = g_zero_anon[i].hi;
        if (!e || hi <= s || lo >= e)
            continue;
        if (lo <= s && hi >= e) {
            g_zero_anon[i].lo = 0;
            g_zero_anon[i].hi = 0;
            g_zero_anon_active--;
        } else if (lo <= s) {
            g_zero_anon[i].lo = hi;
        } else if (hi >= e) {
            g_zero_anon[i].hi = lo;
        } else {
            /* Split [s, e) -> [s, lo) + [hi, e). */
            g_zero_anon[i].hi = lo;
            for (uint32_t j = 0; j < ZERO_ANON_SLOTS; j++) {
                if (!g_zero_anon[j].hi) {
                    g_zero_anon[j].lo = hi;
                    g_zero_anon[j].hi = e;
                    g_zero_anon_active++;
                    break;
                }
            }
        }
    }
}

void hook_zero_anon_add(uintptr_t addr, size_t len)
{
    if (len < ZERO_ANON_MIN || len > ZERO_ANON_MAX)
        return;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t raw_end = addr + len;
    if (raw_end < addr)
        return;
    uintptr_t hi = (raw_end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo || (size_t)(hi - lo) > ZERO_ANON_MAX)
        return;
    /* Route all future mprotect/munmap in this region to slow_path so any
     * transition out of PROT_NONE is guaranteed to remove/consume it. */
    mem_fp_mark_mprot_slow(lo, (size_t)(hi - lo));
    mem_fp_mark_tracked(lo, (size_t)(hi - lo));
    svbox_sigsafe_lock(&g_zero_anon_lock);
    zero_anon_carve_locked(lo, hi);
    for (uint32_t i = 0; i < ZERO_ANON_SLOTS; i++) {
        if (!g_zero_anon[i].hi) {
            g_zero_anon[i].lo = lo;
            g_zero_anon[i].hi = hi;
            __atomic_store_n(&g_zero_anon_active, g_zero_anon_active + 1u, __ATOMIC_RELEASE);
            break;
        }
    }
    svbox_sigsafe_unlock(&g_zero_anon_lock);
}

void hook_zero_anon_remove(uintptr_t addr, size_t len)
{
    if (!len || !__atomic_load_n(&g_zero_anon_active, __ATOMIC_ACQUIRE))
        return;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t raw_end = addr + len;
    if (raw_end < addr)
        return;
    uintptr_t hi = (raw_end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo)
        return;
    svbox_sigsafe_lock(&g_zero_anon_lock);
    zero_anon_carve_locked(lo, hi);
    __atomic_store_n(&g_zero_anon_active, g_zero_anon_active, __ATOMIC_RELEASE);
    svbox_sigsafe_unlock(&g_zero_anon_lock);
}

int hook_zero_anon_consume(uintptr_t addr, size_t len)
{
    if (!len || !__atomic_load_n(&g_zero_anon_active, __ATOMIC_ACQUIRE))
        return 0;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t raw_end = addr + len;
    if (raw_end < addr)
        return 0;
    uintptr_t hi = (raw_end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo)
        return 0;
    int covered = 0;
    svbox_sigsafe_lock(&g_zero_anon_lock);
    for (uint32_t i = 0; i < ZERO_ANON_SLOTS; i++) {
        uintptr_t s = g_zero_anon[i].lo;
        uintptr_t e = g_zero_anon[i].hi;
        if (e && lo >= s && hi <= e) {
            covered = 1;
            break;
        }
    }
    zero_anon_carve_locked(lo, hi);
    __atomic_store_n(&g_zero_anon_active, g_zero_anon_active, __ATOMIC_RELEASE);
    svbox_sigsafe_unlock(&g_zero_anon_lock);
    return covered;
}

int install_hook(void *target_base, size_t target_size, void *payload_entry, size_t payload_size)
{
    (void)payload_size;
    long rc = install_hook_prot(target_base, target_size, payload_entry, PROT_READ | PROT_EXEC);
    return rc > 0 ? (int)rc : 0;
}
