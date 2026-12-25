/* SPDX-License-Identifier: MIT */
/* Lightweight zero-default-overhead svc runtime hotspot profiler (Stage 0). */
#ifndef PAYLOAD_PROF_H
#define PAYLOAD_PROF_H

#include <stddef.h>
#include <stdint.h>

#define SVBOX_PROF_MAGIC  0x50524F46u /* "PROF" */
#define SVBOX_PROF_MAX_NR 512u

struct svbox_prof_state {
    uint32_t magic;      /* +0 */
    int32_t  pid;        /* +4 */
    uint64_t freq_hz;    /* +8 */
    uint64_t mem_fast_hits[4]; /* +16 (entry.S): 0:mmap, 1:mprotect, 2:madvise, 3:munmap */
    uint64_t fast_count[SVBOX_PROF_MAX_NR + 1];   /* +48 (entry.S) */
    uint64_t slow_count[SVBOX_PROF_MAX_NR + 1];
    uint64_t slow_ticks[SVBOX_PROF_MAX_NR + 1];
    uint64_t sigsys_count[SVBOX_PROF_MAX_NR + 1];
    uint64_t sigsys_ticks[SVBOX_PROF_MAX_NR + 1];
    uint64_t brk_count[SVBOX_PROF_MAX_NR + 1];
    uint64_t brk_ticks[SVBOX_PROF_MAX_NR + 1];
    uint64_t lazy_fault_chunks;
    uint64_t lazy_fault_bytes;
    uint64_t lazy_fault_ticks;
    uint64_t vfs_ro_hit;
    uint64_t vfs_ro_miss;
    uint64_t vfs_neg_hit;
    uint64_t vfs_link_hit;
    uint64_t vfs_link_miss;
    uint64_t start_ticks;
    volatile int flushed;
};

static inline uint64_t prof_cntvct(void)
{
    uint64_t v = 0;
#ifdef __aarch64__
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v));
#endif
    return v;
}

static inline uint64_t prof_cntfrq(void)
{
    uint64_t v = 0;
#ifdef __aarch64__
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
#endif
    return v ? v : 1000000000ULL;
}

#ifdef PAYLOAD_BUILD
extern struct svbox_prof_state *g_prof_state;

uint64_t prof_init(void);
void prof_post_fork(void);
void prof_flush(const char *reason);
void prof_flush_exit(void);
void prof_reset_flushed(void);

static inline int prof_enabled(void)
{
    return __builtin_expect(__atomic_load_n(&g_prof_state, __ATOMIC_RELAXED) != NULL, 0);
}

static inline uint32_t prof_bucket(long nr)
{
    return ((unsigned long)nr < SVBOX_PROF_MAX_NR) ? (uint32_t)nr : SVBOX_PROF_MAX_NR;
}

static inline void prof_record_slow(long nr, uint64_t ticks)
{
    struct svbox_prof_state *p = __atomic_load_n(&g_prof_state, __ATOMIC_RELAXED);
    if (__builtin_expect(p != NULL, 0)) {
        uint32_t b = prof_bucket(nr);
        __atomic_fetch_add(&p->slow_count[b], 1ULL, __ATOMIC_RELAXED);
        __atomic_fetch_add(&p->slow_ticks[b], ticks, __ATOMIC_RELAXED);
    }
}

static inline void prof_record_brk(long nr, uint64_t ticks)
{
    struct svbox_prof_state *p = __atomic_load_n(&g_prof_state, __ATOMIC_RELAXED);
    if (__builtin_expect(p != NULL, 0)) {
        uint32_t b = prof_bucket(nr);
        __atomic_fetch_add(&p->brk_count[b], 1ULL, __ATOMIC_RELAXED);
        __atomic_fetch_add(&p->brk_ticks[b], ticks, __ATOMIC_RELAXED);
    }
}

static inline void prof_record_lazy_fault(size_t bytes, uint64_t ticks)
{
    struct svbox_prof_state *p = __atomic_load_n(&g_prof_state, __ATOMIC_RELAXED);
    if (__builtin_expect(p != NULL, 0)) {
        __atomic_fetch_add(&p->lazy_fault_chunks, 1ULL, __ATOMIC_RELAXED);
        __atomic_fetch_add(&p->lazy_fault_bytes, (uint64_t)bytes, __ATOMIC_RELAXED);
        __atomic_fetch_add(&p->lazy_fault_ticks, ticks, __ATOMIC_RELAXED);
    }
}

static inline void prof_record_vfs_ro(int hit, int is_neg)
{
    struct svbox_prof_state *p = __atomic_load_n(&g_prof_state, __ATOMIC_RELAXED);
    if (__builtin_expect(p != NULL, 0)) {
        if (hit) {
            __atomic_fetch_add(&p->vfs_ro_hit, 1ULL, __ATOMIC_RELAXED);
            if (is_neg)
                __atomic_fetch_add(&p->vfs_neg_hit, 1ULL, __ATOMIC_RELAXED);
        } else {
            __atomic_fetch_add(&p->vfs_ro_miss, 1ULL, __ATOMIC_RELAXED);
        }
    }
}

static inline void prof_record_vfs_link(int hit)
{
    struct svbox_prof_state *p = __atomic_load_n(&g_prof_state, __ATOMIC_RELAXED);
    if (__builtin_expect(p != NULL, 0)) {
        if (hit)
            __atomic_fetch_add(&p->vfs_link_hit, 1ULL, __ATOMIC_RELAXED);
        else
            __atomic_fetch_add(&p->vfs_link_miss, 1ULL, __ATOMIC_RELAXED);
    }
}
#endif /* PAYLOAD_BUILD */

#endif /* PAYLOAD_PROF_H */
