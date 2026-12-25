/* SPDX-License-Identifier: MIT */
/* Stage 1: O(1) 1 MiB-granule bitmap control block for entry.S memory fast paths. */
#ifndef PAYLOAD_MEM_FASTPATH_H
#define PAYLOAD_MEM_FASTPATH_H

#include <stddef.h>
#include <stdint.h>

#define MEM_FP_BM_BITS   4096u
#define MEM_FP_BM_WORDS  (MEM_FP_BM_BITS / 64u)

struct svbox_mem_fastpath {
    uint32_t enabled;                         /* +0 */
    uint32_t offline_pending;                 /* +4 */
    uint64_t mprot_slow_bm[MEM_FP_BM_WORDS];  /* +8   (512 B): protected U lazy_exec U verified_rx */
    uint64_t munmap_slow_bm[MEM_FP_BM_WORDS]; /* +520 (512 B): mprot_slow U vma_track U file_priv U pool_track */
};

extern struct svbox_mem_fastpath g_mem_fastpath;

static inline void mem_fp_bm_mark(uint64_t bm[MEM_FP_BM_WORDS], uintptr_t lo, size_t len)
{
    if (!len)
        return;
    uintptr_t hi = lo + len;
    if (hi < lo)
        hi = ~(uintptr_t)0;
    uint64_t start_mb = (uint64_t)(lo >> 20);
    uint64_t end_mb = (uint64_t)((hi - 1u) >> 20);
    if (end_mb - start_mb >= MEM_FP_BM_BITS) {
        for (uint32_t w = 0; w < MEM_FP_BM_WORDS; w++)
            __atomic_store_n(&bm[w], ~0ULL, __ATOMIC_RELEASE);
        return;
    }
    for (uint64_t mb = start_mb; mb <= end_mb; mb++) {
        uint32_t b = (uint32_t)(mb & (MEM_FP_BM_BITS - 1u));
        __atomic_fetch_or(&bm[b >> 6], 1ULL << (b & 63u), __ATOMIC_RELEASE);
    }
}

static inline void mem_fp_mark_protected(uintptr_t lo, size_t len)
{
    mem_fp_bm_mark(g_mem_fastpath.mprot_slow_bm, lo, len);
    mem_fp_bm_mark(g_mem_fastpath.munmap_slow_bm, lo, len);
}

static inline void mem_fp_mark_mprot_slow(uintptr_t lo, size_t len)
{
    mem_fp_bm_mark(g_mem_fastpath.mprot_slow_bm, lo, len);
}

static inline void mem_fp_mark_tracked(uintptr_t lo, size_t len)
{
    mem_fp_bm_mark(g_mem_fastpath.munmap_slow_bm, lo, len);
}

static inline void mem_fp_set_offline_pending(uint32_t cnt)
{
    __atomic_store_n(&g_mem_fastpath.offline_pending, cnt, __ATOMIC_RELEASE);
}

void mem_fp_init(void);

#endif /* PAYLOAD_MEM_FASTPATH_H */
