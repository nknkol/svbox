/* SPDX-License-Identifier: MIT */
#include <stddef.h>
#include "config.h"
#include "mem_fastpath.h"

_Static_assert(offsetof(payload_config_t, guard) == 0,
               "entry.S reads g_payload_config.guard at offset 0");
_Static_assert(offsetof(struct svbox_mem_fastpath, enabled) == 0 &&
               offsetof(struct svbox_mem_fastpath, offline_pending) == 4 &&
               offsetof(struct svbox_mem_fastpath, mprot_slow_bm) == 8 &&
               offsetof(struct svbox_mem_fastpath, munmap_slow_bm) == 520,
               "entry.S mem_fastpath struct offsets");

/* Filled in by the loader (located through the payload header). */
payload_config_t g_payload_config;
struct svbox_mem_fastpath g_mem_fastpath __attribute__((aligned(64)));

extern char __ehdr_start[], _end[];

void mem_fp_init(void)
{
    const payload_config_t *cfg = &g_payload_config;
    uintptr_t p_lo = (uintptr_t)__ehdr_start;
    uintptr_t p_hi = ((uintptr_t)_end + 4095u) & ~(uintptr_t)4095u;
    if (p_hi > p_lo)
        mem_fp_mark_protected(p_lo, (size_t)(p_hi - p_lo));
    for (uint32_t i = 0; i < cfg->protected_count && i < 64u; i++) {
        uint64_t s = cfg->protected_ranges[i][0];
        uint64_t e = cfg->protected_ranges[i][1];
        if (e > s)
            mem_fp_mark_protected((uintptr_t)s, (size_t)(e - s));
    }
    for (uint32_t i = 0; i < cfg->init_vma_count && i < CONFIG_MAX_INIT_VMAS; i++) {
        uint64_t s = cfg->init_vmas[i].start;
        uint64_t e = cfg->init_vmas[i].end;
        if (e > s)
            mem_fp_mark_tracked((uintptr_t)s, (size_t)(e - s));
    }
    uint32_t en = (cfg->guard < GUARD_FILES && !cfg->isolate &&
                   cfg->ro_exec_policy == 0 && cfg->hybrid_arena_gb == 0) ? 1u : 0u;
    __atomic_store_n(&g_mem_fastpath.enabled, en, __ATOMIC_RELEASE);
}

int svbox_userspace_exec_enabled(void)
{
    return g_payload_config.userspace_exec != 0;
}
