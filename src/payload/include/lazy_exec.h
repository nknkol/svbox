/* SPDX-License-Identifier: MIT */
/* Stage 2: Unified lazy demand-paged exec loading (PROT_NONE + SIGSEGV)
 * and BL / out-of-range BRK (SIGTRAP) hybrid zero-seccomp interception. */
#ifndef PAYLOAD_LAZY_EXEC_H
#define PAYLOAD_LAZY_EXEC_H

#include <stddef.h>
#include <stdint.h>

extern int g_lazy_seg_active;
extern uintptr_t g_lazy_min_lo;
extern uintptr_t g_lazy_max_hi;

extern int g_brk_active;
extern uintptr_t g_brk_min_va;
extern uintptr_t g_brk_max_va;

static inline int lazy_exec_active(void)
{
    return __atomic_load_n(&g_lazy_seg_active, __ATOMIC_ACQUIRE) != 0;
}

static inline int brk_intercept_active(void)
{
    return __atomic_load_n(&g_brk_active, __ATOMIC_ACQUIRE) != 0;
}

static inline int lazy_exec_maybe_fault(uintptr_t addr)
{
    if (__builtin_expect(!__atomic_load_n(&g_lazy_seg_active, __ATOMIC_ACQUIRE), 1))
        return 0;
    return addr >= __atomic_load_n(&g_lazy_min_lo, __ATOMIC_RELAXED) &&
           addr <  __atomic_load_n(&g_lazy_max_hi, __ATOMIC_RELAXED);
}

static inline int brk_intercept_maybe_trap(uintptr_t pc)
{
    if (__builtin_expect(!__atomic_load_n(&g_brk_active, __ATOMIC_ACQUIRE), 1))
        return 0;
    return (pc & 3ul) == 0 &&
           pc >= __atomic_load_n(&g_brk_min_va, __ATOMIC_RELAXED) &&
           pc <  __atomic_load_n(&g_brk_max_va, __ATOMIC_RELAXED);
}

void lazy_exec_init_from_config(void);
uint32_t lazy_exec_threshold_bytes(void);
uint32_t lazy_exec_default_chunk_shift(void);
int  lazy_exec_enabled_for_len(size_t len);

/* Dynamic dlopen / mmap(PROT_EXEC, MAP_PRIVATE, fd) lazy mapping.
 * Returns mapped VA >= 0 on success, or -ENOSYS to fall back to eager copy. */
long lazy_exec_map_file(const long a[6]);

/* Shared file-backed RX mapping with per-page svc #0 anonymous overlay for
 * small (< lazy threshold) read-only executable file mappings (e.g. .so files).
 * Returns mapped VA >= 0 on success, or -ENOSYS to fall back to anonymous copy. */
long lazy_exec_map_shared_eager(const long a[6]);

/* Internal shared_rx_fd protection against guest close/dup3/close_range. */
int  lazy_exec_has_reserved_fds(void);
int  lazy_exec_fd_is_reserved(int fd);
int  lazy_exec_collect_reserved_fds(int *out, int cap);

/* Materialize all unloaded chunks overlapping [addr, addr+len) before mprotect/mremap. */
void lazy_exec_materialize(uintptr_t addr, size_t len);

/* Materialize any unloaded boundary chunks that are only partially covered by
 * [addr, addr+len) before munmap/MAP_FIXED overwrites part of a lazy segment. */
void lazy_exec_materialize_partial(uintptr_t addr, size_t len);

/* Cold-path -EFAULT recovery: materialize any unloaded lazy-exec chunks
 * referenced by syscall arguments (e.g. .rodata/literal-pool pointers passed
 * directly to kernel copy_from_user). Returns 1 if any chunk became ready. */
int  lazy_exec_fix_efault(long nr, const long a[6]);

/* Remove lazy segments and BRK sites overlapping [addr, addr+len) on munmap/MAP_FIXED. */
void lazy_exec_remove(uintptr_t addr, size_t len);

/* Reset in-flight LOADING chunks and locks in a forked child. */
void lazy_exec_post_fork(void);

/* Register/query BRK interception sites. */
int  brk_site_add(uintptr_t site);
int  brk_site_contains(uintptr_t site);
void brk_sites_remove(uintptr_t addr, size_t len);

/* Fault handlers called from integrity.c:svbox_fault_handler.
 * Return 1 if handled internally, 0 to forward to guest handler. */
int  lazy_exec_handle_sigsegv(int sig, void *info_p, void *uctx_p);
int  brk_handle_sigtrap(int sig, void *info_p, void *uctx_p);

/* Installed by integrity.c to wrap/protect SIGSEGV (11) or SIGTRAP (5). */
void integrity_ensure_fault_signal(int sig);

#endif /* PAYLOAD_LAZY_EXEC_H */
