/* SPDX-License-Identifier: MIT */
/* Generic unsigned executable mapping capture, strict deny logging, shared
 * memfd arena, and freestanding in-process bridge dispatch. */
#ifndef SVBOX_HYBRID_EXEC_H
#define SVBOX_HYBRID_EXEC_H

#include <stddef.h>
#include <stdint.h>

#define SVBOX_HYBRID_API_VERSION 1u

#define HYBRID_OP_INIT            0
#define HYBRID_OP_FAULT           1
#define HYBRID_OP_RANGE_ADD       2
#define HYBRID_OP_RANGE_DEL       3
#define HYBRID_OP_TRANSLATE_FAULT 4

struct hybrid_exec_range {
    uintptr_t lo;
    uintptr_t hi;
    uint64_t file_off;
    uintptr_t elf_base;
    char path[256];
};

struct svbox_hybrid_host_api {
    uint32_t version;
    uint32_t flags;
    long (*raw_syscall)(long nr, long a1, long a2, long a3, long a4, long a5, long a6);
    long (*dispatch_guest_syscall)(long nr, long a[6]);
    int (*find_range)(uintptr_t pc, struct hybrid_exec_range *out);
    int (*get_arena)(int *memfd_out, uintptr_t *base_out, size_t *size_out);
    void (*log_event)(const char *tag, const char *path, uint64_t a, uint64_t b);
    const char *rpc_sock_path;
    void (*bind_live_cpu)(uint64_t *sp_ptr, const uint64_t *regs_ptr,
                          uint64_t **prev_sp_out, const uint64_t **prev_regs_out);
};

int hybrid_exec_active(void);
void hybrid_exec_add(uintptr_t lo, size_t len, uint64_t file_off, int fd, const char *path);
void hybrid_exec_remove(uintptr_t lo, size_t len);
int hybrid_exec_find(uintptr_t pc, struct hybrid_exec_range *out);
int hybrid_exec_overlaps(uintptr_t lo, size_t len);
int hybrid_exec_next_overlap(uintptr_t start, uintptr_t end,
                             uintptr_t *ov_lo, uintptr_t *ov_hi);
void hybrid_exec_log_deny(const char *guest_path, uint64_t off, uint64_t len);
void hybrid_exec_log_event(const char *tag, const char *path, uint64_t a, uint64_t b);
int hybrid_exec_handle_sigsegv(int sig, void *info_p, void *uctx_p);
int hybrid_exec_translate_bridge_fault(void *uctx_p);
void hybrid_exec_ensure_sigsegv(void);

/* Generic naturally-aligned low-VA shared memfd arena management. */
void hybrid_arena_on_uid_change(uint32_t eff_uid);
void hybrid_arena_clone_finish(unsigned long flags, long result);
int hybrid_arena_is_active(void);
int hybrid_arena_contains(uintptr_t addr, size_t len);
int hybrid_arena_has_allocated(uintptr_t addr, size_t len);
long hybrid_arena_mmap_anon(uintptr_t hint, size_t len, int prot, int flags);
long hybrid_arena_mmap_file(uintptr_t hint, size_t len, int prot, int flags,
                            int fd, uint64_t file_off);
int hybrid_arena_munmap(uintptr_t addr, size_t len, long *rc_out);
int hybrid_arena_madvise(uintptr_t addr, size_t len, int advice, long *rc_out);

#endif
