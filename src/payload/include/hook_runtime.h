#ifndef PAYLOAD_HOOK_RUNTIME_H
#define PAYLOAD_HOOK_RUNTIME_H

#include <stddef.h>
#include <stdint.h>

/* Install payload stub on SVC instructions within [target_base, target_base+size). */
int install_hook(void *target_base, size_t target_size, void *payload_entry, size_t payload_size);
/* Same, restoring prot; negative when a site could not be covered (then
 * nothing is patched and the caller must not leave the range executable). */
long install_hook_prot(void *target_base, size_t target_size, void *payload_entry, int prot);
/* For a range copied from fd at file_off: only code sections are scanned. */
long install_hook_file(void *target_base, size_t target_size, void *payload_entry, int prot,
                       int fd, unsigned long file_off);
/* Whether [addr, addr + len) touches loader, payload or stub-island memory. */
int hook_protected_overlap(uintptr_t addr, size_t len);
/* Whether [addr, addr + len) overlaps fixed-address loader/payload runtime VMAs. */
int hook_fixed_runtime_overlap(uintptr_t addr, size_t len);
/* Register/unregister an internal runtime mapping so guest mm calls cannot
 * touch it while active and /proc/self/maps omits it. */
int hook_note_internal(uintptr_t base, size_t len);
void hook_unnote_internal(uintptr_t base, size_t len);
/* Allocate/free svbox internal mappings inside the pre-reserved high VA arena
 * (>4 GiB) when active, falling back to plain mmap/munmap otherwise. */
long svbox_internal_mmap(size_t len, int prot, int flags, int fd, long off);
void svbox_internal_munmap(void *addr, size_t len);
/* Reclaim pooled stub-island pages associated with an unmapped code range. */
void hook_on_munmap(uintptr_t addr, size_t len);
/* Verified-clean JIT RX cache (skips redundant rescan when no PROT_WRITE intervened). */
int  hook_rx_cache_check(uintptr_t addr, size_t len);
void hook_rx_cache_add(uintptr_t addr, size_t len);
void hook_rx_cache_invalidate(uintptr_t addr, size_t len);
/* Untouched PROT_NONE anonymous reservation tracker (avoids faulting in never-written
 * zero pages when V8/JIT commits PROT_NONE -> RWX/RX via mprotect). */
void hook_zero_anon_add(uintptr_t addr, size_t len);
void hook_zero_anon_remove(uintptr_t addr, size_t len);
int  hook_zero_anon_consume(uintptr_t addr, size_t len);

/* Track file-backed executable mappings copied into anonymous pages so
 * /proc/self/maps and /proc/self/smaps report their original paths/offsets. */
struct vma_info {
    uintptr_t start;
    uintptr_t end;
    uint64_t  file_off;
    uint64_t  dev;
    uint64_t  ino;
    int       is_guest_path; /* 1 = already guest path, 0 = host path to map */
    int       is_exec_copy;  /* 1 = anonymous copy of a file-backed exec VMA */
    char      path[256];
};
void vma_track_add(uintptr_t start, size_t len, uint64_t file_off, int fd);
void vma_track_add_host(uintptr_t start, size_t len, uint64_t file_off,
                        uint64_t dev, uint64_t ino, const char *host_path);
void vma_track_add_guest(uintptr_t start, size_t len, uint64_t file_off,
                         uint64_t dev, uint64_t ino, const char *guest_path);
void vma_track_remove(uintptr_t start, size_t len);
int  vma_track_lookup(uintptr_t start, uintptr_t end, struct vma_info *out);
int  vma_track_next_entry(uintptr_t start, uintptr_t end, struct vma_info *out);
int  vma_track_next_overlap(uintptr_t start, uintptr_t end,
                            uintptr_t *ov_lo, uintptr_t *ov_hi);
uintptr_t vma_track_find_elf_base(uintptr_t text_lo, size_t text_len,
                                  uint64_t text_file_off, int fd);

#endif /* PAYLOAD_HOOK_RUNTIME_H */
