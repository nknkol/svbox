/* SPDX-License-Identifier: MIT */
/* Syscall hooking of the initial images (stub_island.h): the loader side
 * of the island primitives, and the islands to protect later. */
#include <asm/unistd.h>
#include "loader.h"
#include "stub_island.h"

long island_mmap(uintptr_t addr, size_t len, int prot, int flags)
{
	return z_syscall(__NR_mmap, addr, len, prot, flags, -1, 0);
}
long island_munmap(uintptr_t addr, size_t len)
{
	return z_syscall(__NR_munmap, addr, len);
}
long island_mprotect(uintptr_t addr, size_t len, int prot)
{
	return mprotect_exec((void *)addr, len, prot);
}
long island_pread(int fd, void *buf, size_t len, long offset)
{
	return z_syscall(__NR_pread64, fd, buf, len, offset);
}

static long svc_cache_openat(const char *path, int flags, int mode)
{
	return z_syscall(__NR_openat, AT_FDCWD, path, flags, mode);
}
static long svc_cache_fstat(int fd, void *st_buf)
{
	return z_syscall(__NR_fstat, fd, st_buf);
}
static long svc_cache_ftruncate(int fd, long len)
{
	return z_syscall(__NR_ftruncate, fd, len);
}
static long svc_cache_mmap_shared(int fd, size_t len)
{
	return z_syscall(__NR_mmap, 0, len, PROT_READ | PROT_WRITE, 0x01 /* MAP_SHARED */, fd, 0);
}
static long svc_cache_munmap(void *addr, size_t len)
{
	return z_syscall(__NR_munmap, addr, len);
}
static long svc_cache_close(int fd)
{
	return z_syscall(__NR_close, fd);
}
static int svc_cache_note_protected(uintptr_t base, size_t len)
{
	/* Loader unmaps the temporary cache mapping before jumping to guest. */
	(void)base;
	(void)len;
	return 0;
}

#include "svc_cache.h"

static int g_section_scan;
static const char *g_hook_scratch;
void hook_set_section_scan(int enabled) { g_section_scan = enabled; }
void hook_set_scratch(const char *scratch_dir)
{
	g_hook_scratch = (scratch_dir && scratch_dir[0]) ? scratch_dir : NULL;
}
void hook_release_cache(void)
{
	if (g_svc_cache_ptr) {
		svc_cache_munmap(g_svc_cache_ptr, SVC_CACHE_BYTES);
		g_svc_cache_ptr = NULL;
	}
	g_svc_cache_state = 0;
}

/* Islands made for the initial images; copied into the payload config. */
uint64_t g_loader_islands[64][2];
unsigned g_loader_island_count;
int island_note(uintptr_t base, size_t len)
{
	/* The payload config holds 63 islands next to the loader image. */
	if (g_loader_island_count >= 63)
		return -1;
	g_loader_islands[g_loader_island_count][0] = base;
	g_loader_islands[g_loader_island_count][1] = base + len;
	g_loader_island_count++;
	return 0;
}

/* Out-of-range (+/-128 MiB) svc #0 sites replaced with BRK #0x5B00 during
 * initial ELF loading; transferred to payload_config_t and unmapped during
 * SVBOX_PR_BOOTSTRAP. */
uint64_t g_loader_brk_buf;
uint32_t g_loader_brk_count;
uint32_t g_loader_brk_bytes;

static int loader_brk_cb(uintptr_t site_va, void *ctx)
{
	(void)ctx;
	uint32_t cap = g_loader_brk_bytes / (uint32_t)sizeof(uint64_t);
	if (g_loader_brk_count >= cap) {
		uint32_t new_bytes = g_loader_brk_bytes ? g_loader_brk_bytes * 2u : 4096u;
		long mem = island_mmap(0, new_bytes, PROT_READ | PROT_WRITE,
				       MAP_PRIVATE | MAP_ANONYMOUS);
		if (mem < 0 && mem > -4096)
			return -12;
		if (g_loader_brk_buf) {
			z_memcpy((void *)(uintptr_t)mem, (const void *)(uintptr_t)g_loader_brk_buf,
				 (size_t)g_loader_brk_count * sizeof(uint64_t));
			island_munmap((uintptr_t)g_loader_brk_buf, g_loader_brk_bytes);
		}
		g_loader_brk_buf = (uint64_t)(uintptr_t)mem;
		g_loader_brk_bytes = new_bytes;
	}
	uint64_t *arr = (uint64_t *)(uintptr_t)g_loader_brk_buf;
	arr[g_loader_brk_count++] = (uint64_t)site_va;
	return 0;
}

void hook_reserve_lazy_islands(uintptr_t seg_lo, uintptr_t seg_hi, size_t seg_size,
			       uint64_t *before_base, uint64_t *before_size,
			       uint64_t *after_base, uint64_t *after_size)
{
	*before_base = 0;
	*before_size = 0;
	*after_base = 0;
	*after_size = 0;
	size_t isz = (seg_size >= (64ul << 20)) ? (1ul << 20) : (256ul << 10);
	struct island after = {0, 0, 0}, before = {0, 0, 0};
	island_place_prot(&after, seg_lo, seg_hi, isz, 1, PROT_NONE);
	if (seg_size > (120ul << 20) || !after.base)
		island_place_prot(&before, seg_lo, seg_hi, isz, -1, PROT_NONE);
	if (after.base) {
		*after_base = (uint64_t)after.base;
		*after_size = (uint64_t)after.size;
	}
	if (before.base) {
		*before_base = (uint64_t)before.base;
		*before_size = (uint64_t)before.size;
	}
}

long install_hook_file(void *target_base, size_t target_size, void *payload_entry, int prot,
		       int fd, unsigned long file_off)
{
	if (!payload_entry || !target_base || !target_size)
		return 0;

	struct svc_cache_map *cache = NULL;
	struct svc_cache_key key;
	int has_key = 0;
	uint32_t cached_sites[1024];

	if (g_hook_scratch && fd >= 0) {
		cache = svc_cache_get(g_hook_scratch);
		if (cache && svc_cache_key_from_fd(fd, (uint64_t)file_off, target_size, &key) == 0) {
			has_key = 1;
			uint32_t hit_cnt = 0;
			if (svc_cache_lookup(cache, &key, cached_sites, 1024u, &hit_cnt)) {
				if (hit_cnt == 0)
					return 0;
				long hrc = island_hook_sites_hybrid((uintptr_t)target_base, target_size,
								    (uintptr_t)payload_entry,
								    PROT_READ | PROT_WRITE, prot,
								    cached_sites, hit_cnt,
								    loader_brk_cb, NULL);
				if (hrc < 0)
					z_printf("[loader] cannot cover syscalls in %p (+%lu): %ld\n",
						 target_base, (unsigned long)target_size, hrc);
				return hrc;
			}
		}
	}

	struct island_code code[ISLAND_CODE_MAX];
	/* Section headers do not limit control flow: only with the seccomp
	 * backstop catching anything skipped may scanning trust them. */
	int ranges = g_section_scan ? island_code_ranges(fd, file_off, target_size, code) : 0;
	if (ranges < 0) {
		if (has_key)
			svc_cache_store(cache, &key, NULL, 0);
		return 0;
	}
	/* Nothing runs this code yet: patch through a read-write view. */
	size_t found_sites = 0;
	long rc = island_hook_code_hybrid((uintptr_t)target_base, target_size, (uintptr_t)payload_entry,
					  PROT_READ | PROT_WRITE, prot, code, ranges,
					  has_key ? cached_sites : NULL, 1024u, &found_sites,
					  loader_brk_cb, NULL);
	if (rc >= 0 && has_key && found_sites <= 1024u)
		svc_cache_store(cache, &key, cached_sites, found_sites);
	if (rc < 0)
		z_printf("[loader] cannot cover syscalls in %p (+%lu): %ld\n",
			 target_base, (unsigned long)target_size, rc);
	return rc;
}
