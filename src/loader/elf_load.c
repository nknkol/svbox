/* SPDX-License-Identifier: MIT */
/* ELF images: the guest program and its interpreter (copied, hooked, then
 * made executable), and the payload (embedded, or --payload). */
#include <asm/unistd.h>
#include <errno.h>
#include <fcntl.h>
#include "loader.h"
#include "elf_abi.h"
#include "arch.h"

#define PFLAGS(x) ((((x) & PF_R) ? PROT_READ : 0) | \
		   (((x) & PF_W) ? PROT_WRITE : 0) | \
		   (((x) & PF_X) ? PROT_EXEC : 0))

extern unsigned char _binary_payload_payload_bin_start[];
extern unsigned char _binary_payload_payload_bin_end[];
int g_loader_no_inline_patch = 0;
int g_loader_seccomp_backstop = 0;
int g_loader_direct_exec_map = 0;
int g_loader_replace_payload = 0;
int g_loader_ro_exec_policy = 0;
uint32_t g_loader_lazy_disabled = 0;
uint32_t g_loader_shared_rx_disabled = 0;
uint32_t g_loader_lazy_thresh = 1u * 1024u * 1024u;
uint32_t g_loader_lazy_chunk_shift = 17u;
struct init_lazy_seg g_loader_lazy_segs[CONFIG_MAX_INIT_LAZY_SEGS];
unsigned g_loader_lazy_count = 0;

int platform_is_harmonyos(void)
{
	static int cached = -1;
	if (cached < 0) {
		char u[6][65];
		cached = z_syscall(__NR_uname, u) >= 0 &&
			(z_strncmp(u[0], "HarmonyOS", sizeof("HarmonyOS")) == 0 ||
			 z_strncmp(u[0], "HongMeng", 8) == 0);
	}
	return cached;
}

static int loader_parse_hex_u64(const char **pp, uint64_t *out)
{
	const char *p = *pp;
	uint64_t v = 0;
	int any = 0;
	while (*p) {
		unsigned d;
		if (*p >= '0' && *p <= '9') d = (unsigned)(*p - '0');
		else if (*p >= 'a' && *p <= 'f') d = (unsigned)(*p - 'a' + 10);
		else if (*p >= 'A' && *p <= 'F') d = (unsigned)(*p - 'A' + 10);
		else break;
		v = (v << 4) | d;
		any = 1;
		p++;
	}
	if (!any) return 0;
	*pp = p;
	*out = v;
	return 1;
}

/* Returns: 1 if [want_lo, want_hi) overlaps any VMA in /proc/self/maps,
 *          0 if confirmed free,
 *         -1 if /proc/self/maps could not be opened. */
static int loader_va_overlaps(uintptr_t want_lo, uintptr_t want_hi)
{
	int fd = z_open("/proc/self/maps", O_RDONLY);
	if (fd < 0)
		return -1;
	char buf[4096];
	char line[256];
	size_t lpos = 0;
	int overlap = 0;
	for (;;) {
		ssize_t n = z_read(fd, buf, sizeof(buf));
		if (n <= 0)
			break;
		for (ssize_t i = 0; i < n; i++) {
			char c = buf[i];
			if (c == '\n') {
				line[lpos] = '\0';
				const char *p = line;
				uint64_t lo = 0, hi = 0;
				if (loader_parse_hex_u64(&p, &lo) && *p == '-') {
					p++;
					if (loader_parse_hex_u64(&p, &hi) &&
					    hi > (uint64_t)want_lo && lo < (uint64_t)want_hi) {
						overlap = 1;
						break;
					}
				}
				lpos = 0;
			} else if (lpos + 1 < sizeof(line)) {
				line[lpos++] = c;
			}
		}
		if (overlap)
			break;
	}
	if (!overlap && lpos > 0) {
		line[lpos] = '\0';
		const char *p = line;
		uint64_t lo = 0, hi = 0;
		if (loader_parse_hex_u64(&p, &lo) && *p == '-') {
			p++;
			if (loader_parse_hex_u64(&p, &hi) &&
			    hi > (uint64_t)want_lo && lo < (uint64_t)want_hi)
				overlap = 1;
		}
	}
	z_close(fd);
	return overlap;
}

/* MAP_FIXED_NOREPLACE with safe fallback for kernels (e.g. HarmonyOS 6.1.0 / API 23)
 * that reject flag 0x100000 with -ENOSYS / -EINVAL / -EOPNOTSUPP. */
void *loader_mmap_fixed_noreplace(void *addr, size_t len, int prot, int extra_flags, int fd, off_t off)
{
	void *r = z_mmap(addr, len, prot, extra_flags | MAP_FIXED_NOREPLACE_, fd, off);
	if (r != (void *)-1) {
		if (r == addr)
			return r;
		z_munmap(r, len);
		z_errno = EEXIST;
		return (void *)-1;
	}
	if (z_errno != ENOSYS && z_errno != EINVAL && z_errno != EOPNOTSUPP)
		return (void *)-1;

	uintptr_t lo = (uintptr_t)addr;
	uintptr_t hi = lo + len;
	if (hi < lo) {
		z_errno = EINVAL;
		return (void *)-1;
	}
	int ov = loader_va_overlaps(lo, hi);
	if (ov > 0) {
		z_errno = EEXIST;
		return (void *)-1;
	}
	r = z_mmap(addr, len, prot, extra_flags, fd, off);
	if (r == addr)
		return r;
	if (r != (void *)-1)
		z_munmap(r, len);
	if (ov < 0) {
		z_errno = EEXIST;
		return (void *)-1;
	}
	if (loader_va_overlaps(lo, hi) != 0) {
		z_errno = EEXIST;
		return (void *)-1;
	}
	r = z_mmap(addr, len, prot, extra_flags | MAP_FIXED, fd, off);
	if (r != (void *)-1 && r != addr) {
		z_munmap(r, len);
		z_errno = EEXIST;
		return (void *)-1;
	}
	return r;
}

/* Try direct mprotect first: with HarmonyOS ALLOW_WRITABLE_CODE_MEMORY granted,
 * anonymous RX transitions succeed directly with zero PR_HM_JIT syscalls and
 * zero cross-process contention. Fall back to the PR_HM_JIT window + retry loop
 * only if the kernel denies direct PROT_EXEC (e.g. without ACL permission). */
int mprotect_exec(void *addr, size_t len, int prot)
{
	int rc = z_mprotect(addr, len, prot);
	if (rc == 0)
		return 0;
	if (!(prot & PROT_EXEC) || !platform_is_harmonyos())
		return rc;
	for (int attempt = 0; attempt < 32; attempt++) {
		z_prctl(PR_HM_JIT, 0, 0);
		rc = z_mprotect(addr, len, prot);
		z_prctl(PR_HM_JIT, 0, 1);
		if (rc == 0)
			break;
		z_syscall(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
	}
	return rc;
}

unsigned long g_payload_lo, g_payload_hi;
struct init_vma g_loader_vmas[CONFIG_MAX_INIT_VMAS];
unsigned g_loader_vma_count;
unsigned g_loader_vma_is_interp;

/* The whole layout is checked before anything is mapped: header and
 * program table within the file, each loadable segment's file range within
 * the file and no larger than its memory, no address overflow, a fixed
 * image above the null guard, and a bounded PT_INTERP. */
#define ELF_MAX_VA (1ul << 47)
static unsigned long file_size(int fd, const char *file)
{
	struct stat st;
	/* fstat, not fstatat: the guest filter refuses path calls. */
	if (z_syscall(__NR_fstat, fd, &st) < 0)
		z_errx(1, "can't stat %s", file);
	return (unsigned long)st.st_size;
}

void elf_read_headers(int fd, Elf_Ehdr *ehdr, Elf_Phdr *phdr, const char *file)
{
	const unsigned char *id = ehdr->e_ident;
	if (z_read(fd, ehdr, sizeof(*ehdr)) != sizeof(*ehdr))
		z_errx(1, "can't read ELF header %s", file);
	if (id[EI_MAG0] != ELFMAG0 || id[EI_MAG1] != ELFMAG1 || id[EI_MAG2] != ELFMAG2 ||
	    id[EI_MAG3] != ELFMAG3 || id[EI_CLASS] != ELFCLASS || id[EI_VERSION] != EV_CURRENT ||
	    (ehdr->e_type != ET_EXEC && ehdr->e_type != ET_DYN))
		z_errx(1, "bogus ELF header %s", file);
	unsigned long size = file_size(fd, file);
	if (ehdr->e_phentsize != sizeof(Elf_Phdr) || !ehdr->e_phnum ||
	    ehdr->e_phnum > ELF_MAX_PHNUM || ehdr->e_phoff > size ||
	    size - ehdr->e_phoff < (unsigned long)ehdr->e_phnum * sizeof(Elf_Phdr))
		z_errx(1, "bogus program header table %s", file);
	ssize_t len = (ssize_t)(ehdr->e_phnum * sizeof(Elf_Phdr));
	if (z_lseek(fd, (off_t)ehdr->e_phoff, SEEK_SET) < 0 || z_read(fd, phdr, (size_t)len) != len)
		z_errx(1, "can't read program header %s", file);
	unsigned long minva = ELF_MAX_VA;
	int loads = 0;
	for (int i = 0; i < ehdr->e_phnum; i++) {
		const Elf_Phdr *p = &phdr[i];
		if (p->p_type != PT_LOAD && p->p_type != PT_INTERP)
			continue;
		if (p->p_offset > size || p->p_filesz > size - p->p_offset)
			z_errx(1, "segment outside the file %s", file);
		if (p->p_type == PT_INTERP) {
			if (!p->p_filesz || p->p_filesz > CONFIG_MAX_PATH)
				z_errx(1, "bogus interp segment %s", file);
			continue;
		}
		if (p->p_filesz > p->p_memsz || p->p_vaddr >= ELF_MAX_VA ||
		    p->p_memsz > ELF_MAX_VA - p->p_vaddr)
			z_errx(1, "bogus loadable segment %s", file);
		if (p->p_vaddr < minva)
			minva = p->p_vaddr;
		loads++;
	}
	if (!loads)
		z_errx(1, "no loadable segment %s", file);
	if (ehdr->e_type == ET_EXEC && TRUNC_PG(minva) < 0x10000)
		z_errx(1, "fixed image below the null guard %s", file);
}

/* Scan ELF64 section headers to find the page-aligned union [exec_lo, exec_hi)
 * of all SHF_ALLOC|SHF_EXECINSTR sections overlapping PT_LOAD `ph`.
 * Returns 1 when valid section headers allow splitting non-executable RO data
 * (such as .rodata/.eh_frame merged into a --no-rosegment RX PT_LOAD) out of
 * the PROT_NONE lazy-exec range so kernel copy_from_user() never hits EFAULT. */
static int elf_find_exec_page_bounds(int fd, const Elf_Ehdr *ehdr, const Elf_Phdr *ph,
				     uint64_t img_size, unsigned long *exec_lo_out,
				     unsigned long *exec_hi_out)
{
	if (ph->p_filesz != ph->p_memsz)
		return 0;
	if ((ph->p_offset & (PAGE_SIZE - 1)) != (ph->p_vaddr & (PAGE_SIZE - 1)))
		return 0;
	if (!ehdr->e_shoff || ehdr->e_shentsize != 64 || !ehdr->e_shnum || ehdr->e_shnum > 4096)
		return 0;
	uint64_t sh_bytes = (uint64_t)ehdr->e_shnum * 64ull;
	if (ehdr->e_shoff > img_size || sh_bytes > img_size - ehdr->e_shoff)
		return 0;

	unsigned long ph_lo = ph->p_vaddr;
	unsigned long ph_hi = ph->p_vaddr + ph->p_memsz;
	unsigned long seg_lo = TRUNC_PG(ph_lo);
	unsigned long seg_hi = ROUND_PG(ph_hi);
	unsigned long min_x = ~0ul, max_x = 0;

	unsigned char batch[64 * 64];
	uint16_t idx = 0;
	while (idx < ehdr->e_shnum) {
		uint16_t chunk = (ehdr->e_shnum - idx > 64u) ? 64u : (uint16_t)(ehdr->e_shnum - idx);
		size_t bytes = (size_t)chunk * 64u;
		long n = z_syscall(__NR_pread64, fd, batch, bytes,
				   (long)(ehdr->e_shoff + (uint64_t)idx * 64ull));
		if (n != (long)bytes)
			return 0;
		for (uint16_t j = 0; j < chunk; j++) {
			const unsigned char *sh = batch + (size_t)j * 64u;
			uint64_t flags = 0, addr = 0, sz = 0;
			z_memcpy(&flags, sh + 8, 8);
			z_memcpy(&addr, sh + 16, 8);
			z_memcpy(&sz, sh + 32, 8);
			/* SHF_ALLOC (0x2) | SHF_EXECINSTR (0x4) */
			if ((flags & 6ull) != 6ull || !sz || addr + sz < addr)
				continue;
			if (addr + sz <= ph_lo || addr >= ph_hi)
				continue;
			unsigned long lo = TRUNC_PG(addr < ph_lo ? ph_lo : addr);
			unsigned long hi = ROUND_PG(addr + sz > ph_hi ? ph_hi : addr + sz);
			if (lo < min_x) min_x = lo;
			if (hi > max_x) max_x = hi;
		}
		idx += chunk;
	}
	if (ehdr->e_entry >= ph_lo && ehdr->e_entry < ph_hi) {
		unsigned long elo = TRUNC_PG(ehdr->e_entry);
		unsigned long ehi = ROUND_PG(ehdr->e_entry + 4ul);
		if (elo < min_x) min_x = elo;
		if (ehi > max_x) max_x = ehi;
	}
	if (min_x >= max_x)
		return 0;
	if (min_x < seg_lo) min_x = seg_lo;
	if (max_x > seg_hi) max_x = seg_hi;
	if (min_x >= max_x)
		return 0;
	*exec_lo_out = min_x;
	*exec_hi_out = max_x;
	return 1;
}

/* Maps a validated image and returns its load bias (0 for a fixed image).
 * Executable segments are anonymous copies (code
 * signing refuses executable file pages), hooked while still writable and
 * made executable once; read-only data is mapped from the file. Fails
 * closed: no unhooked syscall instruction is ever left executable. */
unsigned long elf_load_image(int fd, const Elf_Ehdr *ehdr, const Elf_Phdr *phdr,
			     unsigned long payload_entry, const char *file)
{
	int dyn = ehdr->e_type == ET_DYN;
	unsigned long minva = (unsigned long)-1, maxva = 0;
	for (int i = 0; i < ehdr->e_phnum; i++) {
		if (phdr[i].p_type != PT_LOAD)
			continue;
		if (phdr[i].p_vaddr < minva)
			minva = phdr[i].p_vaddr;
		if (phdr[i].p_vaddr + phdr[i].p_memsz > maxva)
			maxva = phdr[i].p_vaddr + phdr[i].p_memsz;
	}
	minva = TRUNC_PG(minva);
	maxva = ROUND_PG(maxva);
	/* A fixed image never replaces anything already mapped (the loader,
	 * the payload, their islands, the stack): it lands where asked on free
	 * space, or loading fails. */
	void *hint = dyn ? NULL : (void *)minva;
	unsigned char *base = dyn
		? z_mmap(hint, maxva - minva, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
		: loader_mmap_fixed_noreplace(hint, maxva - minva, PROT_NONE,
					      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (dyn && base != (void *)-1 && (unsigned long)base < 0x100000000UL) {
		unsigned char *hi = z_mmap((void *)0x4000000000UL, maxva - minva, PROT_NONE,
					   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (hi != (void *)-1 && (unsigned long)hi >= 0x100000000UL) {
			z_munmap(base, maxva - minva);
			base = hi;
		} else if (hi != (void *)-1) {
			z_munmap(hi, maxva - minva);
		}
	}
	if (base == (void *)-1 || (!dyn && base != hint))
		z_errx(1, "can't load ELF %s: address range unavailable", file);
	unsigned long bias = dyn ? (unsigned long)base - minva : 0;
	struct stat img_st;
	uint64_t img_dev = 0, img_ino = 0, img_size = 0;
	int64_t img_mtime_sec = 0, img_mtime_nsec = 0;
	if (z_syscall(__NR_fstat, fd, &img_st) == 0) {
		img_dev = (uint64_t)img_st.st_dev;
		img_ino = (uint64_t)img_st.st_ino;
		if (img_st.st_size > 0)
			img_size = (uint64_t)img_st.st_size;
		z_memcpy(&img_mtime_sec, (const char *)&img_st + 88, 8);
		z_memcpy(&img_mtime_nsec, (const char *)&img_st + 96, 8);
	}

	for (int i = 0; i < ehdr->e_phnum; i++) {
		const Elf_Phdr *ph = &phdr[i];
		if (ph->p_type != PT_LOAD)
			continue;
		unsigned long off = ph->p_vaddr & (PAGE_SIZE - 1);
		void *start = (void *)(bias + TRUNC_PG(ph->p_vaddr));
		size_t size = ROUND_PG(ph->p_memsz + off);
		int prot = PFLAGS(ph->p_flags);
		if ((prot == PROT_READ ||
		     (g_loader_no_inline_patch && g_loader_direct_exec_map &&
		      prot == (PROT_READ | PROT_EXEC))) &&
		    ph->p_filesz == ph->p_memsz &&
		    (ph->p_offset & (PAGE_SIZE - 1)) == off &&
		    z_mmap(start, size, prot, MAP_FIXED | MAP_PRIVATE, fd,
			   (off_t)TRUNC_PG(ph->p_offset)) != (void *)-1)
			continue;
		/* Stage 2: demand-paged lazy exec loading for large executable PT_LOAD
		 * segments. Keep [start, start+size) PROT_NONE, back it with a RO
		 * file view, pre-reserve adjacent PROT_NONE stub islands, and let the
		 * payload's SIGSEGV handler copy + patch chunks on demand. */
		if ((prot & PROT_EXEC) && !g_loader_no_inline_patch &&
		    !g_loader_lazy_disabled && g_loader_ro_exec_policy == 0 &&
		    g_loader_lazy_thresh > 0 && size >= g_loader_lazy_thresh &&
		    g_loader_lazy_count < CONFIG_MAX_INIT_LAZY_SEGS &&
		    img_size > 0 && ph->p_filesz > 0 &&
		    ph->p_offset <= img_size && ph->p_filesz <= img_size - ph->p_offset) {
			unsigned long lo_i = TRUNC_PG(ph->p_vaddr);
			unsigned long hi_i = ROUND_PG(ph->p_vaddr + ph->p_memsz);
			int page_disjoint = 1;
			for (int j = 0; j < ehdr->e_phnum; j++) {
				if (j == i || phdr[j].p_type != PT_LOAD)
					continue;
				unsigned long lo_j = TRUNC_PG(phdr[j].p_vaddr);
				unsigned long hi_j = ROUND_PG(phdr[j].p_vaddr + phdr[j].p_memsz);
				if (lo_i < hi_j && hi_i > lo_j) {
					page_disjoint = 0;
					break;
				}
			}
			if (page_disjoint) {
				unsigned long lazy_lo = lo_i;
				unsigned long lazy_hi = hi_i;
				unsigned long exec_lo = 0, exec_hi = 0;
				int split_ok = 0;
				if (elf_find_exec_page_bounds(fd, ehdr, ph, img_size, &exec_lo, &exec_hi) &&
				    (exec_lo > lo_i || exec_hi < hi_i)) {
					unsigned long base_foff = TRUNC_PG(ph->p_offset);
					int ok_lead = 1, ok_trail = 1;
					if (exec_lo > lo_i) {
						ok_lead = (z_mmap((void *)(bias + lo_i), exec_lo - lo_i,
								  PROT_READ, MAP_FIXED | MAP_PRIVATE, fd,
								  (off_t)base_foff) != (void *)-1);
					}
					if (ok_lead && exec_hi < hi_i) {
						ok_trail = (z_mmap((void *)(bias + exec_hi), hi_i - exec_hi,
								   PROT_READ, MAP_FIXED | MAP_PRIVATE, fd,
								   (off_t)(base_foff + (exec_hi - lo_i))) != (void *)-1);
					}
					if (ok_lead && ok_trail) {
						lazy_lo = exec_lo;
						lazy_hi = exec_hi;
						split_ok = 1;
					} else {
						/* Roll back any partial RO split back to PROT_NONE. */
						if (exec_lo > lo_i)
							z_mmap((void *)(bias + lo_i), exec_lo - lo_i,
							       PROT_NONE, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
						if (exec_hi < hi_i)
							z_mmap((void *)(bias + exec_hi), hi_i - exec_hi,
							       PROT_NONE, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
					}
				}
				unsigned long va_start = split_ok ? ((lazy_lo == lo_i) ? ph->p_vaddr : lazy_lo)
								  : ph->p_vaddr;
				unsigned long va_end = ph->p_vaddr + ph->p_filesz;
				if (split_ok && va_end > lazy_hi)
					va_end = lazy_hi;
				unsigned long l_vaddr_off = va_start - lazy_lo;
				unsigned long l_file_off = ph->p_offset + (va_start - ph->p_vaddr);
				unsigned long l_filesz = (va_end > va_start) ? (va_end - va_start) : 0;
				size_t l_size = lazy_hi - lazy_lo;
				void *l_start = (void *)(bias + lazy_lo);
				unsigned long pg_rem = l_file_off & (PAGE_SIZE - 1);
				size_t view_len = ROUND_PG(l_filesz + pg_rem);
				void *view = l_filesz ? z_mmap(NULL, view_len, PROT_READ, MAP_PRIVATE, fd,
							       (off_t)TRUNC_PG(l_file_off))
						      : (void *)-1;
				if (view != (void *)-1) {
					struct init_lazy_seg *ls = &g_loader_lazy_segs[g_loader_lazy_count++];
					z_memset(ls, 0, sizeof(*ls));
					ls->seg_start = (uint64_t)(uintptr_t)l_start;
					ls->seg_size = (uint64_t)l_size;
					ls->vaddr_off = (uint64_t)l_vaddr_off;
					ls->filesz = (uint64_t)l_filesz;
					ls->file_off = (uint64_t)l_file_off;
					ls->view_addr = (uint64_t)(uintptr_t)view;
					ls->view_len = (uint64_t)view_len;
					ls->view_pg_rem = (uint64_t)pg_rem;
					ls->dev = img_dev;
					ls->ino = img_ino;
					ls->file_size = img_size;
					ls->mtime_sec = img_mtime_sec;
					ls->mtime_nsec = img_mtime_nsec;
					ls->final_prot = (uint32_t)(prot | PROT_READ);
					ls->chunk_shift = g_loader_lazy_chunk_shift;
					ls->shared_rx_fd = -1;
					if (!g_loader_shared_rx_disabled && !(prot & PROT_WRITE) &&
					    (l_file_off & (PAGE_SIZE - 1)) == (l_vaddr_off & (PAGE_SIZE - 1))) {
						void *rxp = z_mmap(NULL, PAGE_SIZE, PROT_READ | PROT_EXEC,
								   MAP_PRIVATE, fd, (off_t)TRUNC_PG(l_file_off));
						if (rxp != (void *)-1) {
							z_munmap(rxp, PAGE_SIZE);
							long rxfd = z_syscall(__NR_fcntl, fd,
									      1030 /* F_DUPFD_CLOEXEC */, 930);
							if (rxfd >= 0)
								ls->shared_rx_fd = (int32_t)rxfd;
						}
					}
					hook_reserve_lazy_islands((uintptr_t)l_start,
								  (uintptr_t)l_start + l_size, l_size,
								  &ls->before_base, &ls->before_size,
								  &ls->after_base, &ls->after_size);
					if (g_loader_vma_count < CONFIG_MAX_INIT_VMAS) {
						struct init_vma *iv = &g_loader_vmas[g_loader_vma_count++];
						iv->start = (uint64_t)(uintptr_t)start;
						iv->end = (uint64_t)(uintptr_t)start + (uint64_t)size;
						iv->file_off = (uint64_t)TRUNC_PG(ph->p_offset);
						iv->dev = img_dev;
						iv->ino = img_ino;
						iv->is_interp = g_loader_vma_is_interp;
						iv->_pad = 0;
					}
					continue;
				} else if (split_ok) {
					if (exec_lo > lo_i)
						z_mmap((void *)(bias + lo_i), exec_lo - lo_i,
						       PROT_NONE, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
					if (exec_hi < hi_i)
						z_mmap((void *)(bias + exec_hi), hi_i - exec_hi,
						       PROT_NONE, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
				}
			}
		}
		unsigned char *p = z_mmap(start, size, PROT_READ | PROT_WRITE,
					  MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (p == (void *)-1)
			z_errx(1, "can't load ELF %s", file);
		/* Fast page-cache copy for large segments (e.g. 200+ MiB browser .text):
		 * avoids VFS/HMDFS read() bounce buffers (~2.3x faster on HarmonyOS). */
		int copied = 0;
		if (ph->p_filesz >= 65536 && img_size > 0 &&
		    ph->p_offset <= img_size && ph->p_filesz <= img_size - ph->p_offset) {
			unsigned long pg_rem = ph->p_offset & (PAGE_SIZE - 1);
			size_t view_len = ROUND_PG(ph->p_filesz + pg_rem);
			void *view = z_mmap(NULL, view_len, PROT_READ, MAP_PRIVATE, fd,
					    (off_t)TRUNC_PG(ph->p_offset));
			if (view != (void *)-1) {
				z_memcpy(p + off, (const unsigned char *)view + pg_rem, ph->p_filesz);
				z_munmap(view, view_len);
				copied = 1;
			}
		}
		if (!copied && (z_lseek(fd, (off_t)ph->p_offset, SEEK_SET) < 0 ||
		    z_read(fd, p + off, ph->p_filesz) != (ssize_t)ph->p_filesz))
			z_errx(1, "can't load ELF %s", file);
		if (!g_loader_no_inline_patch && (prot & PROT_EXEC) &&
		    install_hook_file(p + off, ph->p_filesz, (void *)payload_entry,
				      PROT_READ | PROT_WRITE, fd, ph->p_offset) < 0 &&
		    !g_loader_seccomp_backstop)
			z_errx(1, "cannot place syscall stubs within branch range");
		if (mprotect_exec(p, size, prot) < 0)
			z_errx(1, "can't protect a segment of %s", file);
		if (g_loader_vma_count < CONFIG_MAX_INIT_VMAS) {
			struct init_vma *iv = &g_loader_vmas[g_loader_vma_count++];
			iv->start = (uint64_t)(uintptr_t)p;
			iv->end = (uint64_t)(uintptr_t)p + (uint64_t)size;
			iv->file_off = (uint64_t)TRUNC_PG(ph->p_offset);
			iv->dev = img_dev;
			iv->ino = img_ino;
			iv->is_interp = g_loader_vma_is_interp;
			iv->_pad = 0;
		}
	}
	return bias;
}

#ifndef DT_RELR
#define DT_RELR 36
#endif
/* Payload segments are mapped at base + p_vaddr (first PT_LOAD at 0). */
static int apply_payload_relocations(void *base, const Elf_Ehdr *ehdr, const Elf_Phdr *phdr)
{
	unsigned long b = (unsigned long)base, rela = 0, size = 0, entry = sizeof(Elf64_Rela);
	for (int i = 0; i < ehdr->e_phnum; i++) {
		if (phdr[i].p_type != PT_DYNAMIC)
			continue;
		for (const Elf64_Dyn *d = (const Elf64_Dyn *)(b + phdr[i].p_vaddr); d->d_tag != DT_NULL; d++) {
			if (d->d_tag == DT_RELA) rela = d->d_un.d_ptr;
			else if (d->d_tag == DT_RELASZ) size = d->d_un.d_val;
			else if (d->d_tag == DT_RELAENT) entry = d->d_un.d_val;
			else if ((d->d_tag == DT_JMPREL || d->d_tag == DT_PLTRELSZ ||
				  d->d_tag == DT_RELR || d->d_tag == DT_REL) && d->d_un.d_val)
				return -1;
		}
	}
	if (!size)
		return 0;
	if (!rela || entry != sizeof(Elf64_Rela) || size % entry)
		return -1;
	for (const Elf64_Rela *r = (const Elf64_Rela *)(b + rela);
	     (unsigned long)r < b + rela + size; r++) {
		if (ELF64_R_TYPE(r->r_info) != R_AARCH64_RELATIVE)
			return -1;
		*(unsigned long *)(b + r->r_offset) = b + r->r_addend;
	}
	return 0;
}

/* The payload is mapped at its fixed address (the seccomp backstop allows
 * its syscalls by address across exec), relocated and protected. */
static void *map_payload(const unsigned char *blob, size_t blob_size, unsigned long *entry)
{
	const Elf_Ehdr *ehdr = (const Elf_Ehdr *)blob;
	if (blob_size < sizeof(*ehdr) || ehdr->e_ident[EI_MAG0] != ELFMAG0 ||
	    ehdr->e_ident[EI_MAG1] != ELFMAG1 || ehdr->e_ident[EI_MAG2] != ELFMAG2 ||
	    ehdr->e_ident[EI_MAG3] != ELFMAG3 || ehdr->e_phentsize != sizeof(Elf_Phdr) ||
	    ehdr->e_phoff > blob_size ||
	    blob_size - ehdr->e_phoff < ehdr->e_phnum * sizeof(Elf_Phdr))
		return NULL;
	const Elf_Phdr *phdr = (const Elf_Phdr *)(blob + ehdr->e_phoff);
	unsigned long maxva = 0;
	for (int i = 0; i < ehdr->e_phnum; i++) {
		if (phdr[i].p_type != PT_LOAD)
			continue;
		if (phdr[i].p_offset > blob_size || phdr[i].p_filesz > blob_size - phdr[i].p_offset)
			return NULL;
		if (phdr[i].p_vaddr + phdr[i].p_memsz > maxva)
			maxva = phdr[i].p_vaddr + phdr[i].p_memsz;
	}
	size_t total = ROUND_PG(maxva);
	unsigned char *base = loader_mmap_fixed_noreplace((void *)PAYLOAD_FIXED_BASE, total,
							  PROT_READ | PROT_WRITE,
							  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base == (void *)-1 && g_loader_replace_payload) {
		z_munmap((void *)PAYLOAD_FIXED_BASE, total);
		base = loader_mmap_fixed_noreplace((void *)PAYLOAD_FIXED_BASE, total,
						   PROT_READ | PROT_WRITE,
						   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	}
	if (base == (void *)-1)
		return NULL;
	if (base != (void *)PAYLOAD_FIXED_BASE) {
		z_munmap(base, total);
		return NULL;
	}
	g_payload_lo = (unsigned long)base;
	g_payload_hi = (unsigned long)base + total;
	for (int i = 0; i < ehdr->e_phnum; i++)
		if (phdr[i].p_type == PT_LOAD)
			z_memcpy(base + phdr[i].p_vaddr, blob + phdr[i].p_offset, phdr[i].p_filesz);
	/* Position independent, but compilers may still emit RELATIVE
	 * relocations; any other dynamic relocation is refused. */
	if (apply_payload_relocations(base, ehdr, phdr) < 0) {
		z_munmap(base, total);
		return NULL;
	}
	for (int i = 0; i < ehdr->e_phnum; i++) {
		if (phdr[i].p_type != PT_LOAD)
			continue;
		unsigned long off = phdr[i].p_vaddr & (PAGE_SIZE - 1);
		void *p = base + TRUNC_PG(phdr[i].p_vaddr);
		size_t size = ROUND_PG(phdr[i].p_memsz + off);
		if (mprotect_exec(p, size, PFLAGS(phdr[i].p_flags)) < 0)
			z_errx(1, "can't protect payload segment");
		if (phdr[i].p_flags & PF_X)
			arch_flush_cache(p, size);
	}
	*entry = (unsigned long)base + ehdr->e_entry;
	return base;
}

/* File-backed payload load: maps non-writable R/RX segments directly from fd
 * via MAP_PRIVATE|MAP_FIXED (avoiding anonymous W^X/mprotect(+X)) and copies
 * only writable RW segments before applying RELATIVE relocations. */
static void *map_payload_fd(int fd, size_t file_sz, unsigned long *entry)
{
	Elf_Ehdr ehdr;
	if (z_lseek(fd, 0, SEEK_SET) < 0 || z_read(fd, &ehdr, sizeof(ehdr)) != (ssize_t)sizeof(ehdr))
		return NULL;
	const unsigned char *id = ehdr.e_ident;
	if (id[EI_MAG0] != ELFMAG0 || id[EI_MAG1] != ELFMAG1 || id[EI_MAG2] != ELFMAG2 ||
	    id[EI_MAG3] != ELFMAG3 || id[EI_CLASS] != ELFCLASS || id[EI_VERSION] != EV_CURRENT ||
	    ehdr.e_type != ET_DYN || ehdr.e_phentsize != sizeof(Elf_Phdr) || !ehdr.e_phnum)
		return NULL;
	if (ehdr.e_phnum > ELF_MAX_PHNUM)
		return NULL;
	Elf_Phdr phdr[ELF_MAX_PHNUM];
	size_t ph_bytes = (size_t)ehdr.e_phnum * sizeof(Elf_Phdr);
	if (z_lseek(fd, (off_t)ehdr.e_phoff, SEEK_SET) < 0 ||
	    z_read(fd, phdr, ph_bytes) != (ssize_t)ph_bytes)
		return NULL;

	unsigned long maxva = 0;
	for (int i = 0; i < ehdr.e_phnum; i++) {
		if (phdr[i].p_type != PT_LOAD)
			continue;
		if (phdr[i].p_offset > file_sz || phdr[i].p_filesz > file_sz - phdr[i].p_offset)
			return NULL;
		if ((phdr[i].p_flags & (PF_W | PF_X)) == (PF_W | PF_X))
			return NULL;
		if (phdr[i].p_vaddr + phdr[i].p_memsz > maxva)
			maxva = phdr[i].p_vaddr + phdr[i].p_memsz;
		/* Require page-disjoint segments for direct file mapping. */
		unsigned long lo_i = TRUNC_PG(phdr[i].p_vaddr);
		unsigned long hi_i = ROUND_PG(phdr[i].p_vaddr + phdr[i].p_memsz);
		for (int j = 0; j < i; j++) {
			if (phdr[j].p_type != PT_LOAD)
				continue;
			unsigned long lo_j = TRUNC_PG(phdr[j].p_vaddr);
			unsigned long hi_j = ROUND_PG(phdr[j].p_vaddr + phdr[j].p_memsz);
			if (lo_i < hi_j && lo_j < hi_i)
				return NULL;
		}
	}
	if (maxva == 0)
		return NULL;
	size_t total = ROUND_PG(maxva);
	unsigned char *base = loader_mmap_fixed_noreplace((void *)PAYLOAD_FIXED_BASE, total,
							  PROT_NONE,
							  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base == (void *)-1 && g_loader_replace_payload) {
		z_munmap((void *)PAYLOAD_FIXED_BASE, total);
		base = loader_mmap_fixed_noreplace((void *)PAYLOAD_FIXED_BASE, total,
						   PROT_NONE,
						   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	}
	if (base == (void *)-1)
		return NULL;
	if (base != (void *)PAYLOAD_FIXED_BASE) {
		z_munmap(base, total);
		return NULL;
	}

	for (int i = 0; i < ehdr.e_phnum; i++) {
		if (phdr[i].p_type != PT_LOAD)
			continue;
		unsigned long off = phdr[i].p_vaddr & (PAGE_SIZE - 1);
		void *p = base + TRUNC_PG(phdr[i].p_vaddr);
		size_t size = ROUND_PG(phdr[i].p_memsz + off);
		int prot = PFLAGS(phdr[i].p_flags);
		if (!(phdr[i].p_flags & PF_W)) {
			if (phdr[i].p_filesz != phdr[i].p_memsz ||
			    (phdr[i].p_offset & (PAGE_SIZE - 1)) != off ||
			    z_mmap(p, size, prot, MAP_PRIVATE | MAP_FIXED, fd,
				   (off_t)TRUNC_PG(phdr[i].p_offset)) == (void *)-1) {
				z_munmap(base, total);
				return NULL;
			}
		} else {
			if (z_mmap(p, size, PROT_READ | PROT_WRITE,
				   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == (void *)-1) {
				z_munmap(base, total);
				return NULL;
			}
			if (phdr[i].p_filesz > 0 &&
			    (z_lseek(fd, (off_t)phdr[i].p_offset, SEEK_SET) < 0 ||
			     z_read(fd, (unsigned char *)p + off, phdr[i].p_filesz) !=
			     (ssize_t)phdr[i].p_filesz)) {
				z_munmap(base, total);
				return NULL;
			}
		}
	}
	if (apply_payload_relocations(base, &ehdr, phdr) < 0) {
		z_munmap(base, total);
		return NULL;
	}
	g_payload_lo = (unsigned long)base;
	g_payload_hi = (unsigned long)base + total;
	*entry = (unsigned long)base + ehdr.e_entry;
	return base;
}

/* The embedded payload, or a payload file (--payload; tests). */
unsigned long payload_load(const char *path)
{
	unsigned long entry = 0;
	if (!path) {
		if (!map_payload(_binary_payload_payload_bin_start,
				 (size_t)(_binary_payload_payload_bin_end -
					  _binary_payload_payload_bin_start), &entry))
			z_errx(1, "can't load the embedded payload");
		return entry;
	}
	int fd = z_openat(AT_FDCWD, path, O_RDONLY);
	if (fd < 0)
		z_errx(1, "can't open payload %s", path);
	size_t size = (size_t)file_size(fd, path);
	if (map_payload_fd(fd, size, &entry)) {
		z_close(fd);
		return entry;
	}
	if (z_lseek(fd, 0, SEEK_SET) < 0)
		z_errx(1, "can't seek payload %s", path);
	unsigned char *copy = z_mmap(NULL, size ? size : 1, PROT_READ | PROT_WRITE,
				     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (copy == (void *)-1 || z_read(fd, copy, size) != (ssize_t)size)
		z_errx(1, "can't read payload %s", path);
	z_close(fd);
	if (!map_payload(copy, size, &entry))
		z_errx(1, "can't load payload %s", path);
	z_munmap(copy, size ? size : 1);
	return entry;
}

/* The payload header after its first branch: magic, config offset, ABI. */
payload_config_t *payload_config_of(unsigned long entry)
{
	const uint32_t *hdr = (const uint32_t *)(entry + 4);
	if (hdr[0] != CONFIG_MAGIC || !hdr[1])
		z_errx(1, "payload config block not found");
	if (hdr[2] != PAYLOAD_ABI_VERSION)
		z_errx(1, "payload ABI mismatch; rebuild loader and payload together");
	return (payload_config_t *)(entry + hdr[1]);
}
