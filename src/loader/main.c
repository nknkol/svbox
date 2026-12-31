/* SPDX-License-Identifier: MIT */
/* Loader entry: load the payload and the program (with its interpreter),
 * hand the payload its configuration, rebuild the initial stack for the
 * program and jump to it. The same binary runs every guest exec again
 * (--child-loader, arguments from the payload). */
#include <asm/unistd.h>
#include "loader.h"
#include "elf_abi.h"
#include "binfmt_match.h"
#include "vdev_proto.h"

#ifndef MAP_NORESERVE
#define MAP_NORESERVE 0x4000
#endif

static void z_fini(void)
{
}

/* The program's environment: the host's in compat mode and for every guest
 * exec (the guest passed it), only -e entries for a fresh container; -e
 * entries replace variables of the same name. */
static char **environment(const payload_config_t *cfg, const struct loader_options *opt,
			  char **host, int *count)
{
	int n = 0, keep = cfg->mode == CONFIG_MODE_COMPAT || opt->child;
	while (keep && host[n])
		n++;
	size_t bytes = (size_t)(n + opt->env_count + 1) * sizeof(char *);
	char **env = z_mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (env == (void *)-1)
		z_errx(1, "out of memory");
	for (int i = 0; i < n; i++)
		env[i] = host[i];
	for (int i = 0; i < opt->env_count; i++) {
		const char *kv = opt->envs[i];
		size_t key = (size_t)(z_strchr(kv, '=') - kv) + 1;
		int j = 0;
		while (j < n && z_strncmp(env[j], kv, key))
			j++;
		env[j] = (char *)kv;
		if (j == n)
			n++;
	}
	env[n] = NULL;
	*count = n;
	return env;
}

static void choose_prof_path(payload_config_t *cfg, char **host_env)
{
	static const char key[] = "SVBOX_PROF_PATH=";
	size_t len = sizeof(key) - 1;
	for (char **e = host_env; *e; e++) {
		if (!z_strncmp(*e, key, len) && (*e)[len] != '\0' &&
		    z_strlen(*e + len) < CONFIG_MAX_PATH) {
			copy_cstr(cfg->prof_path, CONFIG_MAX_PATH, *e + len);
			cfg->prof_enabled = 1;
			return;
		}
	}
}

static unsigned long parse_env_u32(const char *s, unsigned long fallback)
{
	if (!s || !*s)
		return fallback;
	unsigned long v = 0;
	for (; *s; s++) {
		if (*s < '0' || *s > '9')
			return fallback;
		if (v > 1000000ul)
			return fallback;
		v = v * 10ul + (unsigned long)(*s - '0');
	}
	return v;
}

static void choose_lazy_exec_env(payload_config_t *cfg, char **host_env)
{
	for (char **e = host_env; *e; e++) {
		if (!z_strncmp(*e, "SVBOX_LAZY_EXEC=", 16)) {
			const char *v = *e + 16;
			if (v[0] == '0' && v[1] == '\0')
				cfg->lazy_exec_disabled = 1;
			else if (v[0] == '1' && v[1] == '\0')
				cfg->lazy_exec_disabled = 0;
		} else if (!z_strncmp(*e, "SVBOX_SHARED_RX=", 16)) {
			const char *v = *e + 16;
			if (v[0] == '0' && v[1] == '\0')
				cfg->shared_rx_disabled = 1;
			else if (v[0] == '1' && v[1] == '\0')
				cfg->shared_rx_disabled = 0;
		} else if (!z_strncmp(*e, "SVBOX_LAZY_THRESH_MB=", 21)) {
			unsigned long mb = parse_env_u32(*e + 21, 4ul);
			if (mb == 0)
				cfg->lazy_thresh_bytes = 65536u; /* 64 KiB test mode */
			else if (mb <= 1024ul)
				cfg->lazy_thresh_bytes = (uint32_t)(mb << 20);
		} else if (!z_strncmp(*e, "SVBOX_LAZY_CHUNK_KB=", 20)) {
			unsigned long kb = parse_env_u32(*e + 20, 128ul);
			if (kb == 64ul) cfg->lazy_chunk_shift = 16u;
			else if (kb == 128ul) cfg->lazy_chunk_shift = 17u;
			else if (kb == 256ul) cfg->lazy_chunk_shift = 18u;
			else if (kb == 512ul) cfg->lazy_chunk_shift = 19u;
			else if (kb == 1024ul) cfg->lazy_chunk_shift = 20u;
		}
	}
}

static void payload_bootstrap(unsigned long payload_entry)
{
	register long x0 __asm__("x0") = SVBOX_PR_BOOTSTRAP;
	register long x1 __asm__("x1") = 0, x2 __asm__("x2") = 0;
	register long x3 __asm__("x3") = 0, x4 __asm__("x4") = 0, x5 __asm__("x5") = 0;
	register long x8 __asm__("x8") = __NR_prctl;
	register unsigned long x17 __asm__("x17") = payload_entry;
	__asm__ volatile("blr x17"
			 : "+r"(x0), "+r"(x8), "+r"(x17)
			 : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
			 : "x16", "x30", "memory", "cc");
}

/* PRoot's glue lives in PROOT_TMP_DIR, else TMPDIR, else /tmp; the exec
 * chain keeps the initial choice whatever the guest environment. */
static void choose_glue_dir(payload_config_t *cfg, char **env)
{
	static const char *const keys[] = {"PROOT_TMP_DIR=", "TMPDIR="};
	for (int k = 0; k < 2; k++) {
		size_t len = z_strlen(keys[k]);
		for (char **e = env; *e; e++)
			if (!z_strncmp(*e, keys[k], len) && (*e)[len] == '/' &&
			    z_strlen(*e + len) < CONFIG_MAX_PATH) {
				copy_cstr(cfg->glue_dir, CONFIG_MAX_PATH, *e + len);
				return;
			}
	}
	copy_cstr(cfg->glue_dir, CONFIG_MAX_PATH, "/tmp");
}

/* /proc/self/exe in guest terms: named by the exec chain, else the initial
 * target (relative to the root, or to the cwd without one). */
static void choose_exec_exe(payload_config_t *cfg, const struct loader_options *opt,
			    const char *file)
{
	const char *named = opt->exec_exe ? opt->exec_exe : opt->exec_path;
	if (named) {
		copy_cstr(cfg->exec_exe, CONFIG_MAX_PATH, named);
		return;
	}
	while (file[0] == '.' && file[1] == '/')
		for (file += 2; *file == '/'; file++)
			;
	if (file[0] == '/') {
		copy_cstr(cfg->exec_exe, CONFIG_MAX_PATH, file);
	} else if (cfg->root[0]) {
		cfg->exec_exe[0] = '/';
		copy_cstr(cfg->exec_exe + 1, CONFIG_MAX_PATH - 1, file);
	} else if (z_getcwd(cfg->exec_exe, CONFIG_MAX_PATH)) {
		join_paths(cfg->exec_exe, CONFIG_MAX_PATH, cfg->exec_exe,
			   z_strlen(cfg->exec_exe), file);
	}
}

/* Address of the program headers in the loaded image (AT_PHDR), computed
 * as the kernel does: PT_PHDR, else relative to the first PT_LOAD. */
static unsigned long phdr_address(const Elf_Ehdr *ehdr, const Elf_Phdr *phdr, unsigned long bias)
{
	for (int i = 0; i < ehdr->e_phnum; i++)
		if (phdr[i].p_type == PT_PHDR)
			return bias + phdr[i].p_vaddr;
	for (int i = 0; i < ehdr->e_phnum; i++)
		if (phdr[i].p_type == PT_LOAD)
			return bias + phdr[i].p_vaddr - phdr[i].p_offset + ehdr->e_phoff;
	return 0;
}

struct image {
	Elf_Ehdr ehdr;
	Elf_Phdr phdr[ELF_MAX_PHNUM];
	unsigned long bias, entry;
};

/* From a path, or (fd >= 0) from a descriptor opened by the broker. */
static void load(struct image *img, const char *path, int fd, unsigned long payload_entry)
{
	if (fd < 0)
		fd = z_openat(AT_FDCWD, path, O_RDONLY);
	if (fd < 0)
		z_errx(1, "can't open %s", path);
	elf_read_headers(fd, &img->ehdr, img->phdr, path);
	img->bias = elf_load_image(fd, &img->ehdr, img->phdr, payload_entry, path);
	img->entry = img->bias + img->ehdr.e_entry;
	z_close(fd);
}

/* PT_INTERP of the program, as a host path: the payload resolved it for a
 * guarded child (read policy, guest symlinks); otherwise it is resolved
 * through the root and binds here. NULL for a static program. */
static const char *interpreter(const struct image *prog, const char *file,
			       const payload_config_t *cfg, const struct loader_options *opt,
			       char *out, size_t cap)
{
	for (int i = 0; i < prog->ehdr.e_phnum; i++) {
		const Elf_Phdr *p = &prog->phdr[i];
		if (p->p_type != PT_INTERP)
			continue;
		if (opt->exec_interp)
			return opt->exec_interp;
		/* Isolation mode: the payload sent it as an FD (no path calls here). */
		if (opt->exec_interp_fd >= 0)
			return "(interpreter)";
		if (opt->child && cfg->isolate)
			z_errx(1, "interpreter not opened by the payload");
		/* A target swapped after the payload's check must not fall back to
		 * lexical mapping and bypass the read policy. */
		if (opt->child && cfg->guard == GUARD_READS && !opt->exec_host_interp)
			z_errx(1, "interpreter not authorized by payload");
		char name[CONFIG_MAX_PATH + 1];
		int fd = z_openat(AT_FDCWD, file, O_RDONLY);
		if (fd < 0 || z_lseek(fd, (off_t)p->p_offset, SEEK_SET) < 0 ||
		    z_read(fd, name, p->p_filesz) != (ssize_t)p->p_filesz ||
		    name[p->p_filesz - 1] != '\0')
			z_errx(1, "bogus interp segment %s", file);
		z_close(fd);
		if (opt->exec_host_interp) {
			copy_cstr(out, cap, name);
			z_printf("[loader] host interp \"%s\"\n", out);
			return out;
		}
		const char *host = resolve_interp_path(cfg, name, out, cap);
		z_printf("[loader] interp \"%s\" -> \"%s\"\n", name, host);
		return host;
	}
	return NULL;
}

#ifndef AT_EXECFD
#define AT_EXECFD 2
#endif

/* The program's auxv: its own headers, entry and interpreter base. */
static void set_auxv(Elf_auxv_t *av, const struct image *prog, const struct image *interp,
		     const char *execfn)
{
	for (; av->a_type != AT_NULL; av++) {
		switch (av->a_type) {
		case AT_PHDR: av->a_un.a_val = phdr_address(&prog->ehdr, prog->phdr, prog->bias); break;
		case AT_PHNUM: av->a_un.a_val = prog->ehdr.e_phnum; break;
		case AT_PHENT: av->a_un.a_val = prog->ehdr.e_phentsize; break;
		case AT_ENTRY: av->a_un.a_val = prog->entry; break;
		case AT_BASE: av->a_un.a_val = interp ? interp->bias : 0; break;
		case AT_EXECFN: av->a_un.a_val = (unsigned long)execfn; break;
		}
	}
}

/* Copy auxv into dst, inserting or replacing AT_EXECFD when execfd >= 0. */
static void build_auxv(Elf_auxv_t *dst, size_t cap, const Elf_auxv_t *src, int execfd)
{
	size_t n = 0;
	int found_execfd = 0;
	while (src[n].a_type != AT_NULL) {
		if (n + 1 >= cap)
			z_errx(1, "auxv exceeds capacity");
		dst[n] = src[n];
		if (dst[n].a_type == AT_EXECFD && execfd >= 0) {
			dst[n].a_un.a_val = (unsigned long)execfd;
			found_execfd = 1;
		}
		n++;
	}
	if (execfd >= 0 && !found_execfd) {
		if (n + 2 > cap)
			z_errx(1, "auxv exceeds capacity for AT_EXECFD");
		dst[n].a_type = AT_EXECFD;
		dst[n].a_un.a_val = (unsigned long)execfd;
		n++;
	}
	dst[n].a_type = AT_NULL;
	dst[n].a_un.a_val = 0;
}

/* What the payload needs beyond the options: the guest auxv (for
 * PR_GET_AUXV and /proc/self/auxv) and the ranges to protect. */
static void configure_payload(unsigned long payload_entry, const payload_config_t *cfg,
			      const Elf_auxv_t *auxv)
{
	extern char __ehdr_start[], _end[];
	payload_config_t *dst = payload_config_of(payload_entry);
	z_memcpy(dst, cfg, sizeof(*dst));
	size_t pairs = 1;
	while (auxv[pairs - 1].a_type != AT_NULL)
		pairs++;
	if (pairs > CONFIG_AUXV_PAIRS)
		z_errx(1, "guest auxv exceeds payload capacity");
	z_memcpy(dst->guest_auxv, auxv, pairs * sizeof(*auxv));
	dst->guest_auxv_bytes = pairs * sizeof(*auxv);
	unsigned n = 0;
	dst->protected_ranges[n][0] = (uint64_t)__ehdr_start;
	dst->protected_ranges[n++][1] = ROUND_PG((uint64_t)_end);
	for (unsigned i = 0; i < g_loader_island_count && n < 64; i++, n++) {
		dst->protected_ranges[n][0] = g_loader_islands[i][0];
		dst->protected_ranges[n][1] = g_loader_islands[i][1];
	}
	if (cfg->init_env_addr > 1 && cfg->init_env_size > 0 && n < 64) {
		dst->protected_ranges[n][0] = cfg->init_env_addr;
		dst->protected_ranges[n++][1] = ROUND_PG(cfg->init_env_addr + cfg->init_env_size);
	}
	if (cfg->internal_arena_base && cfg->internal_arena_size && n < 64) {
		dst->protected_ranges[n][0] = cfg->internal_arena_base;
		dst->protected_ranges[n++][1] = cfg->internal_arena_base + cfg->internal_arena_size;
	}
	dst->protected_count = n;
	dst->init_vma_count = g_loader_vma_count;
	for (unsigned i = 0; i < g_loader_vma_count && i < CONFIG_MAX_INIT_VMAS; i++)
		dst->init_vmas[i] = g_loader_vmas[i];
	dst->init_lazy_seg_count = g_loader_lazy_count;
	for (unsigned i = 0; i < g_loader_lazy_count && i < CONFIG_MAX_INIT_LAZY_SEGS; i++)
		dst->init_lazy_segs[i] = g_loader_lazy_segs[i];
	dst->init_brk_buf = g_loader_brk_buf;
	dst->init_brk_count = g_loader_brk_count;
	dst->init_brk_bytes = g_loader_brk_bytes;
	for (int i = 0; i < CONFIG_ISOLATE_DEVICES; i++)
		dst->device_paths[i] = (uint64_t)g_isolate_page.table.path[i];
	dst->empty_path = (uint64_t)g_isolate_page.table.empty;
	dst->payload_lo = (uint64_t)g_payload_lo;
	dst->payload_hi = (uint64_t)g_payload_hi;
}

/* argv, envp and auxv are rewritten in place when they fit above auxv;
 * if extra arguments (e.g. --binfmt rewrite) or -e entries expand the
 * vector, place the rebuilt vector safely below the current stack frame. */
static unsigned long *rebuild_stack(unsigned long *sp, char **argv, int argc, int target,
				    char **env, int envc, const Elf_auxv_t *auxv,
				    const Elf_auxv_t *orig_auxv)
{
	int new_argc = target < argc ? argc - target : 0;
	int auxc = 1;
	while (auxv[auxc - 1].a_type != AT_NULL)
		auxc++;
	int orig_auxc = 1;
	while (orig_auxv[orig_auxc - 1].a_type != AT_NULL)
		orig_auxc++;
	char **dst = (char **)(sp + 1);
	char **dst_env = dst + new_argc + 1;
	Elf_auxv_t *dst_aux = (Elf_auxv_t *)(dst_env + envc + 1);
	unsigned long *out_sp = sp;
	if (auxc > orig_auxc || (const void *)dst_aux > (const void *)orig_auxv) {
		volatile unsigned long frame_anchor = 0;
		size_t need = (size_t)(1 + new_argc + 1 + envc + 1) * sizeof(unsigned long) +
			      (size_t)auxc * sizeof(Elf_auxv_t);
		uintptr_t base = ((uintptr_t)&frame_anchor - 1024ul - need) & ~(uintptr_t)15ul;
		out_sp = (unsigned long *)base;
		dst = (char **)(out_sp + 1);
		dst_env = dst + new_argc + 1;
		dst_aux = (Elf_auxv_t *)(dst_env + envc + 1);
	}
	for (int i = 0; i < new_argc; i++)
		dst[i] = argv[target + i];
	dst[new_argc] = NULL;
	for (int i = 0; i < envc; i++)
		dst_env[i] = env[i];
	dst_env[envc] = NULL;
	for (int i = 0; i < auxc; i++)
		dst_aux[i] = auxv[i];
	*out_sp = (unsigned long)new_argc;
	return out_sp;
}

/* An FD at exactly the number every process of the view inherits. */
static int fixed_fd(int fd, int number, const char *what)
{
	if (fd < 0)
		z_errx(1, "cannot open the %s", what);
	long high = z_syscall(__NR_fcntl, fd, 0 /* F_DUPFD */, number, 0, 0, 0);
	z_close(fd);
	if (high != number)
		z_errx(1, "%s: FD %d is taken", what, number);
	return number;
}

/* The container's shared state (docs/OCI.md R4, R5): a new mount table
 * and the owner database, inherited by every guest process. */
static void container_state_open(payload_config_t *cfg, const struct loader_options *opt)
{
	if (opt->emulate_mounts || opt->mount_table) {
		/* A file joins the processes that use the same one (docker exec
		 * into a running container); a new one is empty. */
		long fd = opt->mount_table ?
			z_syscall(__NR_openat, AT_FDCWD, (long)opt->mount_table, 02 /* O_RDWR */ | 0100 /* O_CREAT */,
				  0600, 0, 0) :
			z_syscall(__NR_memfd_create, (long)"elf-mounts", 0, 0, 0, 0, 0);
		/* A file in use keeps its size; a new one (and the memfd, whose
		 * fstat size HongMeng does not report as 0) gets the table's. */
		struct stat st;
		long size = -1;
		if (fd >= 0 && opt->mount_table && z_syscall(__NR_fstat, fd, (long)&st, 0, 0, 0, 0) == 0)
			size = st.st_size;
		int ready = size == CONFIG_MOUNT_TABLE_BYTES ||
			((size == 0 || !opt->mount_table) &&
			 z_syscall(__NR_ftruncate, fd, CONFIG_MOUNT_TABLE_BYTES, 0, 0, 0, 0) == 0);
		if (fd >= 0 && !ready) {
			z_close((int)fd);
			fd = -1;
		}
		cfg->mount_table_fd = fixed_fd((int)fd, CONFIG_MOUNT_TABLE_FD, "mount table");
		if (cfg->mount_scratch[0]) {
			long rc = z_syscall(__NR_mkdirat, AT_FDCWD, (long)cfg->mount_scratch, 0700, 0, 0, 0);
			if (rc < 0 && rc != -17 /* EEXIST */)
				z_errx(1, "cannot create the mount scratch %s", cfg->mount_scratch);
		}
	}
	if (opt->owner_db) {
		int fd = z_openat(AT_FDCWD, opt->owner_db, O_RDWR);
		char magic[8];
		if (fd >= 0 && (z_read(fd, magic, 8) != 8 || z_strncmp(magic, "ELFOWN1", 8))) {
			z_close(fd);
			z_errx(1, "not an owner database: %s", opt->owner_db);
		}
		cfg->owner_db_fd = fixed_fd(fd, CONFIG_OWNER_DB_FD, "owner database");
	}
	if ((cfg->userspace_exec || opt->proctab) && cfg->proctab_fd < 0) {
		long fd = opt->proctab ?
			z_syscall(__NR_openat, AT_FDCWD, (long)opt->proctab,
				  02 /* O_RDWR */ | 0100 /* O_CREAT */, 0600, 0, 0) :
			z_syscall(__NR_memfd_create, (long)"svbox-proctab", 0, 0, 0, 0, 0);
		struct stat st;
		long size = -1;
		if (fd >= 0 && opt->proctab && z_syscall(__NR_fstat, fd, (long)&st, 0, 0, 0, 0) == 0)
			size = st.st_size;
		int ready = (size == CONFIG_PROCTAB_BYTES) ||
			((size == 0 || !opt->proctab) &&
			 z_syscall(__NR_ftruncate, fd, CONFIG_PROCTAB_BYTES, 0, 0, 0, 0) == 0);
		if (fd >= 0 && ready) {
			cfg->proctab_fd = fixed_fd((int)fd, CONFIG_PROCTAB_FD, "process table");
		} else if (fd >= 0) {
			z_close((int)fd);
		}
	}
	if (cfg->lower_count > 0 && !cfg->isolate && cfg->vfs_cache_fd < 0) {
		int has_plain_lower = 0;
		for (int i = 0; i < cfg->lower_count && i < CONFIG_MAX_LOWERS; i++) {
			if (!cfg->lower_image[i][0]) {
				has_plain_lower = 1;
				break;
			}
		}
		if (has_plain_lower) {
			long fd = z_syscall(__NR_memfd_create, (long)"svbox-vfs-cache", 0, 0, 0, 0, 0);
			if (fd >= 0) {
				if (z_syscall(__NR_ftruncate, fd, CONFIG_VFS_CACHE_BYTES, 0, 0, 0, 0) == 0) {
					long high = z_syscall(__NR_fcntl, fd, 0 /* F_DUPFD */,
							      CONFIG_VFS_CACHE_FD, 0, 0, 0);
					z_close((int)fd);
					if (high == CONFIG_VFS_CACHE_FD) {
						cfg->vfs_cache_fd = CONFIG_VFS_CACHE_FD;
					} else if (high >= 0) {
						z_close((int)high);
					}
				} else {
					z_close((int)fd);
				}
			}
		}
	}
}

static void proctab_publish_loader(const payload_config_t *cfg, char **gargv, int gargc)
{
	if (cfg->proctab_fd < 0)
		return;
	struct svbox_proc_entry *tab = z_mmap(NULL, CONFIG_PROCTAB_BYTES,
					      PROT_READ | PROT_WRITE, MAP_SHARED,
					      cfg->proctab_fd, 0);
	if (tab == (void *)-1)
		return;
	int32_t my_pid = (int32_t)z_syscall(__NR_getpid);
	int slot = -1;
	for (int i = 0; i < CONFIG_PROCTAB_SLOTS; i++) {
		if (__atomic_load_n(&tab[i].pid, __ATOMIC_ACQUIRE) == my_pid) {
			slot = i;
			break;
		}
	}
	if (slot < 0) {
		int start = (my_pid >= 0 ? my_pid : -my_pid) % CONFIG_PROCTAB_SLOTS;
		for (int k = 0; k < CONFIG_PROCTAB_SLOTS; k++) {
			int i = (start + k) % CONFIG_PROCTAB_SLOTS;
			int32_t p = __atomic_load_n(&tab[i].pid, __ATOMIC_RELAXED);
			if (p == 0 || z_syscall(__NR_kill, p, 0, 0, 0, 0, 0) == -3 /* -ESRCH */) {
				if (__atomic_compare_exchange_n(&tab[i].pid, &p, my_pid, 0,
								__ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
					slot = i;
					break;
				}
			}
		}
	}
	if (slot >= 0) {
		struct svbox_proc_entry *e = &tab[slot];
		uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
		if (s & 1u) s++;
		__atomic_store_n(&e->seq, s + 1u, __ATOMIC_RELEASE);
		e->pid = my_pid;
		size_t el = z_strlen(cfg->exec_exe);
		if (el >= sizeof(e->exe)) el = sizeof(e->exe) - 1;
		z_memcpy(e->exe, cfg->exec_exe, el);
		e->exe[el] = '\0';
		e->exe_len = (uint16_t)el;
		size_t cl = 0;
		for (int i = 0; i < gargc && cl + 1 < sizeof(e->cmd); i++) {
			const char *a = gargv[i] ? gargv[i] : "";
			size_t al = z_strlen(a);
			if (cl + al + 1 > sizeof(e->cmd))
				al = sizeof(e->cmd) - 1 - cl;
			if (al) z_memcpy(e->cmd + cl, a, al);
			cl += al;
			e->cmd[cl++] = '\0';
		}
		if (cl == 0 && el > 0) {
			size_t al = el < sizeof(e->cmd) - 1 ? el : sizeof(e->cmd) - 1;
			z_memcpy(e->cmd, e->exe, al);
			e->cmd[al] = '\0';
			cl = al + 1;
		}
		e->cmd_len = (uint16_t)cl;
		__atomic_store_n(&e->seq, s + 2u, __ATOMIC_RELEASE);
	}
	z_munmap(tab, CONFIG_PROCTAB_BYTES);
}

void z_entry(unsigned long *sp, void (*fini)(void))
{
	static payload_config_t cfg;
	static struct image prog, interp;
	static char interp_buf[CONFIG_MAX_PATH];
	static char lower_file[CONFIG_MAX_PATH], lower_host[CONFIG_MAX_PATH];
	static char bf_guest_path[CONFIG_MAX_PATH], bf_interp_host[CONFIG_MAX_PATH];
	struct loader_options opt;
	(void)fini;

	z_printf_enabled = 0;
	int argc = (int)*sp;
	char **argv = (char **)(sp + 1), **host_env = &argv[argc + 1], **p = host_env;
	while (*p++)
		;
	Elf_auxv_t *auxv = (Elf_auxv_t *)p;

	options_parse(argc, argv, &cfg, &opt);
	if (opt.show_help) {
		options_print_help(1);
		z_exit(0);
	}
	if (opt.show_version) {
		z_fdprintf(1, "svbox %s\n", SVBOX_VERSION);
		z_exit(0);
	}
	if (opt.filter_dump) {
		guest_filter_dump(cfg.device_mask);
		z_exit(0);
	}
	z_printf_enabled = cfg.log_level != LOG_LEVEL_NONE;
	hook_set_section_scan(cfg.seccomp_backstop);
	normalize_host_path(cfg.root, CONFIG_MAX_PATH);
	for (int i = 0; i < cfg.lower_count; i++)
		normalize_host_path(cfg.lower[i], CONFIG_MAX_PATH);
	for (int i = 0; i < cfg.bind_count; i++)
		normalize_host_path(cfg.binds[i].dst, CONFIG_MAX_PATH);
	/* An isolated child cannot name files: its state came via handoff FD. */
	int isolated_child = opt.child && cfg.isolate;
	if (isolated_child) {
		if (cfg.loader_fd < 0 || !cfg.loader_path[0] || opt.exec_fd < 0)
			z_errx(1, "isolated child loader needs its loader and program FDs");
	} else {
		int uexec_detected = 0;
		mark_case_aliases(&cfg);
		resolve_self_path(cfg.loader_path, CONFIG_MAX_PATH,
				  argc > 0 ? argv[0] : NULL, auxv, &uexec_detected);
		if (uexec_detected)
			cfg.userspace_exec = 1;
	}

	/* A guest exec names the program with --exec-target (its argv may be
	 * empty); otherwise the program is the first argument. */
	if (!opt.exec_target && opt.target >= argc)
		z_errx(1, "no program to run");
	const char *file = opt.exec_target ? opt.exec_target : argv[opt.target];
	const char *named = file;
	char **bf_argv = NULL;
	int bf_argc = 0;
	int bf_execfd = -1;
	if (!opt.child) {
		/* The initial program is named relative to the root. */
		if (cfg.root[0] && file[0] == '/')
			z_errx(1, "absolute path not allowed with --root; use a path relative to it");
		if (cfg.root[0] && z_chdir(cfg.root) < 0)
			z_errx(1, "chdir to root %s failed", cfg.root);
		/* R6: the program may come from a lower layer or --ro-file-map. */
		struct stat st;
		if ((cfg.lower_count && z_newfstatat(AT_FDCWD, file, &st, 0) < 0) ||
		    (cfg.ro_file_map[0] && file[0] != '/')) {
			lower_file[0] = '/';
			copy_cstr(lower_file + 1, sizeof(lower_file) - 1, file);
			file = resolve_interp_path(&cfg, lower_file, lower_host, sizeof(lower_host));
		}
		if (!cfg.glue_dir[0])
			choose_glue_dir(&cfg, host_env);
		if (!cfg.prof_enabled)
			choose_prof_path(&cfg, host_env);
		choose_lazy_exec_env(&cfg, host_env);
		/* --binfmt: dispatch foreign-architecture initial binaries through the
		 * configured interpreter while keeping guest exec_exe / comm semantics. */
		if (cfg.binfmt_count > 0) {
			int bfd = z_openat(AT_FDCWD, file, O_RDONLY);
			if (bfd >= 0) {
				uint8_t hdr[256];
				ssize_t hn = z_read(bfd, hdr, 255);
				int keep_bfd = 0;
				if (hn > 0 && !binfmt_is_native_aarch64_elf(hdr, (int)hn)) {
					const struct binfmt_entry *bf = binfmt_find_match(&cfg, hdr, (int)hn);
					if (bf) {
						if (bf->flags & BINFMT_FLAG_OPEN) {
							z_syscall(__NR_lseek, bfd, 0, 0, 0, 0, 0);
							if (bfd < 3) {
								long hi = z_syscall(__NR_fcntl, bfd, 0 /* F_DUPFD */, 3, 0, 0, 0);
								z_close(bfd);
								bfd = (int)hi;
							}
							if (bfd >= 0) {
								z_syscall(__NR_fcntl, bfd, 2 /* F_SETFD */, 0, 0, 0, 0);
								bf_execfd = bfd;
								keep_bfd = 1;
							}
						}
						if (opt.isolate && !(bf->flags & BINFMT_FLAG_GUEST))
							z_errx(1, "binfmt host interpreter not allowed with --isolate; use :G");
						const char *f = named;
						while (f[0] == '.' && f[1] == '/')
							for (f += 2; *f == '/'; f++)
								;
						if (f[0] == '/') {
							copy_cstr(bf_guest_path, sizeof(bf_guest_path), f);
						} else if (cfg.root[0]) {
							bf_guest_path[0] = '/';
							copy_cstr(bf_guest_path + 1, sizeof(bf_guest_path) - 1, f);
						} else if (z_getcwd(bf_guest_path, sizeof(bf_guest_path))) {
							join_paths(bf_guest_path, sizeof(bf_guest_path),
								   bf_guest_path, z_strlen(bf_guest_path), f);
						} else {
							copy_cstr(bf_guest_path, sizeof(bf_guest_path), named);
						}
						if (bf->flags & BINFMT_FLAG_GUEST) {
							file = resolve_interp_path(&cfg, bf->interp,
										   bf_interp_host,
										   sizeof(bf_interp_host));
						} else {
							file = bf->interp;
							opt.exec_host_interp = 1;
						}
						int rem = argc - opt.target;
						size_t bytes = (size_t)(rem + 5) * sizeof(char *);
						bf_argv = z_mmap(NULL, bytes, PROT_READ | PROT_WRITE,
								 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
						if (bf_argv == (void *)-1)
							z_errx(1, "out of memory");
						char *orig0 = argv[opt.target];
						bf_argv[bf_argc++] = (char *)bf->interp;
						if (bf->flags & BINFMT_FLAG_ARGV0) {
							bf_argv[bf_argc++] = "-0";
							bf_argv[bf_argc++] = orig0;
							bf_argv[bf_argc++] = bf_guest_path;
						} else if (bf->flags & BINFMT_FLAG_PRESERVE) {
							bf_argv[bf_argc++] = bf_guest_path;
							bf_argv[bf_argc++] = orig0;
						} else {
							bf_argv[bf_argc++] = bf_guest_path;
						}
						for (int i = opt.target + 1; i < argc; i++)
							bf_argv[bf_argc++] = argv[i];
						bf_argv[bf_argc] = NULL;
					}
				}
				if (!keep_bfd && bfd >= 0)
					z_close(bfd);
			}
		}
	} else if (!isolated_child && !is_elf_file_at(AT_FDCWD, file)) {
		z_errx(1, "target is not ELF: %s", file);
	}
	choose_exec_exe(&cfg, &opt, named);
	if (!opt.child)
		container_state_open(&cfg, &opt);
	/* The broker starts before anything of the guest is loaded. */
	if (opt.isolate && !cfg.isolate) {
		/* The loader file (the exec trust chain) and the devices the guest
		 * opens itself: checked and protected before the broker starts. */
		broker_guard_trust(cfg.device_mask, cfg.loader_path);
		broker_start(&cfg);
		/* Every guest exec re-executes this binary through an FD. */
		int self = z_openat(AT_FDCWD, cfg.loader_path, O_RDONLY);
		long high = self < 0 ? self : z_syscall(__NR_fcntl, self, 0 /* F_DUPFD */,
							CONFIG_ISOLATE_LOADER_FD, 0, 0, 0);
		if (high < 0)
			z_errx(1, "isolate: cannot open the loader binary");
		z_close(self);
		/* The filter lets only this FD number run. */
		if (high != CONFIG_ISOLATE_LOADER_FD)
			z_errx(1, "isolate: FD %d is taken", CONFIG_ISOLATE_LOADER_FD);
		broker_guard_loader_fd((int)high);
		cfg.loader_fd = (int32_t)high;
		/* The owners fake_id0 reports as root, for every guest process. */
		int n = 0;
		cfg.owners[n][0] = (uint32_t)z_syscall(__NR_getuid);
		cfg.owners[n++][1] = (uint32_t)z_syscall(__NR_getgid);
		for (int i = -1; i < cfg.bind_count && n < CONFIG_OWNERS; i++) {
			const char *host = i < 0 ? cfg.root : cfg.binds[i].dst;
			struct stat st;
			if (host[0] && z_newfstatat(AT_FDCWD, host, &st, 0) == 0 && (st.st_mode & 0170000) == 0040000) {
				cfg.owners[n][0] = st.st_uid;
				cfg.owners[n++][1] = st.st_gid;
			}
		}
		cfg.owner_count = n;
	}
	int envc;
	char **env = environment(&cfg, &opt, host_env, &envc);
	if (!opt.child && cfg.mode == CONFIG_MODE_CONTAINER) {
		size_t total = 0;
		for (int i = 0; i < envc; i++)
			total += z_strlen(env[i]) + 1;
		if (total > 0) {
			char *buf = z_mmap(NULL, ROUND_PG(total), PROT_READ | PROT_WRITE,
					   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (buf != (void *)-1 && (uintptr_t)buf < 0x100000000UL) {
				char *hi = z_mmap((void *)0x4000000000UL, ROUND_PG(total),
						  PROT_READ | PROT_WRITE,
						  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
				if (hi != (void *)-1 && (uintptr_t)hi >= 0x100000000UL) {
					z_munmap(buf, ROUND_PG(total));
					buf = hi;
				} else if (hi != (void *)-1) {
					z_munmap(hi, ROUND_PG(total));
				}
			}
			if (buf != (void *)-1) {
				size_t off = 0;
				for (int i = 0; i < envc; i++) {
					size_t l = z_strlen(env[i]) + 1;
					z_memcpy(buf + off, env[i], l);
					off += l;
				}
				z_mprotect(buf, ROUND_PG(total), PROT_READ);
				cfg.init_env_addr = (uint64_t)(uintptr_t)buf;
				cfg.init_env_size = (uint64_t)total;
			}
		} else {
			/* Sentinel: empty container environment (0 bytes). */
			cfg.init_env_addr = 1;
			cfg.init_env_size = 0;
		}
	}

	/* When a compat32 virtual device is configured, pre-reserve a 256 MiB
	 * PROT_NONE|MAP_NORESERVE VA window above 4 GiB (between loader and
	 * payload) for svbox internal runtime mappings so compat32 translators
	 * that fill [4 GiB, TASK_SIZE) with PROT_NONE walls cannot push svbox
	 * internal allocations into the 32-bit guest address space. */
	int has_compat32 = 0;
	for (int i = 0; i < cfg.vdev_count; i++) {
		if (cfg.vdevs[i].type == VDEV_TYPE_COMPAT32) {
			has_compat32 = 1;
			break;
		}
	}
	if (has_compat32 && !cfg.internal_arena_base) {
		static const uint64_t arena_hints[] = {
			0x3f20000000ULL, 0x3f40000000ULL, 0x3f60000000ULL
		};
		const size_t arena_sz = 256UL * 1024UL * 1024UL;
		for (unsigned hi = 0; hi < 3; hi++) {
			void *a = loader_mmap_fixed_noreplace((void *)(uintptr_t)arena_hints[hi],
							      arena_sz, PROT_NONE,
							      MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
							      -1, 0);
			if (a == (void *)(uintptr_t)arena_hints[hi]) {
				cfg.internal_arena_base = arena_hints[hi];
				cfg.internal_arena_size = arena_sz;
				break;
			}
			if (a != (void *)-1)
				z_munmap(a, arena_sz);
		}
	}

	g_loader_replace_payload = (opt.child && cfg.userspace_exec);
	const char *payload_src = opt.payload ? opt.payload :
				  (cfg.payload_path[0] ? cfg.payload_path : NULL);
	unsigned long payload_entry = payload_load(payload_src);
	hook_set_section_scan(cfg.seccomp_backstop);
	/* Userspace compat32 binary translators maintain static PC tables
	 * (interrupt_restart_list / safemem_trap_list) over their own svc #0 sites
	 * to interrupt blocking syscalls on async signals (e.g. GC stop-the-world).
	 * Keep the translator image bit-for-bit unmodified when --seccomp-backstop
	 * is active: hot sync/time/poll/I/O syscalls run natively via seccomp ALLOW
	 * at their original PCs, while VFS/ioctl/mmap trap cleanly via SIGSYS. */
	int is_compat32_interp = (has_compat32 && (bf_argv != NULL || opt.binfmt_exec_fd >= 0));
	int match_no_inline = 0;
	for (int i = 0; i < cfg.no_inline_patch_count && !match_no_inline; i++) {
		const char *pfx = cfg.no_inline_patch_prefixes[i];
		size_t plen = z_strlen(pfx);
		if (plen > 0 && z_strncmp(cfg.exec_exe, pfx, plen) == 0 &&
		    (cfg.exec_exe[plen] == '\0' || cfg.exec_exe[plen] == '/' ||
		     (plen == 1 && pfx[0] == '/')))
			match_no_inline = 1;
	}
	g_loader_seccomp_backstop = cfg.seccomp_backstop;
	g_loader_no_inline_patch = (cfg.seccomp_backstop &&
				    (cfg.no_inline_patch_all || is_compat32_interp || match_no_inline));
	g_loader_direct_exec_map = (cfg.ro_file_map[0] != '\0');
	g_loader_ro_exec_policy = cfg.ro_exec_policy;
	g_loader_lazy_disabled = cfg.lazy_exec_disabled;
	g_loader_shared_rx_disabled = cfg.shared_rx_disabled;
	g_loader_lazy_thresh = cfg.lazy_thresh_bytes ? cfg.lazy_thresh_bytes : (1u * 1024u * 1024u);
	g_loader_lazy_chunk_shift = (cfg.lazy_chunk_shift >= 16u && cfg.lazy_chunk_shift <= 20u)
				    ? cfg.lazy_chunk_shift : 17u;
	hook_set_scratch(cfg.isolate ? NULL : cfg.mount_scratch);
	/* An isolated child reads the program and interpreter from the FDs the
	 * broker opened (and closes them); otherwise they are opened here. */
	g_loader_vma_is_interp = 0;
	load(&prog, file, isolated_child ? opt.exec_fd : -1, payload_entry);
	const char *interp_path = interpreter(&prog, file, &cfg, &opt, interp_buf, sizeof(interp_buf));
	if (interp_path) {
		g_loader_vma_is_interp = 1;
		size_t il = z_strlen(interp_path);
		if (il >= sizeof(cfg.exec_interp_path))
			il = sizeof(cfg.exec_interp_path) - 1;
		z_memcpy(cfg.exec_interp_path, interp_path, il);
		cfg.exec_interp_path[il] = '\0';
		load(&interp, interp_path, isolated_child ? opt.exec_interp_fd : -1, payload_entry);
	} else if (opt.exec_interp_fd > 2)
		z_close(opt.exec_interp_fd);
	hook_release_cache();
	/* fexecve: the program is loaded; this descriptor copy is not the guest's. */
	if (!isolated_child && opt.exec_fd > 2)
		z_close(opt.exec_fd);

	int execfd_aux = opt.child ? opt.binfmt_exec_fd : bf_execfd;
	Elf_auxv_t guest_auxv[CONFIG_AUXV_PAIRS];
	build_auxv(guest_auxv, CONFIG_AUXV_PAIRS, auxv, execfd_aux);
	set_auxv(guest_auxv, &prog, interp_path ? &interp : NULL,
		 opt.exec_path ? opt.exec_path :
		 bf_argv ? bf_guest_path :
		 opt.target < argc ? argv[opt.target] : file);
	if (cfg.ro_exec_policy == 2) {
		/* In 0-WCM hybrid mode, hide exotic ARMv8.2+ ISA extensions not translated
		 * by Wasm AOT / MT-SB (JSCVT, FCMA, SHA3, SM3, SM4, SHA512, SVE, ASIMDFHM,
		 * and HWCAP2 SVE2/BF16/I8MM/MTE/BTI) so BoringSSL/Cronet/Skia stay on fast
		 * standard ARMv8.0+AES+SHA2+NEON+CRC32+ATOMICS paths. */
		const uint64_t kHybridHwcapClear =
			(1ULL << 13) | (1ULL << 14) | (1ULL << 17) | (1ULL << 18) |
			(1ULL << 19) | (1ULL << 21) | (1ULL << 22) | (1ULL << 23);
		for (size_t ai = 0; ai < CONFIG_AUXV_PAIRS && guest_auxv[ai].a_type != AT_NULL; ai++) {
			if (guest_auxv[ai].a_type == AT_HWCAP)
				guest_auxv[ai].a_un.a_val &= ~kHybridHwcapClear;
			else if (guest_auxv[ai].a_type == 26 /* AT_HWCAP2 */)
				guest_auxv[ai].a_un.a_val = 0;
		}
	}
	if (!bf_argv && opt.target < argc && argv[opt.target]) {
		cfg.guest_argv0_addr = (uint64_t)(uintptr_t)argv[opt.target];
		const char *last = argv[argc - 1];
		if (last >= argv[opt.target])
			cfg.guest_argv_len = (uint64_t)((last - argv[opt.target]) + z_strlen(last) + 1);
		else
			cfg.guest_argv_len = (uint64_t)(z_strlen(argv[opt.target]) + 1);
	} else {
		cfg.guest_argv0_addr = 0;
		cfg.guest_argv_len = 0;
	}
	cfg.main_start_stack = (uint64_t)(uintptr_t)sp;
	configure_payload(payload_entry, &cfg, guest_auxv);
	if (cfg.log_level != LOG_LEVEL_NONE)
		debugger_install();
	payload_bootstrap(payload_entry);
	if (!opt.child) {
		if (cfg.cpu_mask) {
			unsigned long mask[2] = { (unsigned long)cfg.cpu_mask, 0ul };
			z_syscall(__NR_sched_setaffinity, 0, sizeof(mask), mask, 0, 0, 0);
		}
		if (cfg.nice_val != 0x7fffffff) {
			z_syscall(__NR_setpriority, 0 /* PRIO_PROCESS */, 0, cfg.nice_val, 0, 0, 0);
		}
		if (cfg.sched_policy >= 0) {
			int sp[1] = { 0 };
			z_syscall(__NR_sched_setscheduler, 0, cfg.sched_policy, sp, 0, 0, 0);
		}
	}
	if (cfg.seccomp_backstop) {
		int has_lazy_layer = 0;
		for (int i = 0; i < cfg.lower_count; i++)
			if (cfg.lower_image[i][0]) { has_lazy_layer = 1; break; }
		int fast_io = (!cfg.isolate && !has_lazy_layer);
		backstop_install(payload_entry, !opt.child, cfg.trap_sigsys, fast_io,
				 cfg.userspace_exec, cfg.hybrid_arena_gb > 0);
	} else if (cfg.trap_sigsys)
		backstop_install(payload_entry, 0, 1, 0, cfg.userspace_exec, 0);
	/* --cwd: the guest directory, through the root and binds (the program
	 * and its interpreter are loaded: they were named from the root). */
	if (opt.cwd && !opt.child) {
		char host[CONFIG_MAX_PATH];
		const char *dir = resolve_interp_path(&cfg, opt.cwd, host, sizeof(host));
		if (z_chdir(dir) < 0)
			z_errx(1, "cannot enter working directory %s", opt.cwd);
	}
	/* Last of the initial loader's own work: from here on no guest process
	 * names a file except through the broker. */
	if (cfg.isolate && !opt.child)
		guest_filter_install(cfg.device_mask);
	/* /proc/<pid>/{comm,stat,status} name the guest program, not the loader. */
	const char *name = opt.exec_name ? opt.exec_name : cfg.exec_exe;
	for (const char *c = name; *c; c++)
		if (*c == '/' && c[1])
			name = c + 1;
	if (*name)
		z_prctl(15 /* PR_SET_NAME */, (unsigned long)name, 0);
	if (cfg.proctab_fd >= 0)
		proctab_publish_loader(&cfg, opt.target < argc ? &argv[opt.target] : NULL,
				       opt.target < argc ? argc - opt.target : 0);
	sp = rebuild_stack(sp, bf_argv ? bf_argv : argv, bf_argv ? bf_argc : argc,
			   bf_argv ? 0 : opt.target, env, envc, guest_auxv, auxv);
	z_trampo((void (*)(void))(interp_path ? interp.entry : prog.entry), sp, z_fini);
	z_exit(0);
}
