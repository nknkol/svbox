/* SPDX-License-Identifier: MIT */
/* The loader: runs a guest program (and every program it executes, through
 * re-execution with --child-loader) with the payload installed. */
#ifndef LOADER_H
#define LOADER_H

#include <stddef.h>
#include <stdint.h>
#include <signal.h>

#include "config.h"
#include "z_asm.h"
#include "z_elf.h"
#include "z_syscalls.h"
#include "z_utils.h"

#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0x20000
#endif
#define MAP_FIXED_NOREPLACE_ 0x100000

#define PAGE_SIZE   4096ul
#define ROUND_PG(x) (((x) + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1))
#define TRUNC_PG(x) ((x) & ~(PAGE_SIZE - 1))

#define LOADER_MAX_ENVS 512

/* Command line: the user's options, and the child-loader handoff state. */
struct loader_options {
	int child;              /* internal --__handoff-fd child exec */
	int show_help;          /* -h / --help */
	int show_version;       /* -V / --version */
	int target;             /* argv index of the program and its arguments */
	const char *payload;    /* --payload: a payload file, not the embedded one */
	const char *envs[LOADER_MAX_ENVS]; /* -e KEY=VALUE */
	int env_count;
	/* Child exec handoff fields (populated from svbox_handoff_t). */
	const char *exec_target; /* host path the payload resolved */
	const char *exec_path;   /* the path the guest passed (AT_EXECFN) */
	const char *exec_interp; /* payload-resolved PT_INTERP (file access guard) */
	const char *exec_exe;    /* guest path of the program (/proc/self/exe) */
	const char *exec_name;   /* basename for the kernel comm */
	int exec_fd;             /* fexecve or isolated program FD */
	int isolate;             /* --isolate: start the broker (initial loader) */
	int exec_interp_fd;      /* isolation: the interpreter, opened by the broker */
	int exec_host_interp;    /* --binfmt H: load target's PT_INTERP from host path */
	int binfmt_exec_fd;      /* --binfmt O: target binary FD passed via AT_EXECFD */
	int filter_dump;         /* --dump-filter: print the guest filter */
	const char *cwd;         /* -w / --workdir: guest working directory */
	int emulate_mounts;      /* --emulate-mounts: a new shared mount table */
	const char *mount_table; /* --mount-table: a mount table file (shared by exec) */
	const char *owner_db;    /* --owner-db: the owner database file */
	const char *proctab;     /* --proctab: shared process table file (userspace-exec) */
};

/* devices.c: the isolation constant page (docs/ISOLATION.md, "GPU 设备"). */
#define ISOLATE_DEVICES 4
#define ISOLATE_PATH_MAX 64
#define ISOLATE_PAGE_MAGIC "elf-isolate-pg1"
union isolate_page {
	struct {
		char magic[16];  /* lets probes find the page */
		char empty[16];  /* the empty path of every isolated execveat */
		char path[ISOLATE_DEVICES][ISOLATE_PATH_MAX];
	} table;
	char page[PAGE_SIZE];
};
extern const union isolate_page g_isolate_page;
int isolate_device_index(const char *path);

/* options.c */
void options_parse(int argc, char **argv, payload_config_t *cfg, struct loader_options *opt);
void options_print_help(int fd);

/* paths.c: host paths and the guest view the loader itself needs. */
void copy_cstr(char *dst, size_t cap, const char *src);
void copy_substr(char *dst, size_t cap, const char *src, size_t len);
int has_prefix(const char *path, const char *prefix);
size_t join_paths(char *out, size_t cap, const char *left, size_t left_len, const char *right);
void normalize_host_path(char *path, size_t cap);
void mark_case_aliases(payload_config_t *cfg);
int resolve_self_path(char *out, size_t cap, const char *argv0,
		      const Elf_auxv_t *auxv, int *used_uexec);
const char *resolve_interp_path(const payload_config_t *cfg, const char *in, char *out, size_t cap);
int is_elf_file_at(int dirfd, const char *path);

/* elf_load.c */
#define ELF_MAX_PHNUM 256
extern unsigned long g_payload_lo, g_payload_hi;
extern struct init_vma g_loader_vmas[CONFIG_MAX_INIT_VMAS];
extern unsigned g_loader_vma_count;
void *loader_mmap_fixed_noreplace(void *addr, size_t len, int prot, int extra_flags, int fd, off_t off);
extern unsigned g_loader_vma_is_interp;
extern int g_loader_no_inline_patch;
extern int g_loader_seccomp_backstop;
extern int g_loader_direct_exec_map;
extern int g_loader_replace_payload;
extern int g_loader_ro_exec_policy;
extern uint32_t g_loader_lazy_disabled;
extern uint32_t g_loader_shared_rx_disabled;
extern uint32_t g_loader_lazy_thresh;
extern uint32_t g_loader_lazy_chunk_shift;
extern struct init_lazy_seg g_loader_lazy_segs[CONFIG_MAX_INIT_LAZY_SEGS];
extern unsigned g_loader_lazy_count;
void elf_read_headers(int fd, Elf_Ehdr *ehdr, Elf_Phdr *phdr, const char *file);
unsigned long elf_load_image(int fd, const Elf_Ehdr *ehdr, const Elf_Phdr *phdr,
			     unsigned long payload_entry, const char *file);
unsigned long payload_load(const char *path);
payload_config_t *payload_config_of(unsigned long entry);

/* hook.c */
void hook_set_section_scan(int enabled);
void hook_set_scratch(const char *scratch_dir);
void hook_release_cache(void);
long install_hook_file(void *target_base, size_t target_size, void *payload_entry, int prot,
		       int fd, unsigned long file_off);
void hook_reserve_lazy_islands(uintptr_t seg_lo, uintptr_t seg_hi, size_t seg_size,
			       uint64_t *before_base, uint64_t *before_size,
			       uint64_t *after_base, uint64_t *after_size);
extern uint64_t g_loader_islands[64][2];
extern unsigned g_loader_island_count;
extern uint64_t g_loader_brk_buf;
extern uint32_t g_loader_brk_count;
extern uint32_t g_loader_brk_bytes;

/* signals.c */
typedef void (*signal_handler_t)(int, siginfo_t *, void *);
int signal_install(int sig, signal_handler_t handler, unsigned long flags);
void die_of_signal(int sig);
void debugger_install(void);
void sigsys_trap_install(void);
int sigsys_install_handler(signal_handler_t handler);

/* broker.c (isolation mode) */
void broker_start(payload_config_t *cfg);
void broker_guard_trust(uint32_t mask, const char *loader_path);
void broker_guard_loader_fd(int fd);
void guest_filter_install(uint32_t device_mask);
void guest_filter_dump(uint32_t device_mask);

/* backstop.c */
void backstop_install(unsigned long payload_entry, int with_filter,
		      int trap_host_sigsys, int fast_io, int userspace_exec,
		      int managed_arena);

int platform_is_harmonyos(void);
int mprotect_exec(void *addr, size_t len, int prot);

#endif /* LOADER_H */
