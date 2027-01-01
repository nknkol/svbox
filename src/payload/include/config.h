#ifndef PAYLOAD_CONFIG_H
#define PAYLOAD_CONFIG_H

#include <stdint.h>

#define LOG_LEVEL_NONE   0
#define LOG_LEVEL_ERROR  1
#define LOG_LEVEL_WARN   2
#define LOG_LEVEL_INFO   3
#define LOG_LEVEL_DEBUG  4

#define CONFIG_MAGIC        0x484f4f4b /* "HOOK" */
#define CONFIG_VERSION      1

/* compat keeps the host environment and identity; container starts from a
 * clean environment and fake root (PRoot -0). */
#define CONFIG_MODE_COMPAT     0
#define CONFIG_MODE_CONTAINER  1

#define SVBOX_VERSION "0.1.0"

#define CONFIG_MAX_PATH     256
#define CONFIG_AUXV_PAIRS   64
#define CONFIG_MAX_BINDS    128
#define CONFIG_MAX_VDEVS    32
#define CONFIG_MAX_BINFMTS  8
#define BINFMT_MAX_MAGIC    32

#define BINFMT_KIND_ELF     0
#define BINFMT_KIND_MAGIC   1

#define BINFMT_FLAG_HOST     1u /* H (default): host filesystem interpreter */
#define BINFMT_FLAG_GUEST    2u /* G: guest VFS interpreter */
#define BINFMT_FLAG_PRESERVE 4u /* P: [interp, path, orig_argv0, argv1...] */
#define BINFMT_FLAG_ARGV0    8u /* 0: [interp, "-0", orig_argv0, path, argv1...] */
#define BINFMT_FLAG_OPEN    16u /* O: open target binary and pass FD via AT_EXECFD */

struct binfmt_entry {
    uint8_t  kind;
    uint8_t  elf_class;
    uint8_t  elf_data;
    uint8_t  magic_len;
    uint16_t elf_machine;
    uint16_t magic_off;
    uint32_t flags;
    uint8_t  magic[BINFMT_MAX_MAGIC];
    uint8_t  mask[BINFMT_MAX_MAGIC];
    char     interp[CONFIG_MAX_PATH];
};

struct vdev_entry {
    char guest[CONFIG_MAX_PATH];
    char sock[CONFIG_MAX_PATH];
    int32_t type; /* VDEV_TYPE_CHR=0, VDEV_TYPE_BINDER=1 */
};

#define CONFIG_MAX_INIT_VMAS 16
struct init_vma {
    uint64_t start;
    uint64_t end;
    uint64_t file_off;
    uint64_t dev;
    uint64_t ino;
    uint32_t is_interp;
    uint32_t _pad;
};

#define CONFIG_MAX_INIT_LAZY_SEGS 8
struct init_lazy_seg {
    uint64_t seg_start;
    uint64_t seg_size;
    uint64_t vaddr_off;
    uint64_t filesz;
    uint64_t file_off;
    uint64_t view_addr;
    uint64_t view_len;
    uint64_t view_pg_rem;
    uint64_t before_base;
    uint64_t before_size;
    uint64_t after_base;
    uint64_t after_size;
    uint64_t dev;
    uint64_t ino;
    uint64_t file_size;
    int64_t  mtime_sec;
    int64_t  mtime_nsec;
    uint32_t final_prot;
    uint32_t chunk_shift;
    int32_t  shared_rx_fd;
    int32_t  _rx_pad;
};

/* Internal child-loader exec handoff (not part of the public CLI).
 * --__handoff-fd carries a binary svbox_handoff_t in an unlinked memfd;
 * --__exec-exe remains in argv so /proc/<pid>/exe inspection of sibling
 * processes can recover the guest executable path from /proc/<pid>/cmdline. */
#define SVBOX_HANDOFF_MAGIC    0x53564258484E4431ull /* "SVBXHND1" */
#define SVBOX_HANDOFF_VERSION  1u
#define SVBOX_CHILD_HANDOFF_FD "--__handoff-fd"
#define SVBOX_CHILD_EXEC_EXE   "--__exec-exe"

#define CONFIG_OWNERS (CONFIG_MAX_BINDS + 2)
#define CONFIG_ISOLATE_DEVICES 4
/* Isolation mode: the loader FD every guest exec runs (the filter knows it). */
#define CONFIG_ISOLATE_LOADER_FD 898
/* Container mounts (docs/OCI.md, R4): the shared mount table every process
 * of the view maps (inherited at this number), and where tmpfs mounts get
 * their directories. */
#define CONFIG_MOUNT_TABLE_FD 901
#define CONFIG_MAX_MOUNTS 512
#define CONFIG_MOUNT_TABLE_BYTES 462848 /* container_state.h checks it */
/* Mount ids of one view: 0 the root, 1.. the binds, then the table slots. */
#define CONFIG_MOUNT_IDS (CONFIG_MAX_BINDS + 1 + CONFIG_MAX_MOUNTS)
/* Owner metadata (docs/OCI.md, R5): the owner database file, opened by the
 * initial loader (--owner-db PATH) and inherited at this number. */
#define CONFIG_OWNER_DB_FD 902
/* Shared container process table (used in userspace-exec mode where kernel
 * /proc/<pid>/cmdline is not updated by execve). */
#define CONFIG_PROCTAB_FD 903
#define CONFIG_PROCTAB_SLOTS 512
#define CONFIG_PROCTAB_BYTES (CONFIG_PROCTAB_SLOTS * 512)
/* Shared immutable --lower VFS cache (stat + ENOENT + readlink) inherited
 * across fork, execve, and userspace-exec (Stage 3). */
#define CONFIG_VFS_CACHE_FD    904
#define CONFIG_VFS_CACHE_BYTES (4u * 1024u * 1024u)
/* Per-PID-namespace domain shared PID table (Stage 4B). */
#define CONFIG_PIDNS_FD        905
#define CONFIG_PIDNS_BYTES     (8u * 1024u)

/* Stage 4: User-space Linux Namespace ABI -> parallel svbox isolation domain. */
#define NS_DOMAIN_MAX_IDMAPS 8
struct ns_id_range {
    uint32_t inside;
    uint32_t outside;
    uint32_t count;
};
struct svbox_ns_state {
    uint32_t active_mask;      /* bitmask of CLONE_NEW* entered in this domain */
    uint32_t domain_id;        /* unique domain id */
    uint32_t user_uid_map_cnt;
    uint32_t user_gid_map_cnt;
    struct ns_id_range uid_map[NS_DOMAIN_MAX_IDMAPS];
    struct ns_id_range gid_map[NS_DOMAIN_MAX_IDMAPS];
    uint8_t  setgroups_deny;   /* 1 = "deny" written to /proc/self/setgroups */
    uint8_t  user_caps_granted;/* 1 = domain-local virtual caps granted via CLONE_NEWUSER */
    uint8_t  uts_active;       /* 1 = private UTS hostname/domainname */
    uint8_t  ipc_active;       /* 1 = private IPC abstract_ns */
    uint8_t  net_active;       /* Stage 4B: CLONE_NEWNET loopback-only isolation */
    uint8_t  pid_active;       /* Stage 4B: CLONE_NEWPID active in this domain */
    uint8_t  pid_pending;      /* Stage 4B: unshare(CLONE_NEWPID) awaiting child fork */
    uint8_t  cap_bnd_set;      /* 1 = cap_bnd_mask tracks inherited PR_CAPBSET_DROP mask */
    char     uts_hostname[65];
    char     uts_domainname[65];
    char     _pad2[2];
    int32_t  pidns_fd;         /* CONFIG_PIDNS_FD (905) or -1 */
    int32_t  _pad3;
    uint64_t cap_bnd_mask;     /* inherited capability bounding set across execve */
};

struct svbox_proc_entry {
    uint32_t seq;      /* seqlock: odd while updating, even when stable */
    int32_t  pid;      /* host PID (0 = unused) */
    uint16_t exe_len;  /* strlen(exe) */
    uint16_t cmd_len;  /* byte length of NUL-separated guest cmdline */
    uint32_t _pad;
    char     exe[128]; /* guest executable path (/proc/<pid>/exe) */
    char     cmd[368]; /* guest cmdline (/proc/<pid>/cmdline) */
};
/* Copy-on-write root (docs/OCI.md, R6): read-only lower directories under
 * the root, topmost first (--lower DIR[:IMAGE], repeated); the root is upper. */
#define CONFIG_MAX_LOWERS 8
/* FDs the runtime holds: the loader FD (898), the isolation control
 * socket (899 up), the broker channels (900 up), the mount table (901) and
 * the owner database (902). --pass-fd refuses these numbers. */
#define CONFIG_RESERVED_FD_MIN 898
/* --pass-fd N: an inherited FD the caller hands to the guest, writable when
 * it was opened for writing. Known by its object (dev, ino) and access flags. */
#define CONFIG_MAX_PASSED_FDS 16
struct passed_fd {
    int32_t fd;
    uint32_t flags;  /* O_ACCMODE | O_APPEND as opened */
    uint64_t dev, ino;
};

#define BIND_FLAG_NOMNT 1u
#define BIND_FLAG_NODAC 2u

struct bind_entry {
    char src[CONFIG_MAX_PATH];
    char dst[CONFIG_MAX_PATH];
    /* Set by the loader when host names below the parent mount match this
     * mountpoint regardless of case: 1 + length of the parent's guest
     * prefix (matched exactly); the rest matches ignoring ASCII case. */
    uint32_t fold;
    /* Optional generic bind flags (e.g. BIND_FLAG_NOMNT: omit from /proc/mounts). */
    uint32_t flags;
};

/* What the FD runtime and mount access policy enforce (each level includes
 * the previous ones). GUARD_NONE disables the FD runtime completely for
 * zero fast-path overhead. */
enum guard_level {
    GUARD_NONE = 0, /* Fast path: no FD runtime overhead */
    GUARD_TRACK,    /* FD tracking runtime enabled, no mount policy */
    GUARD_OBSERVE,  /* --observe-mount-access: record origins only */
    GUARD_PATHS,    /* --guard-path-mutations: path-based changes */
    GUARD_FILES,    /* --guard-file-mutations: and FD-based changes */
    GUARD_READS,    /* --guard-file-access: and reads, listings, exec */
};

/* Written by the loader into the payload before the guest runs
 * (PAYLOAD_ABI_VERSION). `guard` MUST remain at offset 0 for entry.S. */
typedef struct payload_config {
    int32_t guard;           /* enum guard_level; offset 0 read by entry.S */
    int32_t log_level;       /* LOG_LEVEL_* */
    int32_t mode;            /* CONFIG_MODE_* */
    int32_t bind_count;
    char root[CONFIG_MAX_PATH];
    struct bind_entry binds[CONFIG_MAX_BINDS];
    /* Host path of the loader binary, re-executed for every guest exec. */
    char loader_path[CONFIG_MAX_PATH];
    /* Guest path of the running executable (interpreter for scripts), for
     * /proc/<pid>/exe. The kernel link names the loader instead. */
    char exec_exe[CONFIG_MAX_PATH];
    /* Glue tree base: PROOT_TMP_DIR, TMPDIR or /tmp of the initial loader. */
    char glue_dir[CONFIG_MAX_PATH];
    uint32_t fake_ids[8]; /* Guest r/e/s/fs uid then gid; all 0 initially. */
    /* --link-copy: a hard link the storage refuses becomes a copy. */
    int32_t link_copy;
    /* --seccomp-backstop: unhooked syscalls trap to the payload. */
    int32_t seccomp_backstop;
    /* --isolate: host path calls go to the broker (isolate_fd: its control
     * socket, inherited by every guest process). */
    int32_t isolate;
    int32_t isolate_fd;
    int32_t loader_fd; /* the loader binary, not close-on-exec */
    int32_t owner_count; /* isolation mode: owners known (else looked up) */
    uint32_t owners[CONFIG_OWNERS][2];
    /* --isolate-device: selected devices; the addresses of their paths and
     * of the empty execveat path in the loader's constant page (the filter
     * allows only those pointers). */
    uint32_t device_mask;
    uint64_t device_paths[CONFIG_ISOLATE_DEVICES];
    uint64_t empty_path;
    /* Loader image and the stub islands the loader created: guest memory
     * calls may not unmap, remap or reprotect them. */
    uint32_t protected_count;
    uint64_t protected_ranges[64][2];
    /* Supplementary groups (PRoot fake_id0); fake_group_count < 0: {0}. */
    int32_t fake_group_count;
    uint32_t fake_groups[32];
    /* uname overrides (PRoot -k for the release); empty keeps the kernel's. */
    char kernel_release[65];
    char kernel_sysname[65];
    /* --hostname: uname nodename; empty keeps the kernel's. */
    char hostname[65];
    /* --proc-cmdline: virtual /proc/cmdline string; empty falls back to host. */
    char proc_cmdline[256];
    /* Guarded build only (zero otherwise). */
    int32_t fd_state; /* Internal sealed exec handoff, -1 if absent. */
    /* --fd-capacity: FD records the runtime holds, when below the FD
     * numbers it holds (0: as many). For tests of the capacity boundary;
     * passed down the exec chain. */
    int32_t fd_capacity;
    /* Root then bind order, d/r/w; empty=legacy, guard selects partial enforcement. */
    char mount_access_observe[CONFIG_MAX_BINDS + 2];
    int32_t revalidate_file_fds; /* Re-derive regular-file origins, never trust snapshot tags. */
    int32_t allow_pipe_output; /* Newly created pipe2 write ends only. */
    int32_t allow_stdio_output; /* Revalidate pipe/TTY stdout+stderr, write/writev only. */
    int32_t allow_stream_input; /* Inherited pipe/socket/verified TTY reads in read guard mode. */
    int32_t allow_local_output; /* Writes to locally created sockets/eventfd/memfd. */
    /* R4: shared mount table FD (-1: mount calls are not emulated) and the
     * host directory for tmpfs mounts (empty: tmpfs is refused). */
    int32_t mount_table_fd;
    char mount_scratch[CONFIG_MAX_PATH];
    /* R5: owner database FD (-1: owners as fake_id0 reports them). */
    int32_t owner_db_fd;
    /* R6: the root's lower layers (union_view.h); 0: a plain root. */
    int32_t lower_count;
    char lower[CONFIG_MAX_LOWERS][CONFIG_MAX_PATH];
    /* R6 layer images (lazy_layer.h): lower i is the cache of this erofs
     * image (--lower-image after its --lower); empty: a plain directory. */
    char lower_image[CONFIG_MAX_LOWERS][CONFIG_MAX_PATH];
    /* Container networks (net_view.h): the container's address (host
     * order; 0: sockets as they are) and its peers file. */
    uint32_t net_addr;
    char net_peers[CONFIG_MAX_PATH];
    /* Generic userspace virtual network daemon socket (--net-sock PATH). */
    char net_sock[CONFIG_MAX_PATH];
    /* Generic userspace virtual Unix98 PTY daemon socket (--pty-sock PATH). */
    char pty_sock[CONFIG_MAX_PATH];
    /* --pass-fd (guarded build). */
    int32_t passed_count;
    struct passed_fd passed[CONFIG_MAX_PASSED_FDS];
    /* --vdev GUEST:SOCK[:chr|binder]: generic userspace character-device proxies. */
    int32_t vdev_count;
    struct vdev_entry vdevs[CONFIG_MAX_VDEVS];
    /* --binfmt MATCH:INTERP[:FLAGS]: generic userspace binfmt_misc cross-arch dispatch. */
    int32_t binfmt_count;
    struct binfmt_entry binfmts[CONFIG_MAX_BINFMTS];
    /* --fault-log PATH: optional host file for synchronous fault diagnostics (empty = off). */
    char fault_log[CONFIG_MAX_PATH];
    /* --cap-add ALL|<hex>: additional Linux capability bits added to default bounding set. */
    uint64_t extra_caps;
    /* Generic container resource governance & signal guard:
     * cpu_mask: allowed host CPU bitmask (0 = unrestricted, up to 64 CPUs).
     * mem_limit_mb: virtual /proc/meminfo MemTotal cap in MiB (0 = unrestricted).
     * disk_limit_mb: virtual statfs/fstatfs filesystem capacity cap in MiB (0 = unrestricted).
     * root_disk_mb: optional virtual statfs/fstatfs capacity cap in MiB for the root filesystem
     *   and root/lower-backed mounts (reported full; 0 = share disk_limit_mb).
     * disk_used_mb: optional baseline used MiB deducted from free/available blocks on
     *   disk_limit_mb-capped volumes.
     * nice_val: initial setpriority() nice value (0x7fffffff = unset).
     * sched_policy: initial sched_setscheduler() policy (-1 = unset).
     * trap_sigsys: install zero-stack SIGSYS(SYS_SECCOMP) -> -ENOSYS guard. */
    uint64_t cpu_mask;
    uint32_t mem_limit_mb;
    uint32_t disk_limit_mb;
    uint32_t root_disk_mb;
    uint32_t disk_used_mb;
    int32_t nice_val;
    int32_t sched_policy;
    int32_t trap_sigsys;
    int32_t emulate_bpf;
    /* --deny-memfd-prefix PREFIX: return -ENOSYS for memfd_create() names
     * matching PREFIX (lets runtimes fall back cleanly when host denies
     * MAP_SHARED|PROT_EXEC on memfd). */
    char deny_memfd_prefix[32];
    /* --no-inline-patch / --no-inline-patch-prefix DIR: keep mapped code pages
     * bit-for-bit unmodified (requiring --seccomp-backstop to intercept svc). */
    int32_t no_inline_patch_all;
    uint32_t no_inline_patch_count;
    char no_inline_patch_prefixes[8][CONFIG_MAX_PATH];
    /* Initial ELF segments copied into anonymous pages by the loader so
     * /proc/self/maps can report their guest paths and offsets accurately. */
    uint32_t init_vma_count;
    uint32_t _init_vma_pad;
    struct init_vma init_vmas[CONFIG_MAX_INIT_VMAS];
    char exec_interp_path[CONFIG_MAX_PATH];
    /* Packed NUL-separated initial guest environment (container mode, !child)
     * so /proc/self/environ matches the sanitized container env instead of
     * the host's execve environment. */
    uint64_t init_env_addr;
    uint64_t init_env_size;
    /* Pre-reserved high VA arena (>4 GiB) for svbox internal runtime mappings
     * when compat32 guests reserve the 64-bit VA space above 4 GiB. */
    uint64_t internal_arena_base;
    uint64_t internal_arena_size;
    /* Userspace-exec mode: self-re-exec loader in userspace when kernel
     * execve(2) is unavailable, with shared process table at proctab_fd. */
    int32_t userspace_exec;
    int32_t proctab_fd;
    uint64_t payload_lo;
    uint64_t payload_hi;
    uint64_t guest_argv0_addr;
    uint64_t guest_argv_len;
    uint64_t main_start_stack;
    /* --abstract-ns TAG: prefix abstract AF_UNIX socket names ("\0<TAG>:")
     * to isolate abstract sockets across concurrent containers on one host. */
    char abstract_ns[24];
    uint64_t guest_auxv_bytes;
    uint64_t guest_auxv[CONFIG_AUXV_PAIRS * 2];
    /* Optional external payload binary path (--payload) inherited across exec. */
    char payload_path[CONFIG_MAX_PATH];
    /* Optional read-only file overlay manifest (--ro-file-map FILE):
     * host TSV lines "<guest_path>\t<host_path>\n" (whole-file),
     * "<guest_path>\t<host_path>\t<off_hex>\t<len_hex>\n" (byte slice),
     * "#sha256:<16hex>\t<host_path>\n" (content-hash match), or
     * "#soname:<basename>\t<host_path>\n" (ABI-compatible basename match). */
    char ro_file_map[CONFIG_MAX_PATH];
    /* --ro-exec-policy compat|strict|hybrid:
     *   0 = compat (allow anonymous exec copy fallback)
     *   1 = strict (refuse any unmapped/unsigned executable mapping with -EACCES)
     *   2 = hybrid (downgrade unmapped file PROT_EXEC to PROT_READ and dispatch
     *               instruction-fetch faults to --hybrid-bridge) */
    int32_t ro_exec_policy;
    int32_t _ro_exec_pad;
    /* --exec-deny-log FILE: append deduplicated records when strict policy denies exec. */
    char exec_deny_log[CONFIG_MAX_PATH];
    /* --hybrid-bridge FILE: optional read-only signed freestanding bridge ELF. */
    char hybrid_bridge[CONFIG_MAX_PATH];
    /* --hybrid-rpc-sock PATH: optional host Unix socket for external JIT service. */
    char hybrid_rpc_sock[CONFIG_MAX_PATH];
    /* --hybrid-arena-gb N: optional 1..4 GiB naturally aligned shared memfd
     * low-VA window for managed allocations (0 = default 512 MiB window). */
    uint32_t hybrid_arena_gb;
    /* --hybrid-arena-min-uid UID: activate managed low-VA window only once
     * process effective UID reaches >= UID (0 = immediate on first use). */
    uint32_t hybrid_arena_min_uid;
    /* --hybrid-arena-base HEX: optional preferred 4 GiB-aligned base VA. */
    uint64_t hybrid_arena_base;
    /* Stage 0: runtime svc hotspot profiler (SVBOX_PROF_PATH). */
    int32_t  prof_enabled;
    int32_t  _prof_pad;
    char     prof_path[CONFIG_MAX_PATH];
    uint64_t prof_state_addr;
    /* Stage 2: unified lazy demand-paged exec loading + BL/BRK hybrid interception. */
    uint32_t lazy_exec_disabled;
    uint32_t shared_rx_disabled;
    uint32_t lazy_thresh_bytes;
    uint32_t lazy_chunk_shift;
    uint32_t init_lazy_seg_count;
    struct init_lazy_seg init_lazy_segs[CONFIG_MAX_INIT_LAZY_SEGS];
    uint64_t init_brk_buf;
    uint32_t init_brk_count;
    uint32_t init_brk_bytes;
    /* Stage 3: shared RO --lower VFS cache memfd (-1 if disabled). */
    int32_t  vfs_cache_fd;
    /* When non-zero with --owner-db, unrecorded host-owned files default to the
     * container's fake saved uid/gid (e.g. --user 1000:1000) instead of 0:0,
     * enabling virtual symlinks/metadata for non-root desktop workloads. */
    int32_t  owner_default_user;
    /* --enforce-dac / --enforce-dac-min-uid N: enforce virtual POSIX DAC
     * (owner.db + fake_ids) on filesystem access, cross-UID signals/ptrace,
     * and /proc/<pid> hidepid=2 visibility for unprivileged callers with
     * uid >= dac_min_uid. */
    int32_t  enforce_dac;
    uint32_t dac_min_uid;
    /* --selinux-default-context CTX: optional default security.selinux xattr
     * returned by getxattr/lgetxattr/fgetxattr in container mode (empty = -ENODATA). */
    char     selinux_default_ctx[96];
    /* --selinux-process-context CTX / --emulate-selinux-permissive: optional
     * generic permissive selinuxfs (/sys/fs/selinux/*) & /proc/<pid>/attr/*
     * emulation so unmodified libselinux clients operate cleanly in containers. */
    char     selinux_proc_ctx[96];
    uint8_t  emulate_selinux_permissive;
    uint8_t  _selinux_pad[3];
    /* --selinux-context-rule PREFIX=CTX: optional generic path-prefix security.selinux
     * labeling rules evaluated (longest-prefix match) before selinux_default_ctx. */
#define CONFIG_MAX_SELINUX_RULES 16
    uint32_t selinux_rule_count;
    struct {
        char prefix[128];
        char ctx[64];
    } selinux_rules[CONFIG_MAX_SELINUX_RULES];
    /* Stage 4: parallel namespace isolation domain state (inherited via handoff). */
    struct svbox_ns_state ns;
    /* Global mount-table backing file (--mount-table PATH) so setns(/proc/1/ns/mnt)
     * and KernelSU KSU_NS_GLOBAL can re-attach to the init/global mount namespace. */
    char     global_mount_table[CONFIG_MAX_PATH];
    /* KernelSU-compatible root subsystem (--ksu SHM_PATH [--ksu-persist PATH]
     * [--ksu-su-bin GUEST_PATH] [--ksu-allow-shell]). */
    char     ksu_shm_path[CONFIG_MAX_PATH];
    char     ksu_persist_path[CONFIG_MAX_PATH];
    char     ksu_su_bin[CONFIG_MAX_PATH];
    int32_t  ksu_allow_shell;
    int32_t  ksu_su_fd;
    uint8_t  ksu_no_escape;
    uint8_t  _ksu_pad[1];
    /* --loopback-bind-port PORT: rewrite wildcard AF_INET/AF_INET6 bind() on
     * this port (host byte order) to loopback (127.0.0.1 / ::ffff:127.0.0.1 / ::1). */
    uint16_t loopback_bind_port;
    uint8_t  _loop_pad[4];
} payload_config_t;

extern payload_config_t g_payload_config;

/* Binary child-loader exec handoff transferred across execve via memfd. */
typedef struct svbox_handoff {
    uint64_t magic;
    uint32_t version;
    uint32_t size;
    payload_config_t cfg;
    char exec_target[CONFIG_MAX_PATH];
    char exec_path[CONFIG_MAX_PATH];
    char exec_exe[CONFIG_MAX_PATH];
    char exec_interp[CONFIG_MAX_PATH];
    char exec_name[CONFIG_MAX_PATH];
    int32_t exec_fd;
    int32_t exec_interp_fd;
    int32_t exec_host_interp;
    int32_t binfmt_exec_fd;
} svbox_handoff_t;

#endif /* PAYLOAD_CONFIG_H */
