/* SPDX-License-Identifier: MIT */
/* Guest syscalls after the integrity checks: PRoot path semantics (the
 * bridge), fake credentials, hooking of newly executable memory, the calls
 * this platform cannot serve, and native passthrough for everything else. */
#include "syscall_nums.h"
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include "clone_notify.h"
#include "config.h"
#include "container_state.h"
#include "dispatch.h"
#include "elf_abi.h"
#include "fake_ids.h"
#include "ksu.h"
#include "async_io.h"
#include "bpf_emu.h"
#include "hook_runtime.h"
#include "host_syscall.h"
#include "hybrid_exec.h"
#include "lazy_exec.h"
#include "ns_domain.h"
#include "seccomp_emu.h"
#include "mem_fastpath.h"
#include "payload_util.h"
#define PAYLOAD_BUILD 1
#include "platform.h"
#include "prof.h"
#include "sigsafe_lock.h"
#include "sysv_ipc.h"
#include "vdev.h"
#include "vfs_bridge.h"

#define PROT_READ           SV_PROT_READ
#define PROT_WRITE          SV_PROT_WRITE
#define PROT_EXEC           SV_PROT_EXEC
#define MAP_FIXED           SV_MAP_FIXED
#define MAP_ANONYMOUS       SV_MAP_ANONYMOUS
#define MAP_FIXED_NOREPLACE SV_MAP_FIXED_NOREPLACE
#define MAP_TYPE            0x0f
#define MAP_PRIVATE         SV_MAP_PRIVATE

extern long raw_syscall(long number, long a1, long a2, long a3, long a4, long a5, long a6);
extern int ro_file_map_lookup_slice(const char *guest, uint64_t file_off, uint64_t map_len,
                                    char *host_out, size_t cap, uint64_t *slice_off_out);
extern int ro_file_map_reverse(const char *host, char *guest_out, size_t cap);
extern void _start(void);
extern void offline_svc_entry(void);

/* Pre-signed offline SVC trampoline activation (0-WCM compliant).
 * When a signed system library (e.g. libc.so) contains a page-aligned SVBXSVC1
 * header at the start of the last 4 KiB page of its RX PT_LOAD, record its
 * .bss RW hook_slot VA on RX mmap and populate it with &offline_svc_entry as
 * soon as the writable .bss mapping arrives — zero mprotect, zero RX writes. */
#define SVBX_SVC_MAGIC   0x5356425853564331ULL /* "SVBXSVC1" */
#define SVBX_SVC_VERSION 1ULL
#define OFFLINE_SVC_MAX_PENDING 16

struct offline_svc_hdr {
    uint64_t magic;
    uint64_t version;
    int64_t  hook_slot_rel;
    uint64_t site_count;
};

static uintptr_t g_offline_svc_pending[OFFLINE_SVC_MAX_PENDING];
static int g_offline_svc_pending_cnt;
uint32_t g_offline_svc_fast_io;

static void offline_svc_update_fast_io(void)
{
    int fast_io = (g_payload_config.guard == 0 && !g_payload_config.isolate);
    for (int i = 0; fast_io && i < g_payload_config.lower_count; i++) {
        if (g_payload_config.lower_image[i][0])
            fast_io = 0;
    }
    __atomic_store_n(&g_offline_svc_fast_io, (uint32_t)fast_io, __ATOMIC_RELEASE);
}

static void offline_svc_scan_rx(uintptr_t base, size_t len)
{
    if (!base || len < 4096ul)
        return;
    size_t alen = (len + 4095ul) & ~4095ul;
    if (alen < 4096ul || base + alen < base)
        return;
    uintptr_t last_pg = base + alen - 4096ul;
    const struct offline_svc_hdr *hdr = (const struct offline_svc_hdr *)last_pg;
    if (hdr->magic != SVBX_SVC_MAGIC || hdr->version != SVBX_SVC_VERSION)
        return;
    int64_t rel = hdr->hook_slot_rel;
    if (rel == 0 || rel < -(int64_t)(256 * 1024 * 1024) || rel > (int64_t)(256 * 1024 * 1024))
        return;
    uintptr_t slot_va = (uintptr_t)((int64_t)last_pg + rel);
    if ((slot_va & 7ul) != 0 || slot_va < 0x10000ul)
        return;
    for (int i = 0; i < OFFLINE_SVC_MAX_PENDING; i++) {
        uintptr_t cur = __atomic_load_n(&g_offline_svc_pending[i], __ATOMIC_ACQUIRE);
        if (cur == slot_va)
            return;
    }
    for (int i = 0; i < OFFLINE_SVC_MAX_PENDING; i++) {
        uintptr_t zero = 0;
        if (__atomic_compare_exchange_n(&g_offline_svc_pending[i], &zero, slot_va, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            int n = __atomic_add_fetch(&g_offline_svc_pending_cnt, 1, __ATOMIC_RELEASE);
            mem_fp_set_offline_pending(n > 0 ? (uint32_t)n : 0u);
            return;
        }
    }
}

static void offline_svc_try_activate(uintptr_t lo, size_t len)
{
    if (__builtin_expect(__atomic_load_n(&g_offline_svc_pending_cnt, __ATOMIC_ACQUIRE) <= 0, 1))
        return;
    if (!lo || !len)
        return;
    size_t alen = (len + 4095ul) & ~4095ul;
    uintptr_t hi = lo + alen;
    if (hi <= lo)
        return;
    uint64_t target = (uint64_t)(uintptr_t)&offline_svc_entry;
    for (int i = 0; i < OFFLINE_SVC_MAX_PENDING; i++) {
        uintptr_t slot_va = __atomic_load_n(&g_offline_svc_pending[i], __ATOMIC_ACQUIRE);
        if (slot_va && slot_va >= lo && slot_va + sizeof(uint64_t) <= hi) {
            if (__atomic_compare_exchange_n(&g_offline_svc_pending[i], &slot_va, 0, 0,
                                            __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                int n = __atomic_sub_fetch(&g_offline_svc_pending_cnt, 1, __ATOMIC_RELEASE);
                mem_fp_set_offline_pending(n > 0 ? (uint32_t)n : 0u);
                offline_svc_update_fast_io();
                __atomic_store_n((uint64_t *)slot_va, target, __ATOMIC_RELEASE);
            }
        }
    }
}

static void offline_svc_drop_pending(uintptr_t lo, size_t len)
{
    if (__builtin_expect(__atomic_load_n(&g_offline_svc_pending_cnt, __ATOMIC_ACQUIRE) <= 0, 1))
        return;
    if (!lo || !len)
        return;
    size_t alen = (len + 4095ul) & ~4095ul;
    uintptr_t hi = lo + alen;
    if (hi <= lo)
        return;
    for (int i = 0; i < OFFLINE_SVC_MAX_PENDING; i++) {
        uintptr_t slot_va = __atomic_load_n(&g_offline_svc_pending[i], __ATOMIC_ACQUIRE);
        if (slot_va && slot_va >= lo && slot_va < hi) {
            if (__atomic_compare_exchange_n(&g_offline_svc_pending[i], &slot_va, 0, 0,
                                            __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                int n = __atomic_sub_fetch(&g_offline_svc_pending_cnt, 1, __ATOMIC_RELEASE);
                mem_fp_set_offline_pending(n > 0 ? (uint32_t)n : 0u);
            }
        }
    }
}
extern void fast_passthrough_svc(void);
extern void fast_passthrough_after(void);

/* Tracks whether the guest installed a seccomp filter and whether its BPF
 * returns SECCOMP_RET_TRAP with zero (bit 0) or nonzero (bit 1) trap data. */
static volatile uint32_t g_guest_seccomp_trap_flags = 0;
volatile int g_guest_seccomp_installed = 0;

static long passthrough(long number, const long a[6])
{
    long rc = raw_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
    if (__builtin_expect(rc == -EFAULT && lazy_exec_active(), 0)) {
        if (lazy_exec_fix_efault(number, a))
            rc = raw_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
    }
    return rc;
}

typedef unsigned char disp_u8x16 __attribute__((vector_size(16)));

static void fast_copy_bytes(unsigned char *d, const unsigned char *s, size_t n)
{
    while (n >= 64) {
        disp_u8x16 v0, v1, v2, v3;
        __builtin_memcpy(&v0, s + 0, 16);
        __builtin_memcpy(&v1, s + 16, 16);
        __builtin_memcpy(&v2, s + 32, 16);
        __builtin_memcpy(&v3, s + 48, 16);
        __builtin_memcpy(d + 0, &v0, 16);
        __builtin_memcpy(d + 16, &v1, 16);
        __builtin_memcpy(d + 32, &v2, 16);
        __builtin_memcpy(d + 48, &v3, 16);
        d += 64;
        s += 64;
        n -= 64;
    }
    while (n >= 16) {
        disp_u8x16 v0;
        __builtin_memcpy(&v0, s, 16);
        __builtin_memcpy(d, &v0, 16);
        d += 16;
        s += 16;
        n -= 16;
    }
    while (n--)
        *d++ = *s++;
}

/* Reads [off, off+len) of fd into dst; the tail past end of file is zero. */
static long read_region(int fd, unsigned char *dst, unsigned long len, long off)
{
    /* Fast page-cache copy for large regular-file segments: avoids VFS/HMDFS
     * pread64 bounce buffers while keeping tail past EOF zero-filled. */
    if (len >= 65536 && off >= 0) {
        unsigned char st[128];
        if (raw_syscall(__NR_fstat, fd, (long)st, 0, 0, 0, 0) == 0) {
            uint32_t mode = 0;
            uint64_t fsz = 0;
            __builtin_memcpy(&mode, st + 16, 4);
            __builtin_memcpy(&fsz, st + 48, 8);
            if ((mode & 0170000u) == 0100000u) {
                uint64_t uoff = (uint64_t)off;
                if (uoff >= fsz)
                    return 0;
                unsigned long copy_len = (unsigned long)(fsz - uoff);
                if (copy_len > len)
                    copy_len = len;
                unsigned long pg_rem = uoff & 4095ul;
                unsigned long map_len = (copy_len + pg_rem + 4095ul) & ~4095ul;
                long view = raw_syscall(__NR_mmap, 0, (long)map_len, PROT_READ,
                                        MAP_PRIVATE, fd, (long)(uoff & ~4095ul));
                if (!(view < 0 && view > -4096)) {
                    fast_copy_bytes(dst, (const unsigned char *)view + pg_rem, copy_len);
                    raw_syscall(__NR_munmap, view, (long)map_len, 0, 0, 0, 0);
                    return 0;
                }
            }
        }
    }
    /* Fresh MAP_ANONYMOUS pages are already zero-initialized by the kernel,
     * so we can read in large 1 MiB chunks and stop immediately on EOF. */
    while (len) {
        unsigned long chunk = len > (1024ul * 1024ul) ? (1024ul * 1024ul) : len;
        long n = raw_syscall(__NR_pread64, fd, (long)dst, (long)chunk, off, 0, 0);
        if (n < 0)
            return n;
        if (n == 0)
            break;
        dst += n;
        off += n;
        len -= (unsigned long)n;
    }
    return 0;
}

static int guest_path_has_prefix(const char *path, const char *prefix)
{
    size_t n = 0;
    while (prefix[n]) {
        if (path[n] != prefix[n])
            return 0;
        n++;
    }
    if (n == 1 && prefix[0] == '/')
        return path[0] == '/';
    return path[n] == '\0' || path[n] == '/';
}

static int should_skip_inline_patch_fd(int fd)
{
    if (!g_payload_config.seccomp_backstop)
        return 0;
    if (g_payload_config.no_inline_patch_all)
        return 1;
    uint32_t cnt = g_payload_config.no_inline_patch_count;
    if (!cnt || fd < 0)
        return 0;
    if (cnt > 8) cnt = 8;
    char gpath[CONFIG_MAX_PATH];
    if (vfs_fd_guest_path(fd, gpath, sizeof(gpath)) < 0)
        return 0;
    for (uint32_t i = 0; i < cnt; i++) {
        if (guest_path_has_prefix(gpath, g_payload_config.no_inline_patch_prefixes[i]))
            return 1;
    }
    return 0;
}

static int is_foreign_arch_elf_fd(int fd)
{
    if (fd < 0 || g_payload_config.isolate)
        return 0;
    unsigned char hdr[20];
    if (raw_syscall(__NR_pread64, fd, (long)hdr, (long)sizeof(hdr), 0, 0, 0) != (long)sizeof(hdr))
        return 0;
    if (hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F')
        return 0;
    uint16_t mach = (uint16_t)hdr[18] | ((uint16_t)hdr[19] << 8);
    return mach != 183 /* EM_AARCH64 */;
}

static int allow_ro_shared_exec_file(int fd, int prot)
{
    if (fd < 0 || (prot & PROT_WRITE))
        return 0;
    long fl = raw_syscall(__NR_fcntl, fd, 3 /* F_GETFL */, 0, 0, 0, 0);
    if (fl < 0 || (fl & 3 /* O_ACCMODE */) != 0 /* O_RDONLY */)
        return 0;
    struct stat st;
    if (raw_syscall(__NR_fstat, fd, (long)&st, 0, 0, 0, 0) < 0 ||
        (st.st_mode & 0170000u /* S_IFMT */) != 0100000u /* S_IFREG */)
        return 0;
    char link[48] = "/proc/self/fd/", digits[16], target[32];
    size_t pos = 14;
    int dn = 0;
    unsigned uv = (unsigned)fd;
    do { digits[dn++] = (char)('0' + (uv % 10u)); uv /= 10u; } while (uv && dn < 15);
    while (dn > 0) link[pos++] = digits[--dn];
    link[pos] = '\0';
    long n = raw_syscall(__NR_readlinkat, -100 /* AT_FDCWD */, (long)link, (long)target,
                         (long)(sizeof(target) - 1), 0, 0);
    if (n >= 7 && !strncmp(target, "/memfd:", 7))
        return 0;
    return 1;
}

/* An executable file mapping becomes an anonymous copy (code signing
 * refuses executable file pages on HarmonyOS), patched while writable and
 * made executable once. Fail closed: no unhooked syscall is left runnable. */
static long map_exec_copy(const long a[6])
{
    unsigned long len = (unsigned long)a[1];
    int prot = (int)a[2], fd = (int)a[4];
    int skip_patch = should_skip_inline_patch_fd(fd) || is_foreign_arch_elf_fd(fd);
    if (!skip_patch && g_payload_config.ro_exec_policy == 0 &&
        lazy_exec_enabled_for_len(len)) {
        long lret = lazy_exec_map_file(a);
        if (lret != -ENOSYS)
            return lret;
    }
    if (!skip_patch && g_payload_config.ro_exec_policy == 0) {
        long sret = lazy_exec_map_shared_eager(a);
        if (sret != -ENOSYS)
            return sret;
    }
    long mapped = raw_syscall(__NR_mmap, a[0], (long)len, PROT_READ | PROT_WRITE,
                              (a[3] & ~(0x40L | MAP_TYPE)) | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped < 0)
        return mapped;
    long rc = read_region(fd, (unsigned char *)mapped, len, a[5]);
    skip_patch = skip_patch ||
                 (vdev_compat32_active() && g_payload_config.seccomp_backstop &&
                  (unsigned long)mapped + len <= 0x100000000UL &&
                  (unsigned long)mapped + len >= (unsigned long)mapped);
    if (rc >= 0 && !skip_patch &&
        install_hook_file((void *)mapped, len, (void *)&_start,
                          PROT_READ | PROT_WRITE, fd, (unsigned long)a[5]) < 0) {
        /* With --seccomp-backstop active, unpatched svc #0 traps cleanly into
         * payload via SIGSYS so even >256 MiB or packed VA segments succeed. */
        if (!g_payload_config.seccomp_backstop)
            rc = -ENOMEM;
    }
    if (rc >= 0)
        rc = platform_mprotect_exec(mapped, len, prot);
    if (rc < 0) {
        raw_syscall(__NR_munmap, mapped, (long)len, 0, 0, 0, 0);
        return rc;
    }
    if (a[3] & MAP_FIXED)
        lazy_exec_remove((uintptr_t)mapped, (size_t)len);
    vma_track_add((uintptr_t)mapped, (size_t)len, (uint64_t)a[5], fd);
    return mapped;
}

/* HarmonyOS refuses mprotect(..., PROT_EXEC) on non-anonymous VMAs (e.g.
 * MAP_PRIVATE file/memfd mappings or mremap()ed read-only segments) with
 * -EACCES even inside PR_HM_JIT. On Linux, upgrading a MAP_PRIVATE mapping
 * to executable is valid; materialize the private pages as an anonymous copy
 * preserving their exact bytes, then apply platform_mprotect_exec(). Never
 * convert MAP_SHARED mappings. */
static inline int parse_maps_hex(const char **pp, const char *end, uintptr_t *out)
{
    uint64_t v = 0;
    if (!sv_parse_hex_u64_span(pp, end, &v))
        return 0;
    *out = (uintptr_t)v;
    return 1;
}

static inline int parse_maps_dec(const char **pp, const char *end, uint64_t *out)
{
    return sv_parse_dec_u64_span(pp, end, out);
}

/* Lightweight tracker for non-executable private file-backed VMAs.
 * Calling mprotect(..., PROT_EXEC) directly on an unsigned private file
 * mapping can stall in host kernel code-signing verification before failing
 * with -EPERM/-EACCES/-EINVAL; detecting the overlap up front lets us
 * materialize the private file pages as anonymous copies immediately while
 * keeping the hot anonymous-JIT mprotect path zero-syscall. */
struct file_priv_vma {
    uintptr_t start;
    uintptr_t end;
};

#define FILE_PRIV_VMA_MAX 2048
static struct file_priv_vma g_file_priv_vmas[FILE_PRIV_VMA_MAX];
static uint32_t g_file_priv_count = 0;
static struct svbox_sigsafe_lock g_file_priv_lock;

static inline void file_priv_lock(void)
{
    svbox_sigsafe_lock(&g_file_priv_lock);
}

static inline void file_priv_unlock(void)
{
    svbox_sigsafe_unlock(&g_file_priv_lock);
}

void dispatch_post_fork(void)
{
    svbox_sigsafe_lock_reset(&g_file_priv_lock);
}

static void file_priv_vma_remove_locked(uintptr_t lo, uintptr_t hi)
{
    uint32_t i = 0;
    while (i < g_file_priv_count) {
        uintptr_t s = g_file_priv_vmas[i].start;
        uintptr_t e = g_file_priv_vmas[i].end;
        if (e <= lo || s >= hi) {
            i++;
            continue;
        }
        if (s >= lo && e <= hi) {
            g_file_priv_vmas[i] = g_file_priv_vmas[--g_file_priv_count];
            continue;
        }
        if (s < lo && e > hi) {
            g_file_priv_vmas[i].end = lo;
            if (g_file_priv_count < FILE_PRIV_VMA_MAX) {
                g_file_priv_vmas[g_file_priv_count].start = hi;
                g_file_priv_vmas[g_file_priv_count].end = e;
                g_file_priv_count++;
            }
            i++;
        } else if (s < lo) {
            g_file_priv_vmas[i].end = lo;
            i++;
        } else {
            g_file_priv_vmas[i].start = hi;
            i++;
        }
    }
}

static void file_priv_vma_add(uintptr_t addr, size_t len)
{
    if (!len)
        return;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t raw_end = addr + len;
    if (raw_end < addr)
        return;
    uintptr_t hi = (raw_end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo)
        return;
    file_priv_lock();
    file_priv_vma_remove_locked(lo, hi);
    if (g_file_priv_count >= FILE_PRIV_VMA_MAX) {
        /* Evict oldest entry to keep bounded memory. */
        for (uint32_t j = 1; j < FILE_PRIV_VMA_MAX; j++)
            g_file_priv_vmas[j - 1] = g_file_priv_vmas[j];
        g_file_priv_count = FILE_PRIV_VMA_MAX - 1;
    }
    g_file_priv_vmas[g_file_priv_count].start = lo;
    g_file_priv_vmas[g_file_priv_count].end = hi;
    g_file_priv_count++;
    file_priv_unlock();
    mem_fp_mark_tracked(lo, (size_t)(hi - lo));
}

static void file_priv_vma_remove(uintptr_t addr, size_t len)
{
    if (!len || !__atomic_load_n(&g_file_priv_count, __ATOMIC_RELAXED))
        return;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t raw_end = addr + len;
    if (raw_end < addr)
        return;
    uintptr_t hi = (raw_end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo)
        return;
    file_priv_lock();
    file_priv_vma_remove_locked(lo, hi);
    file_priv_unlock();
}

static int file_priv_vma_overlaps(uintptr_t addr, size_t len)
{
    if (!len || !__atomic_load_n(&g_file_priv_count, __ATOMIC_RELAXED))
        return 0;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t raw_end = addr + len;
    if (raw_end < addr)
        return 0;
    uintptr_t hi = (raw_end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo)
        return 0;
    int hit = 0;
    file_priv_lock();
    for (uint32_t i = 0; i < g_file_priv_count; i++) {
        if (g_file_priv_vmas[i].end > lo && g_file_priv_vmas[i].start < hi) {
            hit = 1;
            break;
        }
    }
    file_priv_unlock();
    return hit;
}

#define UNLINKED_SHM_VMA_MAX 64
static struct file_priv_vma g_shm_vmas[UNLINKED_SHM_VMA_MAX];
static uint32_t g_shm_vma_count = 0;

static void unlinked_shm_vma_remove_locked(uintptr_t lo, uintptr_t hi)
{
    uint32_t i = 0;
    while (i < g_shm_vma_count) {
        uintptr_t s = g_shm_vmas[i].start;
        uintptr_t e = g_shm_vmas[i].end;
        if (e <= lo || s >= hi) {
            i++;
            continue;
        }
        if (s >= lo && e <= hi) {
            g_shm_vmas[i] = g_shm_vmas[--g_shm_vma_count];
            continue;
        }
        if (s < lo && e > hi) {
            g_shm_vmas[i].end = lo;
            if (g_shm_vma_count < UNLINKED_SHM_VMA_MAX) {
                g_shm_vmas[g_shm_vma_count].start = hi;
                g_shm_vmas[g_shm_vma_count].end = e;
                g_shm_vma_count++;
            }
            i++;
        } else if (s < lo) {
            g_shm_vmas[i].end = lo;
            i++;
        } else {
            g_shm_vmas[i].start = hi;
            i++;
        }
    }
}

static void unlinked_shm_vma_add(uintptr_t addr, size_t len)
{
    if (!len)
        return;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t raw_end = addr + len;
    if (raw_end < addr)
        return;
    uintptr_t hi = (raw_end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo)
        return;
    file_priv_lock();
    unlinked_shm_vma_remove_locked(lo, hi);
    if (g_shm_vma_count >= UNLINKED_SHM_VMA_MAX) {
        for (uint32_t j = 1; j < UNLINKED_SHM_VMA_MAX; j++)
            g_shm_vmas[j - 1] = g_shm_vmas[j];
        g_shm_vma_count = UNLINKED_SHM_VMA_MAX - 1;
    }
    g_shm_vmas[g_shm_vma_count].start = lo;
    g_shm_vmas[g_shm_vma_count].end = hi;
    g_shm_vma_count++;
    file_priv_unlock();
    mem_fp_mark_tracked(lo, (size_t)(hi - lo));
}

static void unlinked_shm_vma_remove(uintptr_t addr, size_t len)
{
    if (!len || !__atomic_load_n(&g_shm_vma_count, __ATOMIC_RELAXED))
        return;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t raw_end = addr + len;
    if (raw_end < addr)
        return;
    uintptr_t hi = (raw_end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo)
        return;
    file_priv_lock();
    unlinked_shm_vma_remove_locked(lo, hi);
    file_priv_unlock();
}

static int unlinked_shm_vma_contains(uintptr_t addr, size_t len)
{
    if (!len || !__atomic_load_n(&g_shm_vma_count, __ATOMIC_RELAXED))
        return 0;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t raw_end = addr + len;
    if (raw_end < addr)
        return 0;
    uintptr_t hi = (raw_end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo)
        return 0;
    int hit = 0;
    file_priv_lock();
    for (uint32_t i = 0; i < g_shm_vma_count; i++) {
        if (g_shm_vmas[i].start <= lo && g_shm_vmas[i].end >= hi) {
            hit = 1;
            break;
        }
    }
    file_priv_unlock();
    return hit;
}

static long mprotect_private_exec_copy(unsigned long addr, size_t len, int prot)
{
    if (!len)
        return 0;
    uintptr_t lo = (uintptr_t)addr & ~(uintptr_t)4095ul;
    uintptr_t raw_end = (uintptr_t)addr + len;
    if (raw_end < (uintptr_t)addr)
        return -EACCES;
    uintptr_t hi = (raw_end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo || (hi - lo) > (512ul << 20))
        return -EACCES;
    size_t plen = (size_t)(hi - lo);

    long mfd = raw_syscall(__NR_openat, -100 /* AT_FDCWD */, (long)"/proc/self/maps",
                           0x80000 /* O_RDONLY | O_CLOEXEC */, 0, 0, 0);
    if (mfd < 0)
        return -EACCES;

    struct {
        uintptr_t lo, hi;
        int readable;
        int is_file_backed;
        int has_meta;
        int is_guest_path;
        uint64_t file_off, dev, ino;
        char path[256];
    } subs[64];
    int nsubs = 0;
    uintptr_t covered = lo;
    int ok = 1;
    char rbuf[4096], line[512];
    size_t line_len = 0;
    int eof = 0;

    while (!eof && ok && covered < hi) {
        long nr = raw_syscall(__NR_read, mfd, (long)rbuf, sizeof(rbuf), 0, 0, 0);
        if (nr <= 0) {
            eof = 1;
            if (!line_len) break;
        }
        size_t ri = 0;
        while (ok && covered < hi && (ri < (size_t)(nr > 0 ? nr : 0) || (eof && line_len > 0))) {
            int got = 0;
            if (!eof) {
                while (ri < (size_t)nr) {
                    char ch = rbuf[ri++];
                    if (line_len + 1 < sizeof(line))
                        line[line_len++] = ch;
                    if (ch == '\n') { got = 1; break; }
                }
            } else {
                got = 1;
            }
            if (!got) break;
            const char *p = line, *lend = line + line_len;
            uintptr_t vlo = 0, vhi = 0;
            if (parse_maps_hex(&p, lend, &vlo) && p < lend && *p == '-' &&
                (++p, parse_maps_hex(&p, lend, &vhi)) && p + 5 <= lend && *p == ' ') {
                const char *perms = p + 1;
                if (vhi > covered && vlo < hi) {
                    if (vlo > covered || perms[3] != 'p' || nsubs >= 64) {
                        ok = 0;
                    } else {
                        uintptr_t ov_lo = vlo > lo ? vlo : lo;
                        uintptr_t ov_hi = vhi < hi ? vhi : hi;
                        subs[nsubs].lo = ov_lo;
                        subs[nsubs].hi = ov_hi;
                        subs[nsubs].readable = (perms[0] == 'r');
                        subs[nsubs].is_file_backed = 0;
                        subs[nsubs].has_meta = 0;
                        subs[nsubs].is_guest_path = 0;
                        subs[nsubs].file_off = 0;
                        subs[nsubs].dev = 0;
                        subs[nsubs].ino = 0;
                        subs[nsubs].path[0] = '\0';
                        /* Preserve original file backing metadata across anonymous copy. */
                        const char *q = perms + 4;
                        uintptr_t foff = 0, dmaj = 0, dmin = 0;
                        uint64_t ino = 0;
                        if (q < lend && *q == ' ' && (++q, parse_maps_hex(&q, lend, &foff)) &&
                            q < lend && *q == ' ' && (++q, parse_maps_hex(&q, lend, &dmaj)) &&
                            q < lend && *q == ':' && (++q, parse_maps_hex(&q, lend, &dmin)) &&
                            q < lend && *q == ' ' && (++q, parse_maps_dec(&q, lend, &ino))) {
                            while (q < lend && (*q == ' ' || *q == '\t')) q++;
                            const char *pe = lend;
                            while (pe > q && (pe[-1] == '\n' || pe[-1] == '\r')) pe--;
                            size_t pl = (size_t)(pe - q);
                            if (ino != 0 || (pl > 0 && q[0] == '/'))
                                subs[nsubs].is_file_backed = 1;
                            if (pl > 0 && q[0] == '/' && pl < sizeof(subs[nsubs].path) &&
                                !(pl >= 7 && q[1] == 'm' && q[2] == 'e' && q[3] == 'm' &&
                                  q[4] == 'f' && q[5] == 'd' && q[6] == ':')) {
                                subs[nsubs].has_meta = 1;
                                subs[nsubs].is_guest_path = 0;
                                subs[nsubs].file_off = (uint64_t)foff + (uint64_t)(ov_lo - vlo);
                                subs[nsubs].dev =
                                    (((uint64_t)(dmaj & 0xfffu)) << 8) |
                                    (((uint64_t)(dmaj & ~0xfffu)) << 32) |
                                    ((uint64_t)(dmin & 0xffu)) |
                                    (((uint64_t)(dmin & ~0xffu)) << 12);
                                subs[nsubs].ino = ino;
                                memcpy(subs[nsubs].path, q, pl);
                                subs[nsubs].path[pl] = '\0';
                            } else if (pl == 0 && subs[nsubs].is_file_backed) {
                                struct vma_info existing;
                                if (vma_track_lookup(ov_lo, ov_hi, &existing) && existing.path[0]) {
                                    subs[nsubs].has_meta = 1;
                                    subs[nsubs].is_guest_path = existing.is_guest_path;
                                    subs[nsubs].file_off =
                                        existing.file_off + (uint64_t)(ov_lo - existing.start);
                                    subs[nsubs].dev = existing.dev;
                                    subs[nsubs].ino = existing.ino;
                                    memcpy(subs[nsubs].path, existing.path, sizeof(subs[nsubs].path));
                                }
                            }
                        }
                        nsubs++;
                        covered = ov_hi;
                    }
                } else if (vlo >= hi) {
                    ok = (covered >= hi);
                    eof = 1;
                }
            }
            line_len = 0;
            if (eof) break;
        }
    }
    raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
    if (!ok || covered < hi)
        return -EACCES;

    /* Only materialize private file-backed sub-VMAs; leave already-anonymous
     * sub-VMAs untouched in place to avoid redundant copies or disrupting
     * concurrent execution in adjacent code segments. */
    for (int i = 0; i < nsubs; i++) {
        if (!subs[i].is_file_backed)
            continue;
        size_t slen = (size_t)(subs[i].hi - subs[i].lo);
        long tmp = raw_syscall(__NR_mmap, 0, (long)slen, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (tmp < 0)
            return tmp;
        if (!subs[i].readable) {
            long mrc = raw_syscall(__NR_mprotect, (long)subs[i].lo,
                                   (long)slen, PROT_READ, 0, 0, 0);
            if (mrc < 0) {
                raw_syscall(__NR_munmap, tmp, (long)slen, 0, 0, 0, 0);
                return -EACCES;
            }
        }
        memcpy((void *)tmp, (const void *)subs[i].lo, slen);
        long mapped = raw_syscall(__NR_mmap, (long)subs[i].lo, (long)slen, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (mapped != (long)subs[i].lo) {
            raw_syscall(__NR_munmap, tmp, (long)slen, 0, 0, 0, 0);
            return mapped < 0 ? mapped : -EACCES;
        }
        memcpy((void *)subs[i].lo, (const void *)tmp, slen);
        raw_syscall(__NR_munmap, tmp, (long)slen, 0, 0, 0, 0);
        if (subs[i].has_meta) {
            vma_track_remove(subs[i].lo, slen);
            if (subs[i].is_guest_path)
                vma_track_add_guest(subs[i].lo, slen,
                                    subs[i].file_off, subs[i].dev, subs[i].ino, subs[i].path);
            else
                vma_track_add_host(subs[i].lo, slen,
                                   subs[i].file_off, subs[i].dev, subs[i].ino, subs[i].path);
        }
    }
    file_priv_vma_remove(lo, plen);
    return platform_mprotect_exec(lo, plen, prot);
}

static long map_exec_ro_slice(const long a[6])
{
    int fd = (int)a[4];
    size_t len = (size_t)a[1];
    uint64_t file_off = (uint64_t)a[5];
    if (fd < 0 || len == 0 || (file_off & 4095ull))
        return -ENOENT;
    char gpath[512];
    if (vfs_fd_guest_path(fd, gpath, sizeof(gpath)) < 0)
        return -ENOENT;
    char hpath[512];
    uint64_t slice_off = 0;
    if (!ro_file_map_lookup_slice(gpath, file_off, (uint64_t)len, hpath, sizeof(hpath), &slice_off))
        return -ENOENT;
    long sfd = raw_syscall(__NR_openat, -100 /* AT_FDCWD */, (long)hpath,
                           0x80000 /* O_RDONLY | O_CLOEXEC */, 0, 0, 0);
    if (sfd < 0)
        return sfd;
    long ret = raw_syscall(__NR_mmap, a[0], a[1], a[2], a[3], sfd, (long)slice_off);
    raw_syscall(__NR_close, sfd, 0, 0, 0, 0, 0);
    if (ret >= 0)
        vma_track_add((uintptr_t)ret, len, file_off, fd);
    return ret;
}

static int fd_is_ro_mapped(int fd)
{
    if (fd < 0 || !g_payload_config.ro_file_map[0])
        return 0;
    char link_path[48];
    memcpy(link_path, "/proc/self/fd/", 14);
    char num[16];
    int n = 0;
    unsigned v = (unsigned)fd;
    do {
        num[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v && n < 15);
    size_t pos = 14;
    while (n > 0)
        link_path[pos++] = num[--n];
    link_path[pos] = '\0';
    char host_path[512];
    long r = raw_syscall(__NR_readlinkat, -100 /* AT_FDCWD */, (long)link_path,
                         (long)host_path, (long)(sizeof(host_path) - 1), 0, 0);
    if (r <= 0 || r >= (long)sizeof(host_path))
        return 0;
    host_path[r] = '\0';
    char dummy[512];
    if (ro_file_map_reverse(host_path, dummy, sizeof(dummy)) != 0)
        return 1;
    if (strncmp(host_path, "/lib/", 5) == 0 ||
        strncmp(host_path, "/usr/", 5) == 0 ||
        strncmp(host_path, "/system/", 8) == 0)
        return 1;
    return 0;
}

static int vma_range_has_exec(uintptr_t addr, size_t len)
{
    if (!len)
        return 0;
    uintptr_t lo = addr & ~(uintptr_t)4095ul;
    uintptr_t raw_end = addr + len;
    if (raw_end < addr)
        return 1;
    uintptr_t hi = (raw_end + 4095ul) & ~(uintptr_t)4095ul;
    if (hi <= lo)
        return 1;
    long mfd = raw_syscall(__NR_openat, -100 /* AT_FDCWD */, (long)"/proc/self/maps",
                           0x80000 /* O_RDONLY | O_CLOEXEC */, 0, 0, 0);
    if (mfd < 0)
        return 1;
    char rbuf[4096], line[512];
    size_t line_len = 0;
    int eof = 0, has_exec = 0;
    while (!eof && !has_exec) {
        long nr = raw_syscall(__NR_read, mfd, (long)rbuf, sizeof(rbuf), 0, 0, 0);
        if (nr <= 0) {
            eof = 1;
            if (!line_len) break;
        }
        size_t ri = 0;
        while (!has_exec && (ri < (size_t)(nr > 0 ? nr : 0) || (eof && line_len > 0))) {
            int got = 0;
            if (!eof) {
                while (ri < (size_t)nr) {
                    char ch = rbuf[ri++];
                    if (line_len + 1 < sizeof(line))
                        line[line_len++] = ch;
                    if (ch == '\n') { got = 1; break; }
                }
            } else {
                got = 1;
            }
            if (!got) break;
            const char *p = line, *lend = line + line_len;
            uintptr_t vlo = 0, vhi = 0;
            if (parse_maps_hex(&p, lend, &vlo) && p < lend && *p == '-' &&
                (++p, parse_maps_hex(&p, lend, &vhi)) && p + 5 <= lend && *p == ' ') {
                if (vhi > lo && vlo < hi && p[3] == 'x') {
                    has_exec = 1;
                } else if (vlo >= hi) {
                    eof = 1;
                }
            }
            line_len = 0;
            if (eof) break;
        }
    }
    raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
    return has_exec;
}

/* Executable memory is readable (the hook scanner reads it) and hooked
 * before any of it can run. */
static int str_has_sub(const char *s, const char *sub)
{
    if (!s || !sub || !*sub) return 0;
    size_t nl = strlen(sub);
    for (const char *p = s; *p; p++) {
        if (*p == sub[0] && !strncmp(p, sub, nl))
            return 1;
    }
    return 0;
}

/* Exposed to entry.S: number of threads currently sleeping in multi-waiter futex_waitv. */
volatile uint32_t g_fwaitv_multi_active = 0;

#define FWAITV_SLOTS     128u
#define FWAITV_MAX_ADDRS 16u
struct fwaitv_waiter_slot {
    uint32_t state;         /* 0 = free, 1 = filling, 2 = active */
    uint32_t nr;            /* stored uaddr count (<= FWAITV_MAX_ADDRS) */
    uint32_t primary_flags; /* 0 or 128 (FUTEX_PRIVATE_FLAG) */
    uint32_t _pad;
    uint64_t primary_uaddr;
    uint64_t uaddrs[FWAITV_MAX_ADDRS];
};
static struct fwaitv_waiter_slot g_fwaitv_slots[FWAITV_SLOTS];
static uint64_t g_fwaitv_slot_mask[2];
static uint64_t g_fwaitv_nr1_cnt;
static uint64_t g_fwaitv_nr2_cnt;

static inline void svbox_enforce_cpuset_self(void)
{
    uint64_t mask = g_payload_config.cpu_mask;
    if (!mask)
        return;
    unsigned int cur_cpu = 0;
    if (raw_syscall(168 /* __NR_getcpu */, (long)(uintptr_t)&cur_cpu, 0, 0, 0, 0, 0) == 0 &&
        cur_cpu < 64u && !(mask & (1ULL << cur_cpu))) {
        unsigned long kmask[2] = { (unsigned long)mask, 0ul };
        raw_syscall(__NR_sched_setaffinity, 0, sizeof(kmask), (long)kmask, 0, 0, 0);
    }
}

/* Called after intra-process FUTEX_WAKE(uaddr): wake any sleeping multi-waiter
 * futex_waitv thread waiting on uaddr in 0us via FUTEX_WAKE_BITSET(0x80000000). */
static void svbox_fwaitv_notify_wake(uint64_t uaddr)
{
    for (unsigned int w = 0; w < 2u; w++) {
        uint64_t mask = __atomic_load_n(&g_fwaitv_slot_mask[w], __ATOMIC_ACQUIRE);
        while (mask) {
            unsigned int bit = (unsigned int)__builtin_ctzll(mask);
            mask &= (mask - 1ULL);
            unsigned int idx = (w << 6) | bit;
            struct fwaitv_waiter_slot *s = &g_fwaitv_slots[idx];
            if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) != 2u)
                continue;
            uint32_t n = __atomic_load_n(&s->nr, __ATOMIC_RELAXED);
            if (n > FWAITV_MAX_ADDRS) n = FWAITV_MAX_ADDRS;
            uint64_t prim = __atomic_load_n(&s->primary_uaddr, __ATOMIC_RELAXED);
            if (prim == uaddr)
                continue; /* kernel FUTEX_WAKE(uaddr) already woke it */
            for (uint32_t k = 0; k < n; k++) {
                if (__atomic_load_n(&s->uaddrs[k], __ATOMIC_RELAXED) == uaddr) {
                    uint32_t pflags = __atomic_load_n(&s->primary_flags, __ATOMIC_RELAXED);
                    /* Re-verify slot is still active with same primary before waking. */
                    if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == 2u &&
                        __atomic_load_n(&s->primary_uaddr, __ATOMIC_RELAXED) == prim) {
                        raw_syscall(__NR_futex, (long)(uintptr_t)prim,
                                    10 /* FUTEX_WAKE_BITSET */ | (int)pflags,
                                    0x7fffffff, 0, 0, (long)0x80000000u);
                    }
                    break;
                }
            }
        }
    }
}

/* Userspace emulation of Linux 5.16+ futex_waitv(2) (syscall 449) on top of
 * native FUTEX_WAIT_BITSET + intra-process FUTEX_WAKE_BITSET(0x80000000) hook,
 * giving 0us wakeup for both single-waiter and multi-waiter Wine/Proton fsync. */
static long svbox_emulate_futex_waitv(long a0, long a1, long a2, long a3, long a4)
{
    struct sv_futex_waitv {
        uint64_t val;
        uint64_t uaddr;
        uint32_t flags;
        uint32_t reserved;
    };
    struct sv_timespec {
        long tv_sec;
        long tv_nsec;
    };
    const struct sv_futex_waitv *waiters = (const struct sv_futex_waitv *)(uintptr_t)a0;
    unsigned int nr = (unsigned int)a1;
    unsigned int flags = (unsigned int)a2;
    const struct sv_timespec *timeout = (const struct sv_timespec *)(uintptr_t)a3;
    int clockid = (int)a4;

    if (flags != 0 || !waiters || nr == 0 || nr > 128u)
        return -EINVAL;
    if (timeout) {
        if (clockid != 0 /* CLOCK_REALTIME */ && clockid != 1 /* CLOCK_MONOTONIC */)
            return -EINVAL;
        if (timeout->tv_sec < 0 || timeout->tv_nsec < 0 || timeout->tv_nsec >= 1000000000L)
            return -EINVAL;
    }
    for (unsigned int i = 0; i < nr; i++) {
        if (waiters[i].reserved != 0)
            return -EINVAL;
        if ((waiters[i].flags & ~128u /* FUTEX_PRIVATE_FLAG */) != 2u /* FUTEX_32 */)
            return -EINVAL;
        if (waiters[i].uaddr == 0 || (waiters[i].uaddr & 3ULL) != 0)
            return -EINVAL;
    }

    if (nr == 1u) {
        uint64_t c1 = __atomic_fetch_add(&g_fwaitv_nr1_cnt, 1ULL, __ATOMIC_RELAXED);
        if ((c1 & 63ULL) == 0ULL)
            svbox_enforce_cpuset_self();
        /* Bitset 0x7FFFFFFF isolates single-waiters from our 0x80000000 multi-waiter wake hook. */
        int fop = 9 /* FUTEX_WAIT_BITSET */
                  | ((waiters[0].flags & 128u) ? 128 : 0)
                  | ((timeout && clockid == 0) ? 256 /* FUTEX_CLOCK_REALTIME */ : 0);
        long rc = raw_syscall(__NR_futex, (long)(uintptr_t)waiters[0].uaddr,
                              fop, (long)(uint32_t)waiters[0].val,
                              (long)(uintptr_t)timeout, 0, (long)0x7FFFFFFFu);
        return (rc == 0) ? 0 : rc;
    }

    uint64_t call_cnt = __atomic_fetch_add(&g_fwaitv_nr2_cnt, 1ULL, __ATOMIC_RELAXED);
    svbox_enforce_cpuset_self();

    /* Multi-waiter: immediate check + short yield spin + native FUTEX_WAIT_BITSET
     * (bitset 0x80000000) registered in g_fwaitv_slots so intra-process FUTEX_WAKE
     * on ANY waiters[0..nr-1] wakes this thread in 0us, while cross-process wakes
     * on primary wake in 0us and cold cross-process waiters wake within <= 0.25-2ms. */
    static uint64_t g_fwaitv_hot[128];
    static uint32_t g_fwaitv_hot_idx;

    for (unsigned int i = 0; i < nr; i++) {
        uint32_t cur = __atomic_load_n((const uint32_t *)(uintptr_t)waiters[i].uaddr, __ATOMIC_ACQUIRE);
        if (cur != (uint32_t)waiters[i].val)
            return -EAGAIN;
    }
    for (int sp = 0; sp < 48; sp++) {
        __asm__ volatile("yield" ::: "memory");
        for (unsigned int i = 0; i < nr; i++) {
            uint32_t cur = __atomic_load_n((const uint32_t *)(uintptr_t)waiters[i].uaddr, __ATOMIC_ACQUIRE);
            if (cur != (uint32_t)waiters[i].val)
                return -EAGAIN;
        }
    }

    unsigned int primary = 0;
    for (unsigned int i = 0; i < nr; i++) {
        uint64_t ua = waiters[i].uaddr;
        for (unsigned int h = 0; h < 128u; h++) {
            if (__atomic_load_n(&g_fwaitv_hot[h], __ATOMIC_RELAXED) == ua) {
                primary = i;
                goto found_primary;
            }
        }
    }
found_primary:;

    /* Claim a waiter slot so intra-process FUTEX_WAKE on ANY waiters[k] wakes us in 0us. */
    int my_slot = -1;
    uint32_t start_slot = (uint32_t)(call_cnt & (FWAITV_SLOTS - 1u));
    for (unsigned int probe = 0; probe < FWAITV_SLOTS; probe++) {
        unsigned int idx = (start_slot + probe) & (FWAITV_SLOTS - 1u);
        uint32_t expected = 0;
        if (__atomic_compare_exchange_n(&g_fwaitv_slots[idx].state, &expected, 1u,
                                        0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            my_slot = (int)idx;
            struct fwaitv_waiter_slot *s = &g_fwaitv_slots[idx];
            uint32_t store_nr = (nr < FWAITV_MAX_ADDRS) ? nr : FWAITV_MAX_ADDRS;
            s->primary_uaddr = waiters[primary].uaddr;
            s->primary_flags = waiters[primary].flags & 128u;
            s->nr = store_nr;
            for (uint32_t k = 0; k < store_nr; k++)
                s->uaddrs[k] = waiters[k].uaddr;
            __atomic_store_n(&s->state, 2u, __ATOMIC_RELEASE);
            __atomic_fetch_or(&g_fwaitv_slot_mask[idx >> 6], 1ULL << (idx & 63u), __ATOMIC_SEQ_CST);
            __atomic_fetch_add(&g_fwaitv_multi_active, 1u, __ATOMIC_SEQ_CST);
            break;
        }
    }

    long ret_val = -ETIMEDOUT;
    /* Re-check all waiters AFTER publishing slot to eliminate lost-wakeup race. */
    for (unsigned int i = 0; i < nr; i++) {
        uint32_t cur = __atomic_load_n((const uint32_t *)(uintptr_t)waiters[i].uaddr, __ATOMIC_ACQUIRE);
        if (cur != (uint32_t)waiters[i].val) {
            ret_val = -EAGAIN;
            goto done_unreg;
        }
    }

    const int clk = timeout ? clockid : 1 /* CLOCK_MONOTONIC */;
    const int fop = 9 /* FUTEX_WAIT_BITSET */
                    | ((waiters[primary].flags & 128u) ? 128 : 0)
                    | ((clk == 0) ? 256 /* FUTEX_CLOCK_REALTIME */ : 0);
    long slice_ns = 250000L; /* 0.25 ms -> ramps up to 2 ms (only needed for cold cross-process wakes) */
    for (;;) {
        struct sv_timespec now = { 0, 0 };
        raw_syscall(__NR_clock_gettime, clk, (long)(uintptr_t)&now, 0, 0, 0, 0);
        if (timeout && (now.tv_sec > timeout->tv_sec ||
                        (now.tv_sec == timeout->tv_sec && now.tv_nsec >= timeout->tv_nsec))) {
            ret_val = -ETIMEDOUT;
            break;
        }
        struct sv_timespec slice_end = now;
        slice_end.tv_nsec += slice_ns;
        if (slice_end.tv_nsec >= 1000000000L) {
            slice_end.tv_sec += 1;
            slice_end.tv_nsec -= 1000000000L;
        }
        if (timeout && (slice_end.tv_sec > timeout->tv_sec ||
                        (slice_end.tv_sec == timeout->tv_sec && slice_end.tv_nsec > timeout->tv_nsec))) {
            slice_end = *timeout;
        }
        long rc = raw_syscall(__NR_futex, (long)(uintptr_t)waiters[primary].uaddr,
                              fop, (long)(uint32_t)waiters[primary].val,
                              (long)(uintptr_t)&slice_end, 0, (long)0x80000000u);
        if (rc == 0) {
            /* Woken in 0us by either kernel FUTEX_WAKE(primary) or our FUTEX_WAKE_BITSET hook! */
            int matched = -1;
            for (unsigned int i = 0; i < nr; i++) {
                uint32_t cur = __atomic_load_n((const uint32_t *)(uintptr_t)waiters[i].uaddr, __ATOMIC_ACQUIRE);
                if (cur != (uint32_t)waiters[i].val) {
                    matched = (int)i;
                    break;
                }
            }
            if (matched >= 0) {
                ret_val = (long)matched;
                break;
            }
            /* Genuine spurious wake or already re-armed: loop back and re-sleep. */
            continue;
        }
        if (rc == -EAGAIN || rc == -EINTR) {
            ret_val = rc;
            break;
        }
        if (rc != -ETIMEDOUT) {
            ret_val = rc;
            break;
        }
        for (unsigned int i = 0; i < nr; i++) {
            uint32_t cur = __atomic_load_n((const uint32_t *)(uintptr_t)waiters[i].uaddr, __ATOMIC_ACQUIRE);
            if (cur != (uint32_t)waiters[i].val) {
                if (i != primary) {
                    uint32_t hslot = __atomic_fetch_add(&g_fwaitv_hot_idx, 1u, __ATOMIC_RELAXED) & 127u;
                    __atomic_store_n(&g_fwaitv_hot[hslot], waiters[i].uaddr, __ATOMIC_RELAXED);
                }
                ret_val = (long)i;
                goto done_unreg;
            }
        }
        if (slice_ns < 2000000L)
            slice_ns <<= 1;
    }

done_unreg:
    if (my_slot >= 0) {
        unsigned int idx = (unsigned int)my_slot;
        __atomic_fetch_sub(&g_fwaitv_multi_active, 1u, __ATOMIC_SEQ_CST);
        __atomic_fetch_and(&g_fwaitv_slot_mask[idx >> 6], ~(1ULL << (idx & 63u)), __ATOMIC_SEQ_CST);
        __atomic_store_n(&g_fwaitv_slots[idx].state, 0u, __ATOMIC_RELEASE);
    }
    return ret_val;
}

static int is_wine_proc(void);

/* Returns 1 if fd is an unlinked, non-executable-mode regular file that does
 * not start with an ELF or PE/MZ header (e.g. Wine wineserver's anonymous
 * temp-file IPC/session shared memory mapped PROT_READ|PROT_EXEC under WOW64
 * or READ_IMPLIES_EXEC). Never matches executable binaries. */
static int is_unlinked_nonexec_data_file(int fd)
{
    struct stat st;
    if (raw_syscall(__NR_fstat, fd, (long)&st, 0, 0, 0, 0) != 0)
        return 0;
    if ((st.st_mode & 0170000u) != 0100000u)
        return 0;
    if (st.st_nlink != 0 || (st.st_mode & 0111u) != 0)
        return 0;
    unsigned char hdr[4];
    long nr = raw_syscall(__NR_pread64, fd, (long)hdr, 4, 0, 0, 0);
    if (nr >= 4 && hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F')
        return 0;
    if (nr >= 2 && hdr[0] == 'M' && hdr[1] == 'Z')
        return 0;
    return 1;
}

static long map_exec(long number, long a[6], int skip_zero_scan)
{
    a[2] |= PROT_READ;
    /* An unlinked, non-executable-mode, non-ELF/non-PE regular file mapped
     * read-only with PROT_EXEC (both MAP_PRIVATE and MAP_SHARED — e.g. Wine
     * WOW64 / READ_IMPLIES_EXEC mapping wineserver's shared session_shm
     * PAGE_READONLY section) is mutable cross-process IPC shared data, never
     * executable code. Copying it into detached anonymous RAM via
     * map_exec_copy() breaks Linux page-cache coherency with the writer's
     * MAP_SHARED mapping; strip PROT_EXEC and keep the real kernel file map. */
    if (number == __NR_mmap && !(a[3] & MAP_ANONYMOUS) && (int)a[4] >= 0 &&
        !(a[2] & PROT_WRITE) && is_unlinked_nonexec_data_file((int)a[4])) {
        long sh_a[6] = { a[0], a[1], a[2] & ~PROT_EXEC, a[3], a[4], a[5] };
        long sh_rc = passthrough(number, sh_a);
        if (sh_rc >= 0) {
            if (a[3] & MAP_FIXED) {
                vma_track_remove((uintptr_t)sh_rc, (size_t)a[1]);
                hybrid_exec_remove((uintptr_t)sh_rc, (size_t)a[1]);
                file_priv_vma_remove((uintptr_t)sh_rc, (size_t)a[1]);
                unlinked_shm_vma_remove((uintptr_t)sh_rc, (size_t)a[1]);
                hook_rx_cache_invalidate((uintptr_t)sh_rc, (size_t)a[1]);
                hook_zero_anon_remove((uintptr_t)sh_rc, (size_t)a[1]);
                lazy_exec_remove((uintptr_t)sh_rc, (size_t)a[1]);
            }
            unlinked_shm_vma_add((uintptr_t)sh_rc, (size_t)a[1]);
        }
        return sh_rc;
    }
    /* A file's executable mapping becomes a hooked private copy, frozen at
     * this point: for a shared mapping, code written later through another
     * mapping of the same object (a JIT's dual mapping of a memfd) would
     * never show, and the copy would run stale bytes. Refused, as HarmonyOS
     * refuses it natively, so the program falls back to anonymous memory. */
    if (number == __NR_mmap && !(a[3] & MAP_ANONYMOUS) && (int)a[4] >= 0 &&
        (a[3] & MAP_TYPE) != MAP_PRIVATE) {
        if (!allow_ro_shared_exec_file((int)a[4], (int)a[2]))
            return -EACCES;
        long priv_a[6] = { a[0], a[1], a[2], (a[3] & ~MAP_TYPE) | MAP_PRIVATE, a[4], a[5] };
        return map_exec_copy(priv_a);
    }
    if (number == __NR_mmap && !(a[3] & MAP_ANONYMOUS) && (int)a[4] >= 0) {
        /* When code pages are kept unmodified (--no-inline-patch with
         * --seccomp-backstop) and executing from an immutable --ro-file-map
         * store, prefer direct file-backed mmap(PROT_READ|PROT_EXEC) before
         * falling back to an anonymous copy. Under strict/hybrid policy, only
         * issue direct PROT_EXEC mmap for verified --ro-file-map targets so
         * unmapped files never block in kernel signature verification. */
        if (g_payload_config.seccomp_backstop && g_payload_config.no_inline_patch_all &&
            g_payload_config.ro_file_map[0] && !(a[2] & PROT_WRITE)) {
            if (g_payload_config.ro_exec_policy == 0 || fd_is_ro_mapped((int)a[4])) {
                long direct = passthrough(number, a);
                if (direct >= 0) {
                    offline_svc_scan_rx((uintptr_t)direct, (size_t)a[1]);
                    return direct;
                }
            }
            long sliced = map_exec_ro_slice(a);
            if (sliced >= 0)
                return sliced;
            if (g_payload_config.ro_exec_policy == 1) {
                char gpath[512];
                gpath[0] = '\0';
                vfs_fd_guest_path((int)a[4], gpath, sizeof(gpath));
                hybrid_exec_log_deny(gpath[0] ? gpath : "<file>", (uint64_t)a[5], (uint64_t)a[1]);
                return -EACCES;
            }
            if (g_payload_config.ro_exec_policy == 2) {
                int ro_prot = ((int)a[2] & ~PROT_EXEC) | PROT_READ;
                long mret = hybrid_arena_mmap_file((uintptr_t)a[0], (size_t)a[1],
                                                   ro_prot, (int)a[3], (int)a[4], (uint64_t)a[5]);
                if (mret == -ENOSYS) {
                    long ro_a[6] = { a[0], a[1], ro_prot, a[3], a[4], a[5] };
                    mret = passthrough(number, ro_a);
                }
                if (mret >= 0) {
                    char gpath[512];
                    gpath[0] = '\0';
                    vfs_fd_guest_path((int)a[4], gpath, sizeof(gpath));
                    hybrid_exec_add((uintptr_t)mret, (size_t)a[1], (uint64_t)a[5],
                                    (int)a[4], gpath[0] ? gpath : "<file>");
                    vma_track_add((uintptr_t)mret, (size_t)a[1], (uint64_t)a[5], (int)a[4]);
                    return mret;
                }
                return mret;
            }
        }
        if (g_payload_config.ro_exec_policy == 1) {
            char gpath[512];
            gpath[0] = '\0';
            vfs_fd_guest_path((int)a[4], gpath, sizeof(gpath));
            hybrid_exec_log_deny(gpath[0] ? gpath : "<file-rw>", (uint64_t)a[5], (uint64_t)a[1]);
            return -EACCES;
        }
        if (g_payload_config.ro_exec_policy == 2) {
            int ro_prot = ((int)a[2] & ~PROT_EXEC) | PROT_READ;
            long mret = hybrid_arena_mmap_file((uintptr_t)a[0], (size_t)a[1],
                                               ro_prot, (int)a[3], (int)a[4], (uint64_t)a[5]);
            if (mret == -ENOSYS) {
                long ro_a[6] = { a[0], a[1], ro_prot, a[3], a[4], a[5] };
                mret = passthrough(number, ro_a);
            }
            if (mret >= 0) {
                char gpath[512];
                gpath[0] = '\0';
                vfs_fd_guest_path((int)a[4], gpath, sizeof(gpath));
                hybrid_exec_add((uintptr_t)mret, (size_t)a[1], (uint64_t)a[5],
                                (int)a[4], gpath[0] ? gpath : "<file-rw>");
                vma_track_add((uintptr_t)mret, (size_t)a[1], (uint64_t)a[5], (int)a[4]);
            }
            return mret;
        }
        return map_exec_copy(a);
    }
    if (g_payload_config.ro_exec_policy == 1 || g_payload_config.ro_exec_policy == 2) {
        if (number == __NR_mprotect) {
            /* Allow read+exec mprotect on already-signed immutable file mappings
             * (e.g. linker / crypto self-check segment re-protection) at 1.0x native
             * before applying strict or hybrid policy to unsigned/writable memory. */
            if (!(a[2] & PROT_WRITE) &&
                !file_priv_vma_overlaps((uintptr_t)a[0], (size_t)a[1]) &&
                !hybrid_exec_overlaps((uintptr_t)a[0], (size_t)a[1])) {
                long direct_mp = raw_syscall(__NR_mprotect, a[0], a[1], a[2], 0, 0, 0);
                if (direct_mp == 0)
                    return 0;
            }
            if (g_payload_config.ro_exec_policy == 1) {
                hybrid_exec_log_deny("<mprotect-rx>", (uint64_t)a[0], (uint64_t)a[1]);
                return -EACCES;
            }
            /* In hybrid mode, never strip PROT_EXEC off an already-executable
             * signed mapping when a caller requests RWX. If the range is already
             * tracked as hybrid_exec or currently has no PROT_EXEC pages (e.g.
             * private RO data segments unpacked in-place or RW JIT arenas), grant
             * PROT_READ|PROT_WRITE and register it for hybrid execution. */
            if (a[2] & PROT_WRITE) {
                if (hybrid_exec_overlaps((uintptr_t)a[0], (size_t)a[1]) ||
                    !vma_range_has_exec((uintptr_t)a[0], (size_t)a[1])) {
                    long wrc = raw_syscall(__NR_mprotect, a[0], a[1], PROT_READ | PROT_WRITE, 0, 0, 0);
                    if (wrc == 0)
                        hybrid_exec_add((uintptr_t)a[0], (size_t)a[1], 0, -1, "<mprotect-rwx>");
                    return wrc;
                }
                /* Silently deny RWX on already-executable signed code pages in hybrid
                 * mode (e.g. inline-hook probes) without logging a strict-mode DENY. */
                return -EACCES;
            }
            long rc = raw_syscall(__NR_mprotect, a[0], a[1], (a[2] & ~PROT_EXEC) | PROT_READ, 0, 0, 0);
            if (rc == 0)
                hybrid_exec_add((uintptr_t)a[0], (size_t)a[1], 0, -1, "<mprotect-jit>");
            return rc;
        }
        if (g_payload_config.ro_exec_policy == 1) {
            hybrid_exec_log_deny("<anon-mmap-rx>", (uint64_t)a[0], (uint64_t)a[1]);
            return -EACCES;
        }
        if (number == __NR_mmap && (a[3] & MAP_ANONYMOUS)) {
            long rw_a[6] = { a[0], a[1], (a[2] & ~PROT_EXEC) | PROT_READ, a[3], a[4], a[5] };
            long mret = passthrough(number, rw_a);
            if (mret >= 0)
                hybrid_exec_add((uintptr_t)mret, (size_t)a[1], 0, -1, "<anon-jit>");
            return mret;
        }
    }
    int was_file_copy = 0;
    long ret;
    if (number == __NR_mmap) {
        ret = passthrough(number, a);
        if ((ret == -EACCES || ret == -EINVAL) &&
            (a[3] & MAP_ANONYMOUS) && (a[2] & PROT_EXEC) &&
            platform_has_cap(PLAT_CAP_HM_JIT)) {
            /* Fallback when direct anonymous mmap(..., PROT_EXEC) is denied:
             * map RW first then promote via platform_mprotect_exec(). */
            long rw_a[6] = { a[0], a[1], (a[2] & ~PROT_EXEC) | PROT_READ | PROT_WRITE, a[3], a[4], a[5] };
            ret = passthrough(number, rw_a);
            if (ret >= 0) {
                long prc = platform_mprotect_exec((unsigned long)ret, (unsigned long)a[1], (int)a[2]);
                if (prc < 0) {
                    raw_syscall(__NR_munmap, ret, a[1], 0, 0, 0, 0);
                    return prc;
                }
            }
        }
        /* Fresh MAP_ANONYMOUS pages are kernel-zeroed (0 svc #0 instructions);
         * skipping the scan avoids faulting in multi-MiB JIT arenas prematurely. */
        if (ret >= 0 && (a[3] & MAP_ANONYMOUS)) {
            if (a[3] & MAP_FIXED)
                lazy_exec_remove((uintptr_t)ret, (size_t)a[1]);
            return ret;
        }
    } else {
        if (file_priv_vma_overlaps((uintptr_t)a[0], (size_t)a[1])) {
            ret = mprotect_private_exec_copy((unsigned long)a[0], (size_t)a[1], (int)a[2]);
            was_file_copy = 1;
        } else {
            ret = platform_mprotect_exec(a[0], (unsigned long)a[1], (int)a[2]);
            if (ret == -EACCES || ret == -EPERM || ret == -EINVAL) {
                ret = mprotect_private_exec_copy((unsigned long)a[0], (size_t)a[1], (int)a[2]);
                was_file_copy = 1;
            }
        }
    }
    if (ret < 0)
        return ret;
    unsigned long base = number == __NR_mmap ? (unsigned long)ret : (unsigned long)a[0];
    /* When --seccomp-backstop is combined with --no-inline-patch*, leave
     * runtime mprotect(..., PROT_EXEC) regions unmodified so self-decrypting
     * or integrity-checked code stays intact while svc #0 traps cleanly.
     * Also skip scanning pure anonymous mprotect(..., PROT_EXEC) arenas inside
     * Wine/FEX processes (64-128 MiB FEX JIT caches and Windows PE VirtualProtect
     * pages never emit raw Linux svc #0; Linux ELF/SOs still go through mmap or
     * was_file_copy=1 and remain fully hooked). */
    int skip_mprot_patch = (g_payload_config.seccomp_backstop &&
                            (g_payload_config.no_inline_patch_all ||
                             g_payload_config.no_inline_patch_count > 0 ||
                             (vdev_compat32_active() &&
                              base + (unsigned long)a[1] <= 0x100000000UL &&
                              base + (unsigned long)a[1] >= base))) ||
                           (number == __NR_mprotect && !was_file_copy && is_wine_proc());
    int rx_cached = (number == __NR_mprotect && !(a[2] & PROT_WRITE) &&
                     hook_rx_cache_check((uintptr_t)base, (size_t)a[1]));
    if (skip_zero_scan) {
        if (number == __NR_mprotect && !(a[2] & PROT_WRITE))
            hook_rx_cache_add((uintptr_t)base, (size_t)a[1]);
    } else if (!skip_mprot_patch && !rx_cached) {
        long hrc = install_hook_prot((void *)base, (size_t)a[1], (void *)&_start, (int)a[2]);
        if (hrc < 0) {
            /* When --seccomp-backstop is active, leave unpatched svc #0 to the
             * seccomp SIGSYS backstop instead of failing the mapping. */
            if (!g_payload_config.seccomp_backstop) {
                /* Fail closed: drop the mapping (or its execute right). */
                if (number == __NR_mmap)
                    raw_syscall(__NR_munmap, (long)base, a[1], 0, 0, 0, 0);
                else
                    raw_syscall(__NR_mprotect, (long)base, a[1], a[2] & ~PROT_EXEC, 0, 0, 0);
                return -ENOMEM;
            }
        } else if (number == __NR_mprotect && hrc == 0 && !(a[2] & PROT_WRITE)) {
            hook_rx_cache_add((uintptr_t)base, (size_t)a[1]);
        }
    }
    return number == __NR_mmap ? ret : 0;
}

/* Wrap a guest SECCOMP_SET_MODE_FILTER program with a 7-instruction prefix
 * that returns SECCOMP_RET_ALLOW for syscalls issued by svbox's own loader
 * and payload images ([LOADER_FIXED_BASE, +16 MiB) and [PAYLOAD_FIXED_BASE,
 * +16 MiB)), so guest seccomp-BPF filters work natively without blocking
 * svbox's internal VFS, broker, or PR_HM_JIT syscalls. */
/* User-space Seccomp-BPF replaces host kernel seccomp installation so
 * Chrome/Chromium sandboxes work uniformly on both Linux and HarmonyOS with
 * zero context switches and without colliding with svbox's payload. */

static int is_wine_proc(void)
{
    const char *e = g_payload_config.exec_exe;
    size_t l = strlen(e);
    if (l >= 5 && !strcmp(e + l - 5, "/wine")) return 1;
    if (l >= 7 && !strcmp(e + l - 7, "/wine64")) return 1;
    if (l >= 15 && !strcmp(e + l - 15, "/wine-preloader")) return 1;
    if (l >= 17 && !strcmp(e + l - 17, "/wine64-preloader")) return 1;
    return 0;
}

static uint32_t g_wine_mmap_sh_cnt;

int g_dac_signal_guard = 0;

static long dac_check_signal_perm(long pid, int need_ptrace)
{
    if (!g_payload_config.enforce_dac)
        return 0;
    uint32_t my_ids[8];
    fake_ids_current(my_ids);
    uint32_t ruid = my_ids[0], euid = my_ids[1];
    if (euid == 0 || euid < g_payload_config.dac_min_uid)
        return 0;
    if (fake_ids_capable(need_ptrace ? 19 /* CAP_SYS_PTRACE */ : 5 /* CAP_KILL */))
        return 0;
    long self_pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    if (pid == 0 || pid == self_pid)
        return 0;
    if (pid == -1)
        return -EPERM;
    long target_pid = pid < -1 ? -pid : pid;
    uint32_t tids[8];
    fake_ids_read_pid_ids(target_pid, tids);
    if (need_ptrace) {
        if (euid == tids[0] && euid == tids[1] && euid == tids[2])
            return 0;
        return -EPERM;
    }
    if (ruid == tids[0] || ruid == tids[2] || euid == tids[0] || euid == tids[2])
        return 0;
    return -EPERM;
}

static long dac_tid_is_self_tg(long tid)
{
    if (tid <= 0)
        return 0;
    long self_tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    if (tid == self_tid)
        return 1;
    char path[48] = "/proc/self/task/";
    size_t pos = 16;
    char digs[20];
    int d = 0;
    unsigned long v = (unsigned long)tid;
    do { digs[d++] = (char)('0' + (v % 10)); v /= 10; } while (v);
    while (d > 0) path[pos++] = digs[--d];
    path[pos] = '\0';
    struct stat st;
    return raw_syscall(__NR_newfstatat, -100 /* AT_FDCWD */, (long)path, (long)&st, 0, 0, 0) == 0;
}

long dispatch_syscall(long number, long a[6])
{
    extern volatile int g_proctab_sync_ticks;
    if (__builtin_expect(g_proctab_sync_ticks > 0, 0)) {
        extern void proctab_maybe_sync_live_argv(void);
        proctab_maybe_sync_live_argv();
    }
    if (number == __NR_prctl && a[0] == PR_GET_AUXV)
        return vfs_get_auxv(a);
    if (number == __NR_prctl && a[0] == SVBOX_PR_GET_GUEST_SECCOMP_TRAPS)
        return (long)__atomic_load_n(&g_guest_seccomp_trap_flags, __ATOMIC_ACQUIRE);
    if (number == __NR_prctl && a[0] == SVBOX_PR_POST_FORK_ARENA) {
        if (a[1] == -1L)
            return (long)hybrid_arena_is_active();
        hybrid_arena_clone_finish((unsigned long)a[1], 0);
        return 0;
    }
    if (number == __NR_prctl && a[0] == SVBOX_PR_BOOTSTRAP) {
        extern void clone_notify_set_hook_needed(int needed);
        prof_init();
        mem_fp_init();
        lazy_exec_init_from_config();
        ns_domain_init();
        ksu_init_inherited_fd();
        {
            extern void vpty_bootstrap_stdio(void);
            vpty_bootstrap_stdio();
        }
        __atomic_store_n(&g_dac_signal_guard, g_payload_config.enforce_dac ? 1 : 0, __ATOMIC_RELEASE);
        int need_clone_hook = (g_payload_config.isolate ||
                               g_payload_config.guard != GUARD_NONE ||
                               g_payload_config.hybrid_arena_gb > 0);
        clone_notify_set_hook_needed(need_clone_hook);
        return 0;
    }
    if (number == __NR_execve || number == __NR_execveat)
        return vfs_execve(number, a);
    if (__builtin_expect(g_ns_pid_active, 0)) {
        long pid_res;
        if (ns_pid_syscall(number, a, &pid_res))
            return pid_res;
    }
    if (vfs_handles_syscall(number))
        return vfs_syscall(number, a);
    long routed;
    if (broker_route(number, a, &routed))
        return routed;
    long faked;
    uint32_t ksu_pre_uid = 0xffffffffu;
    if (__builtin_expect(g_payload_config.ksu_shm_path[0] != '\0', 0) &&
        (number == __NR_setresuid || number == __NR_setuid || number == __NR_setreuid)) {
        uint32_t cur_ids[8];
        fake_ids_current(cur_ids);
        ksu_pre_uid = cur_ids[0];
    }
    if (fake_ids_syscall(number, a, &faked)) {
        if (ksu_pre_uid == 0 && faked == 0) {
            uint32_t post_ids[8];
            fake_ids_current(post_ids);
            if (post_ids[0] != 0)
                ksu_on_setresuid(ksu_pre_uid, post_ids[0]);
        }
        return faked;
    }
    if (async_io_syscall(number, a, &faked)) {
        if (number == __NR_fcntl && a[1] == 3 /* F_GETFL */ && faked >= 0 &&
            vfs_vfd_is_procfs((int)a[0]))
            faked &= ~3L; /* virtualized read-only procfs memfd must report O_RDONLY */
        return faked;
    }
    if (bpf_emu_syscall(number, a, &faked))
        return faked;
    switch (number) {
    case __NR_sched_setaffinity:
        if (g_payload_config.cpu_mask != 0) {
            if (!a[2] || (unsigned long)a[1] < sizeof(uint32_t))
                return -EINVAL;
            size_t cpy = (unsigned long)a[1] < sizeof(uint64_t) ? (size_t)a[1] : sizeof(uint64_t);
            uint64_t req = 0;
            memcpy(&req, (const void *)a[2], cpy);
            uint64_t clamped = req & g_payload_config.cpu_mask;
            if (!clamped)
                clamped = g_payload_config.cpu_mask;
            unsigned long kmask[2] = { (unsigned long)clamped, 0ul };
            return raw_syscall(__NR_sched_setaffinity, a[0], sizeof(kmask), (long)kmask, 0, 0, 0);
        }
        return passthrough(number, a);
    case __NR_sched_getaffinity:
        if (g_payload_config.cpu_mask != 0) {
            long rc = passthrough(number, a);
            if (rc > 0 && a[2] && (unsigned long)a[1] >= sizeof(uint32_t)) {
                size_t cpy = (unsigned long)a[1] < sizeof(uint64_t) ? (size_t)a[1] : sizeof(uint64_t);
                uint64_t cur = 0;
                memcpy(&cur, (const void *)a[2], cpy);
                cur &= g_payload_config.cpu_mask;
                if (!cur)
                    cur = g_payload_config.cpu_mask;
                memcpy((void *)a[2], &cur, cpy);
                if ((unsigned long)rc > cpy)
                    memset((unsigned char *)a[2] + cpy, 0, (size_t)rc - cpy);
            }
            return rc;
        }
        return passthrough(number, a);
#ifdef __NR_sched_setscheduler
    case __NR_sched_setscheduler:
#endif
#ifdef __NR_sched_setparam
    case __NR_sched_setparam:
#endif
#ifdef __NR_sched_setattr
    case __NR_sched_setattr:
#endif
    {
        long rc = passthrough(number, a);
        /* In an unprivileged container holding virtual CAP_SYS_NICE (23),
         * emulate real-time scheduling elevation success when host rejects -EPERM. */
        if (rc == -EPERM && fake_ids_capable(23 /* CAP_SYS_NICE */))
            return 0;
        return rc;
    }
#ifdef __NR_memfd_create
    case __NR_memfd_create:
        if (g_payload_config.deny_memfd_prefix[0] && a[0]) {
            const char *name = (const char *)a[0];
            const char *pfx = g_payload_config.deny_memfd_prefix;
            size_t i = 0;
            while (pfx[i] && name[i] == pfx[i]) i++;
            if (!pfx[i])
                return -ENOSYS;
        }
        return passthrough(number, a);
#endif
    case __NR_sysinfo: {
        long rc = passthrough(number, a);
        if (rc == 0 && g_payload_config.mem_limit_mb > 0 && a[0]) {
            /* Linux AArch64 struct sysinfo layout:
             * 0: uptime(8), 8: loads[3](24), 32: totalram(8), 40: freeram(8),
             * 48: sharedram(8), 56: bufferram(8), 64: totalswap(8), 72: freeswap(8),
             * 80: procs(2), pad(6), 88: totalhigh(8), 96: freehigh(8), 104: mem_unit(4) */
            unsigned char *si = (unsigned char *)a[0];
            uint32_t unit = 1;
            uint64_t totalram = 0, freeram = 0;
            memcpy(&unit, si + 104, sizeof(unit));
            if (unit == 0) unit = 1;
            memcpy(&totalram, si + 32, sizeof(totalram));
            memcpy(&freeram, si + 40, sizeof(freeram));
            uint64_t cap_units = ((uint64_t)g_payload_config.mem_limit_mb * 1024ull * 1024ull) / (uint64_t)unit;
            if (totalram > cap_units) {
                totalram = cap_units;
                if (freeram > cap_units)
                    freeram = (cap_units * 3ull) / 4ull;
                memcpy(si + 32, &totalram, sizeof(totalram));
                memcpy(si + 40, &freeram, sizeof(freeram));
            }
        }
        return rc;
    }
    case __NR_mmap:
        /* Linux ignores MAP_EXECUTABLE (0x1000) in mmap(2); HarmonyOS rejects
         * it with -EINVAL. Strip it uniformly across all hosts so standard
         * Linux ELF loaders behave identically everywhere. */
        a[3] &= ~0x1000L;
        /* On hosts with constrained 39-bit (512 GiB) user VA and top-down / bottom-up
         * placement quirks:
         *  1) Large unhinted anonymous mmap(NULL, ...) (e.g. Android Bionic Scudo's 8 GiB
         *     arena) must avoid the low 4 GiB space needed by 32-bit compressed heaps.
         *  2) Large PROT_NONE anonymous reservations (e.g. V8 Sandbox's partially-reserved
         *     EmulatedVirtualAddressSubspace) hinted at >=192 GiB (including 46-bit Linux
         *     GetRandomMmapAddr() hints >512 GiB that the kernel ignores and falls back to
         *     ~401-421 GiB) leave <100 GiB below the 512 GiB ceiling, causing subsequent
         *     WebGPU AllocateSharedPages() hints >512 GiB to fall back below base_ and fail.
         * Hint both into the 32 GiB window (0x0800000000) so low 4 GiB stays free AND
         * 480 GiB of valid 39-bit VA headroom (including the ~401 GiB fallback) remains
         * above base_. NEVER alter file/device mappings (e.g. /dev/hvgr0 GPU VA apertures). */
        if (platform_has_cap(PLAT_CAP_HIGH_ANON_HINT) &&
            (a[0] == 0 || (a[2] == 0 /* PROT_NONE */ && (unsigned long)a[0] >= 0x3000000000UL)) &&
            (unsigned long)a[1] >= (1UL << 28) &&
            (a[3] & MAP_ANONYMOUS) && !(a[3] & (MAP_FIXED | MAP_FIXED_NOREPLACE)))
            a[0] = 0x0800000000L;
        if ((a[3] & MAP_FIXED) && a[1] > 0 && lazy_exec_active())
            lazy_exec_materialize_partial((uintptr_t)a[0], (size_t)a[1]);
        if (a[2] & PROT_EXEC) {
            if (a[3] & MAP_FIXED) {
                hook_zero_anon_remove((uintptr_t)a[0], (size_t)a[1]);
                unlinked_shm_vma_remove((uintptr_t)a[0], (size_t)a[1]);
            }
            return map_exec(number, a, 0);
        }
        {
            long arena_rc = -ENOSYS;
            if ((a[3] & MAP_ANONYMOUS) && a[1] > 0) {
                arena_rc = hybrid_arena_mmap_anon((uintptr_t)a[0], (size_t)a[1],
                                                  (int)a[2], (int)a[3]);
            } else if (!(a[3] & MAP_ANONYMOUS) && (a[3] & MAP_FIXED) &&
                       (int)a[4] >= 0 && (a[3] & MAP_TYPE) == MAP_PRIVATE &&
                       a[1] > 0 && !fd_is_ro_mapped((int)a[4]) &&
                       hybrid_arena_contains((uintptr_t)a[0], (size_t)a[1])) {
                arena_rc = hybrid_arena_mmap_file((uintptr_t)a[0], (size_t)a[1],
                                                  (int)a[2], (int)a[3],
                                                  (int)a[4], (uint64_t)a[5]);
            }
            if (arena_rc != -ENOSYS) {
                if (arena_rc >= 0) {
                    if (a[3] & MAP_FIXED) {
                        vma_track_remove((uintptr_t)arena_rc, (size_t)a[1]);
                        hybrid_exec_remove((uintptr_t)arena_rc, (size_t)a[1]);
                        file_priv_vma_remove((uintptr_t)arena_rc, (size_t)a[1]);
                    }
                    if (!(a[3] & MAP_ANONYMOUS) && (int)a[4] >= 0 &&
                        (a[3] & MAP_TYPE) == MAP_PRIVATE && a[1] > 0) {
                        vma_track_add((uintptr_t)arena_rc, (size_t)a[1], (uint64_t)a[5], (int)a[4]);
                        file_priv_vma_add((uintptr_t)arena_rc, (size_t)a[1]);
                    }
                    if (a[2] & PROT_WRITE)
                        offline_svc_try_activate((uintptr_t)arena_rc, (size_t)a[1]);
                }
                return arena_rc;
            }
            long rc = passthrough(number, a);
            /* On HarmonyOS 6.1.0 (API 23) kernels that reject MAP_FIXED_NOREPLACE
             * (0x100000) with -ENOSYS / -EOPNOTSUPP, emulate Linux semantics safely:
             * retry with a non-fixed hint and return -EEXIST if relocated. */
            if ((rc == -ENOSYS || rc == -EOPNOTSUPP) && (a[3] & MAP_FIXED_NOREPLACE)) {
                long retry_a[6] = { a[0], a[1], a[2], a[3] & ~MAP_FIXED_NOREPLACE, a[4], a[5] };
                rc = passthrough(number, retry_a);
                if (rc >= 0 && (uintptr_t)rc != (uintptr_t)a[0]) {
                    raw_syscall(__NR_munmap, rc, a[1], 0, 0, 0, 0);
                    rc = -EEXIST;
                }
            }
            /* On HarmonyOS AArch64, OpenHarmony ld-musl sets proprietary flag
             * 0x40 on file-backed PROT_READ header mmaps to enforce kernel
             * code-signature verification, returning -EACCES for unsigned
             * host-mounted musl libraries inside sandboxed HAPs. Retry once
             * without 0x40 so guest dynamic linking matches Linux semantics
             * (subsequent PROT_EXEC mappings still go through map_exec_copy). */
            if (rc == -EACCES && !(a[3] & MAP_ANONYMOUS) && (a[3] & 0x40L)) {
                long retry_a[6] = { a[0], a[1], a[2], a[3] & ~0x40L, a[4], a[5] };
                rc = passthrough(number, retry_a);
            }
            if (rc >= 0) {
                if (a[3] & MAP_FIXED) {
                    vma_track_remove((uintptr_t)rc, (size_t)a[1]);
                    hybrid_exec_remove((uintptr_t)rc, (size_t)a[1]);
                    file_priv_vma_remove((uintptr_t)rc, (size_t)a[1]);
                    unlinked_shm_vma_remove((uintptr_t)rc, (size_t)a[1]);
                    hook_rx_cache_invalidate((uintptr_t)rc, (size_t)a[1]);
                    hook_zero_anon_remove((uintptr_t)rc, (size_t)a[1]);
                    lazy_exec_remove((uintptr_t)rc, (size_t)a[1]);
                }
                if (a[2] == 0 /* PROT_NONE */ && (a[3] & MAP_ANONYMOUS) &&
                    (a[3] & MAP_TYPE) == MAP_PRIVATE && a[1] > 0)
                    hook_zero_anon_add((uintptr_t)rc, (size_t)a[1]);
                if (!(a[3] & MAP_ANONYMOUS) && (int)a[4] >= 0 && a[1] > 0) {
                    if (is_unlinked_nonexec_data_file((int)a[4]))
                        unlinked_shm_vma_add((uintptr_t)rc, (size_t)a[1]);
                    else if ((a[3] & MAP_TYPE) == MAP_PRIVATE)
                        file_priv_vma_add((uintptr_t)rc, (size_t)a[1]);
                }
                if (a[2] & PROT_WRITE)
                    offline_svc_try_activate((uintptr_t)rc, (size_t)a[1]);
            }
            return rc;
        }
    case __NR_mprotect: {
        if (lazy_exec_active())
            lazy_exec_materialize((uintptr_t)a[0], (size_t)a[1]);
        int was_pure_zero = (a[2] != 0) ? hook_zero_anon_consume((uintptr_t)a[0], (size_t)a[1]) : 0;
        if (a[2] & PROT_WRITE)
            hook_rx_cache_invalidate((uintptr_t)a[0], (size_t)a[1]);
        if (a[2] & PROT_EXEC) {
            if (unlinked_shm_vma_contains((uintptr_t)a[0], (size_t)a[1])) {
                long mp_rc = raw_syscall(__NR_mprotect, a[0], a[1], a[2] & ~PROT_EXEC, 0, 0, 0);
                if (mp_rc == 0 && (a[2] & PROT_WRITE))
                    offline_svc_try_activate((uintptr_t)a[0], (size_t)a[1]);
                return mp_rc;
            }
            return map_exec(number, a, was_pure_zero);
        }
        {
            long mp_rc = passthrough(number, a);
            if (mp_rc == 0 && (a[2] & PROT_WRITE))
                offline_svc_try_activate((uintptr_t)a[0], (size_t)a[1]);
            return mp_rc;
        }
    }
    case __NR_munmap: {
        if (a[1] > 0 && lazy_exec_active())
            lazy_exec_materialize_partial((uintptr_t)a[0], (size_t)a[1]);
        long arena_rc = 0;
        if (a[1] > 0 && hybrid_arena_munmap((uintptr_t)a[0], (size_t)a[1], &arena_rc)) {
            if (arena_rc == 0) {
                vma_track_remove((uintptr_t)a[0], (size_t)a[1]);
                hybrid_exec_remove((uintptr_t)a[0], (size_t)a[1]);
                file_priv_vma_remove((uintptr_t)a[0], (size_t)a[1]);
                unlinked_shm_vma_remove((uintptr_t)a[0], (size_t)a[1]);
                offline_svc_drop_pending((uintptr_t)a[0], (size_t)a[1]);
                hook_rx_cache_invalidate((uintptr_t)a[0], (size_t)a[1]);
                hook_zero_anon_remove((uintptr_t)a[0], (size_t)a[1]);
                lazy_exec_remove((uintptr_t)a[0], (size_t)a[1]);
            }
            return arena_rc;
        }
        long rc = passthrough(number, a);
        if (rc == 0 && a[1] > 0) {
            vma_track_remove((uintptr_t)a[0], (size_t)a[1]);
            hybrid_exec_remove((uintptr_t)a[0], (size_t)a[1]);
            file_priv_vma_remove((uintptr_t)a[0], (size_t)a[1]);
            unlinked_shm_vma_remove((uintptr_t)a[0], (size_t)a[1]);
            offline_svc_drop_pending((uintptr_t)a[0], (size_t)a[1]);
            hook_rx_cache_invalidate((uintptr_t)a[0], (size_t)a[1]);
            hook_zero_anon_remove((uintptr_t)a[0], (size_t)a[1]);
            lazy_exec_remove((uintptr_t)a[0], (size_t)a[1]);
        }
        return rc;
    }
#ifdef __NR_mremap
    case __NR_mremap: {
        hook_rx_cache_invalidate((uintptr_t)a[0], (size_t)a[1]);
        hook_zero_anon_remove((uintptr_t)a[0], (size_t)a[1]);
        if ((unsigned long)a[3] & 2ul /* MREMAP_FIXED */) {
            hook_rx_cache_invalidate((uintptr_t)a[4], (size_t)a[2]);
            hook_zero_anon_remove((uintptr_t)a[4], (size_t)a[2]);
        }
        /* On Linux, mremap(..., MREMAP_DONTUNMAP) on a file-backed MAP_PRIVATE
         * mapping keeps the source pages intact (clean pages re-fault from the
         * backing file). Because map_exec_copy materializes executable file
         * segments as MAP_ANONYMOUS copies, forwarding MREMAP_DONTUNMAP to the
         * host kernel would move the anonymous pages and zero-fill the live
         * source segment. Duplicate via anonymous copy so both ranges retain
         * the exact bytes. */
        unsigned long flags = (unsigned long)a[3];
        if ((flags & 4ul /* MREMAP_DONTUNMAP */) && a[1] > 0 && a[2] > 0) {
            uintptr_t old_addr = (uintptr_t)a[0];
            size_t old_len = (size_t)a[1];
            size_t new_len = (size_t)a[2];
            uintptr_t ov_lo = 0, ov_hi = 0;
            if ((old_addr & 4095ul) == 0 && old_addr + old_len > old_addr &&
                vma_track_next_overlap(old_addr, old_addr + old_len, &ov_lo, &ov_hi)) {
                if ((flags & 1ul /* MREMAP_MAYMOVE */) == 0)
                    return -EINVAL;
                int fixed = (flags & 2ul /* MREMAP_FIXED */) != 0;
                long hint = fixed ? a[4] : 0;
                if (fixed) {
                    uintptr_t h = (uintptr_t)hint;
                    if ((h & 4095ul) != 0 || h + new_len <= h)
                        return -EINVAL;
                    if (h < old_addr + old_len && h + new_len > old_addr)
                        return -EINVAL;
                }
                int mflags = MAP_PRIVATE | MAP_ANONYMOUS | (fixed ? MAP_FIXED : 0);
                long dst = raw_syscall(__NR_mmap, hint, (long)new_len,
                                       PROT_READ | PROT_WRITE, mflags, -1, 0);
                if (dst < 0)
                    return dst;
                size_t copy_len = old_len < new_len ? old_len : new_len;
                if (lazy_exec_active())
                    lazy_exec_materialize(old_addr, copy_len);
                memcpy((void *)dst, (const void *)old_addr, copy_len);
                long prc = platform_mprotect_exec((unsigned long)dst, new_len,
                                                  PROT_READ | PROT_EXEC);
                if (prc < 0) {
                    raw_syscall(__NR_munmap, dst, (long)new_len, 0, 0, 0, 0);
                    return prc;
                }
                if (fixed)
                    vma_track_remove((uintptr_t)dst, new_len);
                return dst;
            }
        }
        return passthrough(number, a);
    }
#endif
    case __NR_madvise: {
        int advice = (int)a[2];
        /* On Linux, MADV_DONTNEED / MADV_DONTNEED_LOCKED on a file-backed
         * MAP_PRIVATE mapping discards private dirty pages and re-faults clean
         * bytes from the backing file, whereas on MAP_ANONYMOUS it zero-fills
         * them. Because map_exec_copy materializes executable file segments as
         * MAP_ANONYMOUS copies, forwarding destructive advices on those ranges
         * would wipe live code to zeroes (SIGILL). Split around tracked exec
         * copies so only genuinely anonymous sub-ranges are advised. */
        if (advice == 4 /* MADV_DONTNEED */ ||
            advice == 8 /* MADV_FREE */ ||
            advice == 24 /* MADV_DONTNEED_LOCKED */) {
            uintptr_t addr = (uintptr_t)a[0];
            size_t len = (size_t)a[1];
            if ((addr & 4095ul) != 0)
                return -EINVAL;
            if (!len)
                return passthrough(number, a);
            long arena_rc = 0;
            if (hybrid_arena_madvise(addr, len, advice, &arena_rc))
                return arena_rc;
            uintptr_t end = addr + len;
            if (end < addr)
                return -EINVAL;
            uintptr_t align_end = (end + 4095ul) & ~4095ul;
            if (align_end < end)
                align_end = ~(uintptr_t)4095ul;
            uintptr_t ov_lo = 0, ov_hi = 0;
            if (!vma_track_next_overlap(addr, align_end, &ov_lo, &ov_hi))
                return passthrough(number, a);
            uintptr_t cur = addr;
            long rc = 0;
            while (cur < align_end) {
                if (!vma_track_next_overlap(cur, align_end, &ov_lo, &ov_hi)) {
                    long r = raw_syscall(__NR_madvise, (long)cur, (long)(align_end - cur),
                                         advice, 0, 0, 0);
                    if (r < 0 && rc == 0) rc = r;
                    break;
                }
                if (ov_lo > cur) {
                    long r = raw_syscall(__NR_madvise, (long)cur, (long)(ov_lo - cur),
                                         advice, 0, 0, 0);
                    if (r < 0 && rc == 0) rc = r;
                }
                if (ov_hi <= cur)
                    break;
                cur = ov_hi;
            }
            return rc;
        }
        return passthrough(number, a);
    }
    /* HarmonyOS AArch64 enables TBID0 (data-only TBI), so tagged pointers
     * trap infinitely on instruction fetch (e.g. JIT code in heap pages).
     * Also keep PR_GET_SECCOMP / PR_GET_NO_NEW_PRIVS consistent with
     * /proc/self/status when svbox's own seccomp backstop is active. */
    case __NR_prctl: {
        if (__builtin_expect(g_payload_config.ksu_shm_path[0] != '\0', 0)) {
            int ksu_handled = 0;
            long krc = ksu_handle_prctl(a, &ksu_handled);
            if (ksu_handled)
                return krc;
        }
        if (platform_has_cap(PLAT_CAP_HM_JIT) && a[0] == PR_HM_JIT && a[1] == 0 &&
            (a[2] == 0 || a[2] == 1))
            return a[2] == 0 ? platform_hm_jit_acquire() : platform_hm_jit_release();
        if (platform_has_cap(PLAT_CAP_NO_TAGGED_ADDR) &&
            (a[0] == 55 /* PR_SET_TAGGED_ADDR_CTRL */ ||
             a[0] == 56 /* PR_GET_TAGGED_ADDR_CTRL */))
            return -EINVAL;
        if (a[0] == 22 /* PR_SET_SECCOMP */) {
            if (a[1] == 2 /* SECCOMP_MODE_FILTER */)
                return seccomp_emu_install_filter(0, (unsigned long)a[2]);
            if (a[1] == 1 /* SECCOMP_MODE_STRICT */)
                return seccomp_emu_set_strict();
            return -EINVAL;
        }
        if (a[0] == 21 /* PR_GET_SECCOMP */)
            return seccomp_emu_mode();
        if (a[0] == 38 /* PR_SET_NO_NEW_PRIVS */)
            return seccomp_emu_set_no_new_privs(a[1], a[2], a[3], a[4]);
        if (a[0] == 39 /* PR_GET_NO_NEW_PRIVS */)
            return seccomp_emu_no_new_privs();
        if (a[0] == 15 /* PR_SET_NAME */ && g_payload_config.proctab_fd >= 0) {
            extern void proctab_update_self_from_argv(const char *prctl_name);
            long rc = passthrough(number, a);
            if (rc == 0)
                proctab_update_self_from_argv((const char *)(uintptr_t)a[1]);
            return rc;
        }
        return passthrough(number, a);
    }
#ifdef __NR_seccomp
    case __NR_seccomp:
        if (a[0] == 1 /* SECCOMP_SET_MODE_FILTER */)
            return seccomp_emu_install_filter((unsigned long)a[1], (unsigned long)a[2]);
        if (a[0] == 0 /* SECCOMP_SET_MODE_STRICT */) {
            if (a[1] != 0 || a[2] != 0)
                return -EINVAL;
            return seccomp_emu_set_strict();
        }
        if (a[0] == 2 /* SECCOMP_GET_ACTION_AVAIL */) {
            if (a[1] != 0)
                return -EINVAL;
            return seccomp_emu_get_action_avail((unsigned long)a[2]);
        }
        if (a[0] == 3 /* SECCOMP_GET_NOTIF_SIZES */) {
            if (a[1] != 0)
                return -EINVAL;
            return seccomp_emu_get_notif_sizes((unsigned long)a[2]);
        }
        return -EINVAL;
#endif
    case __NR_clone:
        if (a[1] == 0 && !(a[0] & (0x00000100L /* CLONE_VM */ |
                                   0x00004000L /* CLONE_VFORK */ |
                                   0x00010000L /* CLONE_THREAD */))) {
            struct clone_prepare prep = clone_entry_prepare(0, 0, (unsigned long)a[0]);
            if (prep.transaction < 0 && prep.transaction > -4096)
                return prep.transaction;
            long rc = raw_syscall(__NR_clone, (long)prep.flags, 0, a[2], a[3], a[4], 0);
            unsigned long cregs[5] = { (unsigned long)rc, 0, (unsigned long)a[2],
                                       (unsigned long)a[3], (unsigned long)a[4] };
            clone_entry_finish((void *)prep.transaction, rc, cregs);
            return (long)cregs[0];
        }
        return passthrough(number, a);
    case __NR_rt_sigprocmask:
    case __NR_signalfd4:
        return passthrough(number, a);
    /* glibc falls back from both; the sandbox kills rseq with SIGSYS. */
    case __NR_rseq:
    case __NR_clone3:
        return -ENOSYS;
    /* R4: util-linux tries the new mount API first and falls back to
     * mount(2), which the bridge emulates, only on ENOSYS. */
    case __NR_fsopen: case __NR_fsconfig: case __NR_fsmount: case __NR_fspick:
    case __NR_open_tree: case __NR_move_mount: case __NR_mount_setattr:
        return mounts_enabled() ? -ENOSYS : passthrough(number, a);
    /* Stage 4: User-space Linux Namespace ABI -> parallel svbox isolation domain. */
    case __NR_unshare:
        if (!a[0]) {
            if (g_payload_config.isolate)
                return passthrough(number, a);
            if (g_payload_config.mode == CONFIG_MODE_COMPAT &&
                !mounts_enabled() && !g_payload_config.ns.active_mask)
                return platform_has_cap(PLAT_CAP_SANDBOX_BLOCKED_EXT) ? -ENOSYS : passthrough(number, a);
        }
        return ns_domain_unshare((unsigned long)a[0]);
    /* App sandboxes (HarmonyOS, Android, restricted Linux) refuse
     * AF_NETLINK/NETLINK_KOBJECT_UEVENT with EACCES/EPERM; fall back to an idle
     * AF_UNIX SOCK_DGRAM uniformly so uevent listeners block cleanly. */
    case __NR_socket:
        if (a[0] == 16 /* AF_NETLINK */ && a[2] == 0 /* NETLINK_ROUTE */ && ns_net_active())
            return ns_net_socket_rtnl(a[1]);
        if (a[0] == 16 /* AF_NETLINK */ && a[2] == 15 /* NETLINK_KOBJECT_UEVENT */) {
            long rc = passthrough(number, a);
            return platform_netlink_uevent_fallback(a, rc);
        }
        if (a[0] == 15 /* AF_KEY */ && g_payload_config.emulate_bpf) {
            long rc = passthrough(number, a);
            if (rc == -EACCES || rc == -EPERM || rc == -EAFNOSUPPORT)
                return raw_syscall(__NR_socket, 1 /* AF_UNIX */,
                                   2 /* SOCK_DGRAM */ | (a[1] & (02000000L | 04000L)),
                                   0, 0, 0, 0);
            return rc;
        }
        return passthrough(number, a);
    /* Per-thread robust futex list tracking (needed when host kernel denies
     * get_robust_list or omits robust-list storage, e.g. Steam IPC mutexes). */
    case __NR_set_robust_list:
        return svbox_set_robust_list((void *)a[0], (unsigned long)a[1]);
    case __NR_get_robust_list:
        return svbox_get_robust_list(a[0], (void **)a[1], (unsigned long *)a[2]);
    case __NR_futex: {
        long rc = passthrough(number, a);
        if (__atomic_load_n(&g_fwaitv_multi_active, __ATOMIC_ACQUIRE) > 0) {
            int op = (int)a[1] & 0x7f;
            if (op == 1 /* FUTEX_WAKE */ || op == 10 /* FUTEX_WAKE_BITSET */)
                svbox_fwaitv_notify_wake((uint64_t)(uintptr_t)a[0]);
        }
        return rc;
    }
    case __NR_futex_waitv:
        return svbox_emulate_futex_waitv(a[0], a[1], a[2], a[3], a[4]);
    /* Userspace System V IPC (semaphores + shared memory) for host kernels
     * where SysV IPC syscalls are blocked by seccomp/kernel policy. */
    case __NR_semget:
        return sysv_semget(a[0], a[1], a[2]);
    case __NR_semctl:
        return sysv_semctl(a[0], a[1], a[2], (unsigned long)a[3]);
    case __NR_semtimedop:
        return sysv_semtimedop(a[0], (const void *)a[1], (unsigned long)a[2], (const void *)a[3]);
    case __NR_semop:
        return sysv_semop(a[0], (const void *)a[1], (unsigned long)a[2]);
    case __NR_shmget:
        return sysv_shmget(a[0], (unsigned long)a[1], a[2]);
    case __NR_shmctl:
        return sysv_shmctl(a[0], a[1], (void *)a[2]);
    case __NR_shmat:
        return sysv_shmat(a[0], (const void *)a[1], a[2]);
    case __NR_shmdt:
        return sysv_shmdt((const void *)a[0]);
    case __NR_flock: {
        long rc = passthrough(number, a);
        /* HongMeng Kernel LSM denies flock(LOCK_SH/LOCK_UN) on procfs with -EACCES. */
        if (rc == -EACCES && ((a[1] & ~4L /* LOCK_NB */) == 1L /* LOCK_SH */ ||
                              (a[1] & ~4L) == 8L /* LOCK_UN */))
            return 0;
        return rc;
    }
    /* Host sandboxes kill these with SIGSYS: report ENOSYS when host sandbox
     * capability flag is active. */
    case __NR_close_range:
        if (platform_has_cap(PLAT_CAP_NO_NATIVE_CLOSE_RANGE))
            return -ENOSYS;
        if (!(a[2] & 4 /* CLOSE_RANGE_CLOEXEC */))
            vfs_vfd_close_range((unsigned)a[0], (unsigned)a[1]);
        return passthrough(number, a);
    case __NR_setns:
        if (g_payload_config.global_mount_table[0])
            return ns_domain_setns((int)a[0], (int)a[1]);
        return platform_has_cap(PLAT_CAP_SANDBOX_BLOCKED_EXT) ? -ENOSYS : passthrough(number, a);
    case __NR_mount: case __NR_umount2: case __NR_pivot_root: case __NR_chroot:
    case __NR_kcmp: case __NR_fchmodat2:
    case __NR_openat2: case __NR_open_by_handle_at:
    case __NR_io_uring_enter: case __NR_io_uring_register:
#ifdef __NR_bpf
    case __NR_bpf:
#endif
        return platform_has_cap(PLAT_CAP_SANDBOX_BLOCKED_EXT) ? -ENOSYS : passthrough(number, a);
    /* Privileged host-wide syscalls killed by app-sandbox seccomp: return EPERM. */
#ifdef __NR_settimeofday
    case __NR_settimeofday:
#endif
#ifdef __NR_clock_settime
    case __NR_clock_settime:
#endif
#ifdef __NR_adjtimex
    case __NR_adjtimex:
#endif
#ifdef __NR_clock_adjtime
    case __NR_clock_adjtime:
#endif
#ifdef __NR_sethostname
    case __NR_sethostname:
        return ns_domain_sethostname((const char *)a[0], a[1]);
#endif
#ifdef __NR_setdomainname
    case __NR_setdomainname:
        return ns_domain_setdomainname((const char *)a[0], a[1]);
#endif
#ifdef __NR_acct
    case __NR_acct:
#endif
#ifdef __NR_reboot
    case __NR_reboot: {
        if (__builtin_expect(g_payload_config.ksu_shm_path[0] != '\0', 0)) {
            int ksu_handled = 0;
            long krc = ksu_handle_reboot(a, &ksu_handled);
            if (ksu_handled)
                return krc;
        }
        return platform_has_cap(PLAT_CAP_DENY_PRIV_SYSCALLS) ? -EPERM : passthrough(number, a);
    }
#endif
#ifdef __NR_syslog
    case __NR_syslog:
#endif
        return platform_has_cap(PLAT_CAP_DENY_PRIV_SYSCALLS) ? -EPERM : passthrough(number, a);
    case __NR_write: {
        uint8_t nsk = vfs_vfd_ns_kind((int)a[0]);
        if (nsk >= VFD_NS_LSM_ACCESS)
            return vfs_lsm_write(nsk, (int)a[0], (const char *)a[1], (size_t)a[2]);
        if (nsk != VFD_NS_NONE)
            return ns_domain_proc_write(nsk, (const char *)a[1], (size_t)a[2]);
        long rc = passthrough(number, a);
        if (rc > 0)
            vfs_pty_write_post((int)a[0], (const void *)a[1], rc);
        return rc;
    }
    case __NR_close:
        vfs_vfd_close((int)a[0]);
        return passthrough(number, a);
    case __NR_dup:
    case __NR_dup3: {
        long rc = passthrough(number, a);
        if (rc >= 0)
            vfs_vfd_dup((int)a[0], (int)rc);
        return rc;
    }
    case __NR_fcntl: {
        long rc = passthrough(number, a);
        if (rc >= 0 && (a[1] == 0 /* F_DUPFD */ || a[1] == 1030 /* F_DUPFD_CLOEXEC */))
            vfs_vfd_dup((int)a[0], (int)rc);
        return rc;
    }
    case __NR_fstat: {
        long rc = passthrough(number, a);
        if (rc == -EACCES && a[1])
            rc = vfs_ptmx_fstat_fallback((int)a[0], (void *)a[1], 0);
        if (rc == 0 && a[1])
            vfs_vfd_fix_fstat((int)a[0], (void *)a[1]);
        return rc;
    }
    case __NR_ioctl: {
        extern uint8_t vfs_vfd_ksu_kind(int fd);
        uint8_t ksu_k = vfs_vfd_ksu_kind((int)a[0]);
        if (__builtin_expect(ksu_k != 0, 0))
            return ksu_handle_ioctl((int)a[0], ksu_k, (unsigned int)a[1], (unsigned long)a[2]);
        long rc = passthrough(number, a);
        /* Virtualized procfs memfds: host LSMs can return -EACCES on ioctl
         * (e.g. FIONREAD from Java FileInputStream.available); real procfs
         * files return -ENOTTY. */
        if (rc == -EACCES && vfs_vfd_is_procfs((int)a[0]))
            return -ENOTTY;
        /* Emulate TIOCGPTPEER when host kernel/LSM rejects it (e.g. restricted host
         * returns -ENOSYS/-EACCES) while host /dev/pts is mounted into the
         * container and TIOCGPTN succeeds on the PTY master fd. */
        if ((unsigned long)a[1] == 0x5441UL /* TIOCGPTPEER */ &&
            (rc == -EACCES || rc == -ENOSYS || rc == -ENOTTY ||
             rc == -EINVAL || rc == -EOPNOTSUPP) &&
            !g_payload_config.isolate) {
            int allow_pts = (!g_payload_config.root[0] || !strcmp(g_payload_config.root, "/"));
            for (int i = 0; !allow_pts && i < g_payload_config.bind_count; i++) {
                if (!strcmp(g_payload_config.binds[i].dst, "/dev/pts"))
                    allow_pts = 1;
            }
            if (allow_pts) {
                int ptn = -1;
                if (raw_syscall(__NR_ioctl, a[0], 0x80045430UL /* TIOCGPTN */,
                                (long)&ptn, 0, 0, 0) == 0 && ptn >= 0) {
                    char spath[32];
                    char digs[12];
                    int dn = 0;
                    unsigned uv = (unsigned)ptn;
                    do { digs[dn++] = (char)('0' + (uv % 10u)); uv /= 10u; } while (uv && dn < 12);
                    memcpy(spath, "/dev/pts/", 9);
                    size_t pos = 9;
                    while (dn > 0) spath[pos++] = digs[--dn];
                    spath[pos] = '\0';
                    return raw_syscall(__NR_openat, -100 /* AT_FDCWD */,
                                       (long)spath, a[2], 0, 0, 0);
                }
            }
        }
        /* Standard Linux sync_file & dma_buf implicit-sync ioctls: on kernels
         * without native sync_file/dmabuf support (or host LSM returning
         * -EACCES on memfd-backed user-space fences & DMA-BUF tokens), provide
         * ABI-compatible fallback so Mesa/Vulkan/Chromium work seamlessly. */
        if ((rc == -ENOTTY || rc == -EACCES || rc == -EPERM ||
             rc == -EINVAL || rc == -EOPNOTSUPP) && a[2] != 0) {
            unsigned long req = (unsigned long)a[1];
            int fd = (int)a[0];
            if (req == 0x40086200UL /* DMA_BUF_IOCTL_SYNC */)
                return 0;
            struct sv_pollfd { int fd; short events; short revents; };
            struct sv_timespec { long tv_sec; long tv_nsec; };
            enum {
                SV_POLLIN = 0x0001,
                SV_CLOCK_MONOTONIC = 1,
                SV_F_DUPFD_CLOEXEC = 1030,
                SV_EFD_NONBLOCK = 04000,
                SV_EFD_CLOEXEC = 02000000
            };
            if (req == 0xc0383e04UL /* SYNC_IOC_FILE_INFO */) {
                struct {
                    char name[32];
                    int32_t status;
                    uint32_t flags;
                    uint32_t num_fences;
                    uint32_t pad;
                    uint64_t sync_fence_info;
                } *info = (void *)a[2];
                struct sv_pollfd pfd = { fd, SV_POLLIN, 0 };
                struct sv_timespec zero_ts = { 0, 0 };
                long prc = raw_syscall(__NR_ppoll, (long)&pfd, 1, (long)&zero_ts, 0, 0, 0);
                int signaled = (prc > 0 && (pfd.revents & SV_POLLIN)) ? 1 : 0;
                memset(info->name, 0, sizeof(info->name));
                memcpy(info->name, "svbox_fence", 12);
                info->status = signaled;
                info->flags = 0;
                if (info->num_fences > 0 && info->sync_fence_info != 0) {
                    struct {
                        char obj_name[32];
                        char driver_name[32];
                        int32_t status;
                        uint32_t flags;
                        uint64_t timestamp_ns;
                    } *f = (void *)(uintptr_t)info->sync_fence_info;
                    memset(f, 0, sizeof(*f));
                    memcpy(f->obj_name, "svbox_vk", 9);
                    memcpy(f->driver_name, "svbox", 6);
                    f->status = signaled;
                    if (signaled) {
                        struct sv_timespec ts = { 0, 0 };
                        raw_syscall(__NR_clock_gettime, SV_CLOCK_MONOTONIC, (long)&ts, 0, 0, 0, 0);
                        f->timestamp_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
                    }
                }
                info->num_fences = 1;
                return 0;
            }
            if (req == 0xc0303e03UL /* SYNC_IOC_MERGE */) {
                struct {
                    char name[32];
                    int32_t fd2;
                    int32_t fence;
                    uint32_t flags;
                    uint32_t pad;
                } *m = (void *)a[2];
                int chosen = fd;
                if (m->fd2 >= 0) {
                    struct sv_pollfd p1 = { fd, SV_POLLIN, 0 };
                    struct sv_pollfd p2 = { m->fd2, SV_POLLIN, 0 };
                    struct sv_timespec zero_ts = { 0, 0 };
                    int s1 = (raw_syscall(__NR_ppoll, (long)&p1, 1, (long)&zero_ts, 0, 0, 0) > 0 && (p1.revents & SV_POLLIN));
                    int s2 = (raw_syscall(__NR_ppoll, (long)&p2, 1, (long)&zero_ts, 0, 0, 0) > 0 && (p2.revents & SV_POLLIN));
                    if (!s2 || (s1 && !s2))
                        chosen = m->fd2;
                }
                long dfd = raw_syscall(__NR_fcntl, chosen, SV_F_DUPFD_CLOEXEC, 0, 0, 0, 0);
                if (dfd < 0)
                    return dfd;
                m->fence = (int32_t)dfd;
                return 0;
            }
            if (req == 0xc0086202UL /* DMA_BUF_IOCTL_EXPORT_SYNC_FILE */) {
                struct { uint32_t flags; int32_t sync_fd; } *exp = (void *)a[2];
                long efd = raw_syscall(__NR_eventfd2, 1, SV_EFD_CLOEXEC | SV_EFD_NONBLOCK, 0, 0, 0, 0);
                if (efd < 0)
                    return efd;
                exp->sync_fd = (int32_t)efd;
                return 0;
            }
            if (req == 0x40086203UL /* DMA_BUF_IOCTL_IMPORT_SYNC_FILE */) {
                struct { uint32_t flags; int32_t sync_fd; } *imp = (void *)a[2];
                if (imp->sync_fd >= 0) {
                    struct sv_pollfd pfd = { imp->sync_fd, SV_POLLIN, 0 };
                    struct sv_timespec ts = { 3, 0 };
                    (void)raw_syscall(__NR_ppoll, (long)&pfd, 1, (long)&ts, 0, 0, 0);
                }
                return 0;
            }
        }
        return vfs_pty_ioctl_post((int)a[0], (unsigned long)a[1], a[2], rc);
    }
#ifdef __NR_kill
    case __NR_kill:
        if (g_payload_config.enforce_dac) {
            long drc = dac_check_signal_perm(a[0], 0);
            if (drc < 0) return drc;
        }
        return passthrough(number, a);
#endif
#ifdef __NR_tgkill
    case __NR_tgkill:
        if (g_payload_config.enforce_dac) {
            long drc = dac_check_signal_perm(a[0], 0);
            if (drc < 0) return drc;
        }
        return passthrough(number, a);
#endif
#ifdef __NR_tkill
    case __NR_tkill:
        if (g_payload_config.enforce_dac && !dac_tid_is_self_tg(a[0])) {
            long drc = dac_check_signal_perm(a[0], 0);
            if (drc < 0) return drc;
        }
        return passthrough(number, a);
#endif
#ifdef __NR_ptrace
    case __NR_ptrace:
        if (g_payload_config.enforce_dac) {
            /* Anti-escape: all container processes (including container root)
             * share the host UID with the svbox host app and sibling VMs.
             * Never let native ptrace reach the host kernel; only return a
             * harmless virtual no-op for self PTRACE_TRACEME anti-debug checks. */
            if (a[0] == 0 /* PTRACE_TRACEME */ && a[1] == 0)
                return 0;
            return -EPERM;
        }
        return passthrough(number, a);
#endif
#ifdef __NR_process_vm_readv
    case __NR_process_vm_readv:
#endif
#ifdef __NR_process_vm_writev
    case __NR_process_vm_writev:
#endif
        if (g_payload_config.enforce_dac)
            return -EPERM;
        return passthrough(number, a);
#ifdef __NR_pidfd_getfd
    case __NR_pidfd_getfd:
        if (g_payload_config.enforce_dac)
            return -EPERM;
        return passthrough(number, a);
#endif
#ifdef __NR_pidfd_open
    case __NR_pidfd_open:
        if (g_payload_config.enforce_dac) {
            long drc = dac_check_signal_perm(a[0], 0);
            if (drc < 0) return drc;
        }
        return passthrough(number, a);
#endif
#ifdef __NR_fgetxattr
    case __NR_fgetxattr:
        if (g_payload_config.mode == CONFIG_MODE_CONTAINER && a[1] &&
            !strcmp((const char *)a[1], "security.selinux")) {
            if (g_payload_config.selinux_default_ctx[0]) {
                size_t need = strlen(g_payload_config.selinux_default_ctx) + 1;
                size_t cap = (size_t)a[3];
                if (cap == 0)
                    return (long)need;
                if (cap < need)
                    return -ERANGE;
                if (!a[2])
                    return -EFAULT;
                memcpy((void *)a[2], g_payload_config.selinux_default_ctx, need);
                return (long)need;
            }
            return -ENODATA;
        }
        return passthrough(number, a);
#endif
#ifdef __NR_fsetxattr
    case __NR_fsetxattr: {
        long rc = passthrough(number, a);
        if ((rc == -EACCES || rc == -EPERM || rc == -EOPNOTSUPP) &&
            g_payload_config.mode == CONFIG_MODE_CONTAINER && a[1] &&
            !strncmp((const char *)a[1], "security.", 9))
            return 0;
        return rc;
    }
#endif
    default:
        return passthrough(number, a);
    }
}
