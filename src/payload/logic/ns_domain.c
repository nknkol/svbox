/* SPDX-License-Identifier: MIT */
/* Stage 4: User-space Linux Namespace ABI -> parallel svbox isolation domains. */
#define PAYLOAD_BUILD 1
#include <asm/unistd.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "config.h"
#include "container_state.h"
#include "fake_ids.h"
#include "hook_runtime.h"
#include "ns_domain.h"
#include "payload_util.h"
#include "platform.h"
#include "vfs_bridge.h"

extern long raw_syscall(long number, long a1, long a2, long a3, long a4, long a5, long a6);
extern void vfs_dentry_invalidate(void);

#define AT_FDCWD_   (-100)
#define O_CLOEXEC_  02000000

int g_ns_pid_active = 0;
static int g_pivot_old_root_pending = 0;
static uint32_t g_ns_domain_seq = 0;

/* ---- Stage 4B: Per-PID-namespace shared table (CONFIG_PIDNS_FD = 905) ---- */
#define PIDNS_MAX_SLOTS 256u
struct pidns_slot {
    int32_t real_pid;
    int32_t vpid;
    int32_t real_ppid;
    int32_t vppid;
};
struct pidns_table {
    uint32_t lock;
    int32_t  next_vpid;
    int32_t  init_real_pid;
    uint32_t _pad[5];
    struct pidns_slot slots[PIDNS_MAX_SLOTS];
};
_Static_assert(sizeof(struct pidns_table) <= CONFIG_PIDNS_BYTES, "pidns_table fits 8 KiB");

static struct pidns_table *g_pidns_tbl = NULL;
static int g_pidns_state = 0; /* 0=unmapped, 2=mapped, 3=failed */

static void pidns_lock(struct pidns_table *t)
{
    for (unsigned long spins = 0;; spins++) {
        uint32_t zero = 0;
        if (__atomic_compare_exchange_n(&t->lock, &zero, 1u, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return;
        if (spins > 200000) {
            __atomic_store_n(&t->lock, 1u, __ATOMIC_SEQ_CST);
            return;
        }
        raw_syscall(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
    }
}

static void pidns_unlock(struct pidns_table *t)
{
    __atomic_store_n(&t->lock, 0u, __ATOMIC_RELEASE);
}

static struct pidns_table *pidns_map(void)
{
    int st = __atomic_load_n(&g_pidns_state, __ATOMIC_ACQUIRE);
    if (st == 2)
        return __atomic_load_n(&g_pidns_tbl, __ATOMIC_ACQUIRE);
    if (st == 3 || g_payload_config.ns.pidns_fd < 0)
        return NULL;
    long p = svbox_internal_mmap(CONFIG_PIDNS_BYTES, SV_PROT_READ | SV_PROT_WRITE,
                                 SV_MAP_SHARED, g_payload_config.ns.pidns_fd, 0);
    if (p < 0 && p > -4096) {
        __atomic_store_n(&g_pidns_state, 3, __ATOMIC_RELEASE);
        return NULL;
    }
    struct pidns_table *cand = (struct pidns_table *)(uintptr_t)p;
    struct pidns_table *expected = NULL;
    if (!__atomic_compare_exchange_n(&g_pidns_tbl, &expected, cand, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        svbox_internal_munmap(cand, CONFIG_PIDNS_BYTES);
        cand = expected;
    } else {
        hook_note_internal((uintptr_t)cand, CONFIG_PIDNS_BYTES);
    }
    __atomic_store_n(&g_pidns_state, 2, __ATOMIC_RELEASE);
    return cand;
}

static int pidns_enter_new(void)
{
    long mfd = raw_syscall(__NR_memfd_create, (long)"svbox-pidns", 0, 0, 0, 0, 0);
    if (mfd < 0)
        return (int)mfd;
    if (raw_syscall(__NR_ftruncate, mfd, CONFIG_PIDNS_BYTES, 0, 0, 0, 0) < 0) {
        raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
        return -ENOMEM;
    }
    long mapped = svbox_internal_mmap(CONFIG_PIDNS_BYTES, SV_PROT_READ | SV_PROT_WRITE,
                                      SV_MAP_SHARED, (int)mfd, 0);
    if (mapped < 0 && mapped > -4096) {
        raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
        return (int)mapped;
    }
    int old_fd = g_payload_config.ns.pidns_fd;
    int new_fd = -1;
    if (old_fd >= 0) {
        if (raw_syscall(__NR_dup3, mfd, old_fd, 0, 0, 0, 0) < 0) {
            svbox_internal_munmap((void *)(uintptr_t)mapped, CONFIG_PIDNS_BYTES);
            raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
            return -EIO;
        }
        raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
        new_fd = old_fd;
    } else {
        long hi = raw_syscall(__NR_fcntl, mfd, 0 /* F_DUPFD */, CONFIG_PIDNS_FD, 0, 0, 0);
        raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
        if (hi < 0) {
            svbox_internal_munmap((void *)(uintptr_t)mapped, CONFIG_PIDNS_BYTES);
            return (int)hi;
        }
        new_fd = (int)hi;
    }
    struct pidns_table *t = (struct pidns_table *)(uintptr_t)mapped;
    memset(t, 0, sizeof(*t));
    int32_t my_pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    int32_t my_ppid = (int32_t)raw_syscall(__NR_getppid, 0, 0, 0, 0, 0, 0);
    t->next_vpid = 2;
    t->init_real_pid = my_pid;
    t->slots[0].real_pid = my_pid;
    t->slots[0].vpid = 1;
    t->slots[0].real_ppid = my_ppid;
    t->slots[0].vppid = 0;

    hook_note_internal((uintptr_t)t, CONFIG_PIDNS_BYTES);
    struct pidns_table *prev = __atomic_exchange_n(&g_pidns_tbl, t, __ATOMIC_ACQ_REL);
    __atomic_store_n(&g_pidns_state, 2, __ATOMIC_RELEASE);
    if (prev) {
        hook_unnote_internal((uintptr_t)prev, CONFIG_PIDNS_BYTES);
        svbox_internal_munmap(prev, CONFIG_PIDNS_BYTES);
    }
    g_payload_config.ns.pidns_fd = new_fd;
    g_payload_config.ns.pid_active = 1;
    g_payload_config.ns.pid_pending = 0;
    g_payload_config.ns.active_mask |= (uint32_t)SV_CLONE_NEWPID;
    __atomic_store_n(&g_ns_pid_active, 1, __ATOMIC_RELEASE);
    return 0;
}

static int32_t pidns_register(int32_t real_pid, int32_t real_ppid)
{
    struct pidns_table *t = pidns_map();
    if (!t || real_pid <= 0)
        return 0;
    pidns_lock(t);
    int free_idx = -1;
    int32_t parent_vpid = 0;
    for (uint32_t i = 0; i < PIDNS_MAX_SLOTS; i++) {
        int32_t rp = t->slots[i].real_pid;
        if (rp == real_pid) {
            int32_t vp = t->slots[i].vpid;
            pidns_unlock(t);
            return vp;
        }
        if (rp == real_ppid && real_ppid > 0)
            parent_vpid = t->slots[i].vpid;
        if (rp == 0 && free_idx < 0)
            free_idx = (int)i;
    }
    if (free_idx < 0) {
        for (uint32_t i = 1; i < PIDNS_MAX_SLOTS; i++) {
            int32_t rp = t->slots[i].real_pid;
            if (rp > 0 && raw_syscall(__NR_kill, rp, 0, 0, 0, 0, 0) == -ESRCH) {
                t->slots[i].real_pid = 0;
                t->slots[i].vpid = 0;
                if (free_idx < 0) free_idx = (int)i;
            }
        }
    }
    int32_t vpid = 0;
    if (free_idx >= 0) {
        vpid = t->next_vpid++;
        if (vpid <= 1) { vpid = 2; t->next_vpid = 3; }
        t->slots[free_idx].real_pid = real_pid;
        t->slots[free_idx].vpid = vpid;
        t->slots[free_idx].real_ppid = real_ppid;
        t->slots[free_idx].vppid = parent_vpid;
    }
    pidns_unlock(t);
    return vpid;
}

int32_t ns_pid_real_to_vpid(int32_t real_pid)
{
    struct pidns_table *t = pidns_map();
    if (!t || real_pid <= 0)
        return 0;
    for (uint32_t i = 0; i < PIDNS_MAX_SLOTS; i++) {
        if (__atomic_load_n(&t->slots[i].real_pid, __ATOMIC_ACQUIRE) == real_pid)
            return __atomic_load_n(&t->slots[i].vpid, __ATOMIC_RELAXED);
    }
    return 0;
}

static void pidns_release(int32_t real_pid)
{
    struct pidns_table *t = pidns_map();
    if (!t || real_pid <= 0)
        return;
    pidns_lock(t);
    for (uint32_t i = 1; i < PIDNS_MAX_SLOTS; i++) {
        if (t->slots[i].real_pid == real_pid) {
            t->slots[i].vpid = 0;
            t->slots[i].real_ppid = 0;
            t->slots[i].vppid = 0;
            __atomic_store_n(&t->slots[i].real_pid, 0, __ATOMIC_RELEASE);
            break;
        }
    }
    pidns_unlock(t);
}

int32_t ns_pid_vpid_to_real(int32_t vpid)
{
    struct pidns_table *t = pidns_map();
    if (!t || vpid <= 0)
        return 0;
    for (uint32_t i = 0; i < PIDNS_MAX_SLOTS; i++) {
        if (__atomic_load_n(&t->slots[i].vpid, __ATOMIC_ACQUIRE) == vpid)
            return __atomic_load_n(&t->slots[i].real_pid, __ATOMIC_RELAXED);
    }
    return 0;
}

static int32_t pidns_self_vppid(int32_t real_pid)
{
    struct pidns_table *t = pidns_map();
    if (!t || real_pid <= 0)
        return 0;
    for (uint32_t i = 0; i < PIDNS_MAX_SLOTS; i++) {
        if (__atomic_load_n(&t->slots[i].real_pid, __ATOMIC_ACQUIRE) == real_pid)
            return __atomic_load_n(&t->slots[i].vppid, __ATOMIC_RELAXED);
    }
    return 0;
}

static uint32_t alloc_domain_id(void)
{
    uint64_t t = 0;
#ifdef __aarch64__
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(t));
#endif
    uint32_t pid = (uint32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    uint32_t seq = __atomic_add_fetch(&g_ns_domain_seq, 1u, __ATOMIC_RELAXED);
    uint32_t id = (pid ^ (uint32_t)t ^ (seq * 0x9e3779b1u)) & 0x7fffffffu;
    return id ? id : 1u;
}

static size_t append_u64_dec(char *buf, size_t cap, size_t pos, uint64_t v)
{
    char tmp[24];
    int n = 0;
    do { tmp[n++] = (char)('0' + (v % 10u)); v /= 10u; } while (v);
    while (n > 0 && pos + 1 < cap)
        buf[pos++] = tmp[--n];
    buf[pos] = '\0';
    return pos;
}

static size_t append_hex32(char *buf, size_t cap, size_t pos, uint32_t v)
{
    static const char hex[] = "0123456789abcdef";
    for (int sh = 28; sh >= 0 && pos + 1 < cap; sh -= 4)
        buf[pos++] = hex[(v >> sh) & 0xfu];
    buf[pos] = '\0';
    return pos;
}

static size_t append_str(char *buf, size_t cap, size_t pos, const char *s)
{
    while (*s && pos + 1 < cap)
        buf[pos++] = *s++;
    buf[pos] = '\0';
    return pos;
}

void ns_domain_init(void)
{
    g_ns_pid_active = g_payload_config.ns.pid_active ? 1 : 0;
}

int ns_pid_active(void)
{
    return __atomic_load_n(&g_ns_pid_active, __ATOMIC_ACQUIRE) != 0;
}

int ns_net_active(void)
{
    return g_payload_config.ns.net_active != 0;
}

int ns_domain_uts_active(void)
{
    return g_payload_config.ns.uts_active != 0;
}

static void init_uts_strings(void)
{
    struct svbox_ns_state *ns = &g_payload_config.ns;
    if (ns->uts_active)
        return;
    if (g_payload_config.hostname[0]) {
        strncpy(ns->uts_hostname, g_payload_config.hostname, 64);
        ns->uts_hostname[64] = '\0';
    } else {
        char u[6][65];
        memset(u, 0, sizeof(u));
        if (raw_syscall(__NR_uname, (long)u, 0, 0, 0, 0, 0) == 0) {
            memcpy(ns->uts_hostname, u[1], 64);
            ns->uts_hostname[64] = '\0';
            memcpy(ns->uts_domainname, u[5], 64);
            ns->uts_domainname[64] = '\0';
        }
    }
    if (!ns->uts_domainname[0])
        strcpy(ns->uts_domainname, "(none)");
    ns->uts_active = 1;
}

static void enter_ipc_domain(void)
{
    struct svbox_ns_state *ns = &g_payload_config.ns;
    uint32_t did = alloc_domain_id();
    ns->domain_id = did;
    ns->ipc_active = 1;
    /* Generate a unique abstract_ns prefix (<= 23 chars) so abstract AF_UNIX
     * sockets are isolated from parent and sibling domains. */
    char tag[24];
    size_t pos = 0;
    pos = append_str(tag, sizeof(tag), pos, "ns");
    pos = append_hex32(tag, sizeof(tag), pos, did);
    memcpy(g_payload_config.abstract_ns, tag, pos + 1);
}

static void ensure_ns_mount_scratch(void)
{
    payload_config_t *cfg = &g_payload_config;
    if (cfg->mount_scratch[0] || cfg->isolate || cfg->guard >= GUARD_FILES)
        return;
    const char *base = cfg->glue_dir[0] ? cfg->glue_dir : "/tmp";
    char path[CONFIG_MAX_PATH];
    size_t pos = 0;
    pos = append_str(path, sizeof(path), pos, base);
    pos = append_str(path, sizeof(path), pos, "/svbox-ns-");
    pos = append_u64_dec(path, sizeof(path), pos,
                         (uint64_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0));
    long rc = raw_syscall(__NR_mkdirat, AT_FDCWD_, (long)path, 0700, 0, 0, 0);
    if (rc == 0 || rc == -EEXIST) {
        memcpy(cfg->mount_scratch, path, pos + 1);
    }
}

static long apply_ns_flags(unsigned long ns_flags, int from_unshare, int parent_cow_prepared)
{
    struct svbox_ns_state *ns = &g_payload_config.ns;

    if (ns_flags & SV_CLONE_NEWUSER) {
        ns->active_mask |= (uint32_t)SV_CLONE_NEWUSER;
        ns->user_uid_map_cnt = 0;
        ns->user_gid_map_cnt = 0;
        ns->setgroups_deny = 0;
        ns->user_caps_granted = 1;
        ns->cap_bnd_set = 0;
        ns->cap_bnd_mask = 0;
        if (!ns->domain_id)
            ns->domain_id = alloc_domain_id();
        fake_ids_grant_userns_caps();
    }

    if (ns_flags & SV_CLONE_NEWNS) {
        long rc = from_unshare ? mounts_cow_unshare() : mounts_cow_enter_child(parent_cow_prepared);
        if (rc < 0)
            return rc;
        ensure_ns_mount_scratch();
        ns->active_mask |= (uint32_t)SV_CLONE_NEWNS;
        if (!ns->domain_id)
            ns->domain_id = alloc_domain_id();
        vfs_dentry_invalidate();
    }

    if (ns_flags & SV_CLONE_NEWUTS) {
        init_uts_strings();
        ns->active_mask |= (uint32_t)SV_CLONE_NEWUTS;
        if (!ns->domain_id)
            ns->domain_id = alloc_domain_id();
    }

    if (ns_flags & SV_CLONE_NEWIPC) {
        enter_ipc_domain();
        ns->active_mask |= (uint32_t)SV_CLONE_NEWIPC;
    }

    if (ns_flags & SV_CLONE_NEWNET) {
        ns->net_active = 1;
        ns->active_mask |= (uint32_t)SV_CLONE_NEWNET;
        if (!ns->domain_id)
            ns->domain_id = alloc_domain_id();
    }

    if (ns_flags & SV_CLONE_NEWPID) {
        ns->active_mask |= (uint32_t)SV_CLONE_NEWPID;
        if (from_unshare)
            ns->pid_pending = 1;
        if (!ns->domain_id)
            ns->domain_id = alloc_domain_id();
    }

    if (ns_flags & (SV_CLONE_NEWCGROUP | SV_CLONE_NEWTIME)) {
        ns->active_mask |= (uint32_t)(ns_flags & (SV_CLONE_NEWCGROUP | SV_CLONE_NEWTIME));
        if (!ns->domain_id)
            ns->domain_id = alloc_domain_id();
    }

    return 0;
}

long ns_domain_unshare(unsigned long flags)
{
    const unsigned long non_ns_ok = SV_CLONE_FS | SV_CLONE_FILES | SV_CLONE_SYSVSEM;
    const unsigned long all_ok = SV_CLONE_NEW_MASK | non_ns_ok;
    if (flags & ~all_ok)
        return -EINVAL;
    if (!flags)
        return 0;

    unsigned long ns_flags = flags & SV_CLONE_NEW_MASK;
    unsigned long kern_flags = flags & non_ns_ok;

    if (kern_flags && !platform_has_cap(PLAT_CAP_SANDBOX_BLOCKED_EXT)) {
        long rc = raw_syscall(__NR_unshare, (long)kern_flags, 0, 0, 0, 0, 0);
        if (rc < 0 && rc != -ENOSYS && rc != -EPERM)
            return rc;
    }

    if (ns_flags)
        return apply_ns_flags(ns_flags, 1, 0);
    return 0;
}

int ns_domain_prepare_parent(unsigned long ns_flags)
{
    if (ns_flags & SV_CLONE_NEWNS)
        return mounts_cow_prepare_parent();
    return 0;
}

void ns_domain_abort_parent(unsigned long ns_flags, int prepared)
{
    if ((ns_flags & SV_CLONE_NEWNS) && prepared)
        mounts_cow_abort_parent();
}

void ns_domain_enter_child(unsigned long ns_flags, int is_fork)
{
    /* is_fork bit 1 (value 2) signals parent already incremented cow_watchers. */
    int cow_prepped = (is_fork & 2) != 0;
    int enter_new_pid = ((ns_flags & SV_CLONE_NEWPID) != 0) ||
                        (g_payload_config.ns.pid_pending != 0);
    if (ns_flags)
        apply_ns_flags(ns_flags & ~SV_CLONE_NEWPID, 0, cow_prepped);
    if (enter_new_pid) {
        pidns_enter_new();
    } else if (g_payload_config.ns.pid_active) {
        int32_t rp = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
        int32_t rpp = (int32_t)raw_syscall(__NR_getppid, 0, 0, 0, 0, 0, 0);
        pidns_register(rp, rpp);
    }
}

long ns_pid_clone_parent(unsigned long flags, long real_child_pid)
{
    if (!ns_pid_active() || real_child_pid <= 0)
        return 0;
    /* Register both child processes and child threads in the PID namespace table
     * so pthread_create's CLONE_PARENT_SETTID/CLONE_CHILD_SETTID, clone() return
     * value, and gettid() all report the exact same virtual TID. */
    int32_t my_real = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    int32_t vp = pidns_register((int32_t)real_child_pid, my_real);
    return vp > 0 ? (long)vp : 0;
}

long ns_pid_clone_child_tid(void)
{
    if (!ns_pid_active())
        return 0;
    int32_t rp = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    int32_t rt = (int32_t)raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    int32_t vt = ns_pid_real_to_vpid(rt);
    if (!vt)
        vt = pidns_register(rt, rp);
    return vt > 0 ? (long)vt : 0;
}

long ns_pid_syscall(long nr, long a[6], long *result)
{
    if (!ns_pid_active())
        return 0;
    switch (nr) {
    case __NR_getpid: {
        int32_t rp = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
        int32_t vp = ns_pid_real_to_vpid(rp);
        if (!vp) vp = pidns_register(rp, (int32_t)raw_syscall(__NR_getppid, 0, 0, 0, 0, 0, 0));
        *result = vp > 0 ? (long)vp : (long)rp;
        return 1;
    }
    case __NR_getppid: {
        int32_t rp = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
        *result = (long)pidns_self_vppid(rp);
        return 1;
    }
    case __NR_gettid: {
        int32_t rp = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
        int32_t rt = (int32_t)raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
        if (rt == rp) {
            int32_t vp = ns_pid_real_to_vpid(rp);
            *result = vp > 0 ? (long)vp : (long)rt;
            return 1;
        }
        int32_t vt = ns_pid_real_to_vpid(rt);
        if (!vt) vt = pidns_register(rt, rp);
        *result = vt > 0 ? (long)vt : (long)rt;
        return 1;
    }
    case __NR_wait4: {
        long wpid = a[0];
        if (wpid > 0) {
            int32_t rp = ns_pid_vpid_to_real((int32_t)wpid);
            if (!rp) { *result = -ECHILD; return 1; }
            wpid = (long)rp;
        }
        long rc = raw_syscall(__NR_wait4, wpid, a[1], a[2], a[3], 0, 0);
        if (rc > 0) {
            int32_t reaped = (int32_t)rc;
            int32_t vp = ns_pid_real_to_vpid(reaped);
            if (vp > 0) rc = (long)vp;
            int wstatus = 0;
            if (a[1]) memcpy(&wstatus, (const void *)a[1], sizeof(wstatus));
            int stopped = ((wstatus & 0xff) == 0x7f) || (wstatus == 0xffff);
            if (!stopped && !(a[2] & 0x01000000L /* WNOWAIT */))
                pidns_release(reaped);
        }
        *result = rc;
        return 1;
    }
    case __NR_waitid: {
        long idtype = a[0], id = a[1];
        if (idtype == 1 /* P_PID */ && id > 0) {
            int32_t rp = ns_pid_vpid_to_real((int32_t)id);
            if (!rp) { *result = -ECHILD; return 1; }
            id = (long)rp;
        }
        long rc = raw_syscall(__NR_waitid, idtype, id, a[2], a[3], a[4], 0);
        if (rc == 0 && a[2]) {
            /* siginfo_t: si_pid at offset 16 on AArch64 Linux */
            int32_t si_pid = 0;
            memcpy(&si_pid, (const char *)a[2] + 16, 4);
            if (si_pid > 0) {
                int32_t vp = ns_pid_real_to_vpid(si_pid);
                if (vp > 0)
                    memcpy((char *)a[2] + 16, &vp, 4);
            }
        }
        *result = rc;
        return 1;
    }
    case __NR_kill: {
        long kpid = a[0];
        if (kpid > 0) {
            int32_t rp = ns_pid_vpid_to_real((int32_t)kpid);
            if (!rp) { *result = -ESRCH; return 1; }
            *result = raw_syscall(__NR_kill, (long)rp, a[1], 0, 0, 0, 0);
            return 1;
        }
        if (kpid == -1) {
            /* Never broadcast kill(-1) outside our PID namespace! */
            struct pidns_table *t = pidns_map();
            int32_t my_rp = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
            int sent = 0;
            if (t) {
                for (uint32_t i = 0; i < PIDNS_MAX_SLOTS; i++) {
                    int32_t rp = __atomic_load_n(&t->slots[i].real_pid, __ATOMIC_ACQUIRE);
                    int32_t vp = __atomic_load_n(&t->slots[i].vpid, __ATOMIC_RELAXED);
                    if (rp > 0 && rp != my_rp && vp != 1) {
                        if (raw_syscall(__NR_kill, (long)rp, a[1], 0, 0, 0, 0) == 0)
                            sent = 1;
                    }
                }
            }
            *result = sent ? 0 : -ESRCH;
            return 1;
        }
        *result = raw_syscall(__NR_kill, kpid, a[1], 0, 0, 0, 0);
        return 1;
    }
    case __NR_tgkill: {
        int32_t rtg = (a[0] > 0) ? ns_pid_vpid_to_real((int32_t)a[0]) : 0;
        int32_t rtid = (a[1] > 0) ? ns_pid_vpid_to_real((int32_t)a[1]) : 0;
        if (!rtg || !rtid) { *result = -ESRCH; return 1; }
        *result = raw_syscall(__NR_tgkill, (long)rtg, (long)rtid, a[2], 0, 0, 0);
        return 1;
    }
    case __NR_tkill: {
        int32_t rtid = (a[0] > 0) ? ns_pid_vpid_to_real((int32_t)a[0]) : 0;
        if (!rtid) { *result = -ESRCH; return 1; }
        *result = raw_syscall(__NR_tkill, (long)rtid, a[1], 0, 0, 0, 0);
        return 1;
    }
    case __NR_getpgid:
    case __NR_getsid: {
        long pid = a[0];
        if (pid > 0) {
            int32_t rp = ns_pid_vpid_to_real((int32_t)pid);
            if (!rp) { *result = -ESRCH; return 1; }
            pid = (long)rp;
        }
        long rc = raw_syscall(nr, pid, 0, 0, 0, 0, 0);
        if (rc > 0) {
            int32_t vp = ns_pid_real_to_vpid((int32_t)rc);
            if (vp > 0) rc = (long)vp;
        }
        *result = rc;
        return 1;
    }
    case __NR_setpgid: {
        long pid = a[0], pgid = a[1];
        if (pid > 0) {
            int32_t rp = ns_pid_vpid_to_real((int32_t)pid);
            if (!rp) { *result = -ESRCH; return 1; }
            pid = (long)rp;
        }
        if (pgid > 0) {
            int32_t rp = ns_pid_vpid_to_real((int32_t)pgid);
            if (!rp) { *result = -EPERM; return 1; }
            pgid = (long)rp;
        }
        *result = raw_syscall(__NR_setpgid, pid, pgid, 0, 0, 0, 0);
        return 1;
    }
    case __NR_set_tid_address: {
        long rt = raw_syscall(__NR_set_tid_address, a[0], 0, 0, 0, 0, 0);
        if (rt <= 0) {
            *result = rt;
            return 1;
        }
        int32_t vp = ns_pid_real_to_vpid((int32_t)rt);
        if (!vp)
            vp = pidns_register((int32_t)rt, (int32_t)raw_syscall(__NR_getppid, 0, 0, 0, 0, 0, 0));
        *result = vp > 0 ? (long)vp : rt;
        return 1;
    }
    case __NR_sched_getaffinity:
    case __NR_sched_setaffinity:
    case __NR_sched_getparam:
    case __NR_sched_setparam:
    case __NR_sched_getscheduler:
    case __NR_sched_setscheduler:
#ifdef __NR_sched_getattr
    case __NR_sched_getattr:
#endif
#ifdef __NR_sched_setattr
    case __NR_sched_setattr:
#endif
    case __NR_prlimit64: {
        if (a[0] > 0) {
            int32_t rp = ns_pid_vpid_to_real((int32_t)a[0]);
            if (!rp) { *result = -ESRCH; return 1; }
            a[0] = (long)rp;
        }
        return 0; /* let dispatch.c run the actual syscall with translated real PID */
    }
    case __NR_getpriority:
    case __NR_setpriority: {
        if (a[0] == 0 /* PRIO_PROCESS */ && a[1] > 0) {
            int32_t rp = ns_pid_vpid_to_real((int32_t)a[1]);
            if (!rp) { *result = -ESRCH; return 1; }
            a[1] = (long)rp;
        }
        return 0;
    }
    default:
        return 0;
    }
}

/* ---- Stage 4B: CLONE_NEWNET loopback-only isolation ---- */
long ns_net_check_sockaddr(long number, uint16_t family, const void *addr, unsigned int len)
{
    if (!ns_net_active() || !addr)
        return 0;
    if (family == 2 /* AF_INET */ && len >= 8) {
        const unsigned char *ip4 = (const unsigned char *)addr + 4;
        int is_lo = (ip4[0] == 127);
        int is_any = (ip4[0] == 0 && ip4[1] == 0 && ip4[2] == 0 && ip4[3] == 0);
        if (is_lo || (number == __NR_bind && is_any))
            return 0;
        return (number == __NR_bind) ? -EADDRNOTAVAIL : -ENETUNREACH;
    }
    if (family == 10 /* AF_INET6 */ && len >= 24) {
        const unsigned char *ip6 = (const unsigned char *)addr + 8;
        int zero15 = 1;
        for (int i = 0; i < 15; i++)
            if (ip6[i] != 0) { zero15 = 0; break; }
        int is_lo = (zero15 && ip6[15] == 1);
        int is_any = (zero15 && ip6[15] == 0);
        /* Also allow IPv4-mapped loopback ::ffff:127.x.x.x */
        int is_v4_lo = 1;
        for (int i = 0; i < 10; i++)
            if (ip6[i] != 0) { is_v4_lo = 0; break; }
        if (is_v4_lo && ip6[10] == 0xff && ip6[11] == 0xff && ip6[12] == 127)
            is_lo = 1;
        if (is_lo || (number == __NR_bind && is_any))
            return 0;
        return (number == __NR_bind) ? -EADDRNOTAVAIL : -ENETUNREACH;
    }
    return 0;
}

/* Virtual NETLINK_ROUTE socket emulation under CLONE_NEWNET:
 * bubblewrap --unshare-net brings up loopback (127.0.0.1/8 + IFF_UP on lo)
 * via PF_NETLINK/NETLINK_ROUTE RTM_NEWADDR + RTM_NEWLINK with NLM_F_ACK.
 * Unprivileged HarmonyOS/Linux processes lack CAP_NET_ADMIN on host netns,
 * so emulate RTNL loopback ACKs inside the isolated domain. */
#define RTNL_MAX_SLOTS 4u
struct rtnl_slot {
    int      fd;
    uint32_t bound_pid;
    uint32_t reply_len;
    uint8_t  reply[64];
};
struct rtnl_nlmsghdr {
    uint32_t nlmsg_len;
    uint16_t nlmsg_type;
    uint16_t nlmsg_flags;
    uint32_t nlmsg_seq;
    uint32_t nlmsg_pid;
};
struct rtnl_sockaddr_nl {
    uint16_t nl_family;
    uint16_t nl_pad;
    uint32_t nl_pid;
    uint32_t nl_groups;
};
struct rtnl_iovec {
    void  *iov_base;
    size_t iov_len;
};
struct rtnl_msghdr {
    void              *msg_name;
    uint32_t           msg_namelen;
    uint32_t           _pad0;
    struct rtnl_iovec *msg_iov;
    size_t             msg_iovlen;
    void              *msg_control;
    size_t             msg_controllen;
    int                msg_flags;
    int                _pad1;
};

static struct rtnl_slot g_rtnl_slots[RTNL_MAX_SLOTS];
static uint32_t g_rtnl_active = 0;

static struct rtnl_slot *rtnl_find(int fd)
{
    if (fd < 0 || !__atomic_load_n(&g_rtnl_active, __ATOMIC_ACQUIRE))
        return NULL;
    for (uint32_t i = 0; i < RTNL_MAX_SLOTS; i++) {
        if (g_rtnl_slots[i].fd == fd + 1)
            return &g_rtnl_slots[i];
    }
    return NULL;
}

long ns_net_socket_rtnl(long type)
{
    long flags = type & ~0xfL;
    long fd = raw_syscall(__NR_socket, 1 /* AF_UNIX */, flags | 2 /* SOCK_DGRAM */, 0, 0, 0, 0);
    if (fd < 0)
        return fd;
    for (uint32_t i = 0; i < RTNL_MAX_SLOTS; i++) {
        if (g_rtnl_slots[i].fd == 0) {
            memset(&g_rtnl_slots[i], 0, sizeof(g_rtnl_slots[i]));
            g_rtnl_slots[i].fd = (int)fd + 1;
            __atomic_fetch_add(&g_rtnl_active, 1u, __ATOMIC_RELEASE);
            return fd;
        }
    }
    return fd;
}

void ns_net_on_close(int fd)
{
    struct rtnl_slot *s = rtnl_find(fd);
    if (!s)
        return;
    s->fd = 0;
    s->bound_pid = 0;
    s->reply_len = 0;
    __atomic_fetch_sub(&g_rtnl_active, 1u, __ATOMIC_RELEASE);
}

static long rtnl_handle_send(struct rtnl_slot *s, const void *buf, size_t len)
{
    if (!buf || len < sizeof(struct rtnl_nlmsghdr))
        return -EINVAL;
    struct rtnl_nlmsghdr req;
    memcpy(&req, buf, sizeof(req));
    uint32_t reply_pid = req.nlmsg_pid ? req.nlmsg_pid : s->bound_pid;
    if (!reply_pid) {
        int32_t rp = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
        int32_t vp = ns_pid_active() ? ns_pid_real_to_vpid(rp) : 0;
        reply_pid = (uint32_t)(vp > 0 ? vp : rp);
    }
    if (req.nlmsg_type == 16 /* RTM_NEWLINK */ || req.nlmsg_type == 17 /* RTM_DELLINK */ ||
        req.nlmsg_type == 20 /* RTM_NEWADDR */ || req.nlmsg_type == 21 /* RTM_DELADDR */) {
        if (req.nlmsg_flags & 4u /* NLM_F_ACK */) {
            struct rtnl_nlmsghdr ack;
            int32_t err = 0;
            ack.nlmsg_len = (uint32_t)(sizeof(ack) + sizeof(err) + sizeof(req));
            ack.nlmsg_type = 2 /* NLMSG_ERROR */;
            ack.nlmsg_flags = 0;
            ack.nlmsg_seq = req.nlmsg_seq;
            ack.nlmsg_pid = reply_pid;
            memcpy(s->reply, &ack, sizeof(ack));
            memcpy(s->reply + sizeof(ack), &err, sizeof(err));
            memcpy(s->reply + sizeof(ack) + sizeof(err), &req, sizeof(req));
            s->reply_len = ack.nlmsg_len;
        }
        return (long)len;
    }
    if (req.nlmsg_type == 18 /* RTM_GETLINK */ || req.nlmsg_type == 22 /* RTM_GETADDR */) {
        struct rtnl_nlmsghdr done;
        done.nlmsg_len = (uint32_t)sizeof(done);
        done.nlmsg_type = 3 /* NLMSG_DONE */;
        done.nlmsg_flags = 0;
        done.nlmsg_seq = req.nlmsg_seq;
        done.nlmsg_pid = reply_pid;
        memcpy(s->reply, &done, sizeof(done));
        s->reply_len = done.nlmsg_len;
        return (long)len;
    }
    return -EOPNOTSUPP;
}

static long rtnl_handle_recv(struct rtnl_slot *s, void *buf, size_t len,
                             void *src, uint32_t *srclen)
{
    if (!buf)
        return -EFAULT;
    if (s->reply_len == 0)
        return -EAGAIN;
    size_t n = s->reply_len < len ? s->reply_len : len;
    memcpy(buf, s->reply, n);
    s->reply_len = 0;
    if (src && srclen && *srclen >= sizeof(struct rtnl_sockaddr_nl)) {
        struct rtnl_sockaddr_nl kaddr;
        memset(&kaddr, 0, sizeof(kaddr));
        kaddr.nl_family = 16 /* AF_NETLINK */;
        memcpy(src, &kaddr, sizeof(kaddr));
        *srclen = (uint32_t)sizeof(kaddr);
    }
    return (long)n;
}

int ns_net_rtnl_syscall(long nr, long a[6], long *result)
{
    if (!ns_net_active() || !__atomic_load_n(&g_rtnl_active, __ATOMIC_ACQUIRE))
        return 0;
    switch (nr) {
    case __NR_bind: {
        struct rtnl_slot *s = rtnl_find((int)a[0]);
        if (!s) return 0;
        if (!a[1] || (unsigned long)a[2] < sizeof(struct rtnl_sockaddr_nl)) {
            *result = -EINVAL;
            return 1;
        }
        struct rtnl_sockaddr_nl sa;
        memcpy(&sa, (const void *)a[1], sizeof(sa));
        if (sa.nl_family != 16 /* AF_NETLINK */) {
            *result = -EAFNOSUPPORT;
            return 1;
        }
        s->bound_pid = sa.nl_pid;
        *result = 0;
        return 1;
    }
    case __NR_sendto: {
        struct rtnl_slot *s = rtnl_find((int)a[0]);
        if (!s) return 0;
        *result = rtnl_handle_send(s, (const void *)a[1], (size_t)a[2]);
        return 1;
    }
    case __NR_recvfrom: {
        struct rtnl_slot *s = rtnl_find((int)a[0]);
        if (!s) return 0;
        *result = rtnl_handle_recv(s, (void *)a[1], (size_t)a[2],
                                   (void *)a[4], (uint32_t *)a[5]);
        return 1;
    }
    case __NR_sendmsg: {
        struct rtnl_slot *s = rtnl_find((int)a[0]);
        if (!s) return 0;
        const struct rtnl_msghdr *m = (const struct rtnl_msghdr *)a[1];
        if (!m || !m->msg_iov || m->msg_iovlen == 0) {
            *result = -EINVAL;
            return 1;
        }
        *result = rtnl_handle_send(s, m->msg_iov[0].iov_base, m->msg_iov[0].iov_len);
        return 1;
    }
    case __NR_recvmsg: {
        struct rtnl_slot *s = rtnl_find((int)a[0]);
        if (!s) return 0;
        struct rtnl_msghdr *m = (struct rtnl_msghdr *)a[1];
        if (!m || !m->msg_iov || m->msg_iovlen == 0) {
            *result = -EINVAL;
            return 1;
        }
        uint32_t nlen = m->msg_namelen;
        *result = rtnl_handle_recv(s, m->msg_iov[0].iov_base, m->msg_iov[0].iov_len,
                                   m->msg_name, m->msg_name ? &nlen : NULL);
        if (m->msg_name)
            m->msg_namelen = nlen;
        m->msg_flags = 0;
        return 1;
    }
    default:
        return 0;
    }
}

void ns_domain_prepare_exec(void)
{
    if (mounts_enabled())
        mounts_ensure_writable();
}

long ns_domain_sethostname(const char *name, long len)
{
    if (len < 0 || len > 64)
        return -EINVAL;
    if (!name && len > 0)
        return -EFAULT;
    if (!g_payload_config.ns.uts_active &&
        !(g_payload_config.mode == CONFIG_MODE_CONTAINER && fake_ids_capable(21 /* CAP_SYS_ADMIN */)))
        return -EPERM;
    init_uts_strings();
    if (len > 0)
        memcpy(g_payload_config.ns.uts_hostname, name, (size_t)len);
    g_payload_config.ns.uts_hostname[len] = '\0';
    return 0;
}

long ns_domain_setdomainname(const char *name, long len)
{
    if (len < 0 || len > 64)
        return -EINVAL;
    if (!name && len > 0)
        return -EFAULT;
    if (!g_payload_config.ns.uts_active &&
        !(g_payload_config.mode == CONFIG_MODE_CONTAINER && fake_ids_capable(21 /* CAP_SYS_ADMIN */)))
        return -EPERM;
    init_uts_strings();
    if (len > 0)
        memcpy(g_payload_config.ns.uts_domainname, name, (size_t)len);
    g_payload_config.ns.uts_domainname[len] = '\0';
    return 0;
}

int ns_domain_match_proc_file(const char *guest_path, uint8_t *kind_out)
{
    if (!guest_path || strncmp(guest_path, "/proc/", 6) != 0)
        return 0;
    if (g_payload_config.global_mount_table[0] && !strcmp(guest_path, "/proc/1/ns/mnt")) {
        if (kind_out) *kind_out = VFD_NS_GLOBAL_MNT;
        return 1;
    }
    const char *cur = guest_path + 6;
    if (!strncmp(cur, "self/", 5)) {
        cur += 5;
    } else if (!strncmp(cur, "thread-self/", 12)) {
        cur += 12;
    } else {
        if (*cur < '1' || *cur > '9')
            return 0;
        long pid = 0;
        while (*cur >= '0' && *cur <= '9') {
            pid = pid * 10 + (*cur++ - '0');
            if (pid > 4194304) return 0;
        }
        if (*cur != '/')
            return 0;
        cur++;
        long self_pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
        if (pid != self_pid &&
            !(g_ns_pid_active && (pid == 1 || ns_pid_real_to_vpid((int32_t)pid) > 0)))
            return 0;
    }
    uint8_t k = VFD_NS_NONE;
    if (!strcmp(cur, "uid_map")) k = VFD_NS_UID_MAP;
    else if (!strcmp(cur, "gid_map")) k = VFD_NS_GID_MAP;
    else if (!strcmp(cur, "setgroups")) k = VFD_NS_SETGROUPS;
    if (!k)
        return 0;
    if (kind_out) *kind_out = k;
    return 1;
}

static size_t format_id_map(char *buf, size_t cap, const struct ns_id_range *arr, uint32_t cnt, int in_userns)
{
    size_t pos = 0;
    if (cnt == 0) {
        if (in_userns)
            return 0; /* Empty until written, matching Linux user_namespaces(7) */
        pos = append_str(buf, cap, pos, "         0          0 4294967295\n");
        return pos;
    }
    for (uint32_t i = 0; i < cnt && i < NS_DOMAIN_MAX_IDMAPS; i++) {
        pos = append_u64_dec(buf, cap, pos, arr[i].inside);
        pos = append_str(buf, cap, pos, " ");
        pos = append_u64_dec(buf, cap, pos, arr[i].outside);
        pos = append_str(buf, cap, pos, " ");
        pos = append_u64_dec(buf, cap, pos, arr[i].count);
        pos = append_str(buf, cap, pos, "\n");
    }
    return pos;
}

long ns_domain_proc_open(const char *guest_path, int flags, uint8_t *kind_out)
{
    uint8_t kind = VFD_NS_NONE;
    if (!ns_domain_match_proc_file(guest_path, &kind))
        return -ENOENT;
    if (kind == VFD_NS_GLOBAL_MNT && !fake_ids_capable(21 /* CAP_SYS_ADMIN */) &&
        fake_ids_effective(0) != 0)
        return -EACCES;
    if (kind_out) *kind_out = kind;

    long mfd = raw_syscall(__NR_memfd_create, (long)"proc-ns",
                           (flags & O_CLOEXEC_) ? 1 : 0, 0, 0, 0, 0);
    if (mfd < 0)
        return mfd;

    int acc = flags & 3 /* O_ACCMODE */;
    if (acc != 1 /* O_WRONLY */) {
        char buf[512];
        size_t len = 0;
        const struct svbox_ns_state *ns = &g_payload_config.ns;
        int in_uns = (ns->active_mask & SV_CLONE_NEWUSER) != 0;
        if (kind == VFD_NS_UID_MAP)
            len = format_id_map(buf, sizeof(buf), ns->uid_map, ns->user_uid_map_cnt, in_uns);
        else if (kind == VFD_NS_GID_MAP)
            len = format_id_map(buf, sizeof(buf), ns->gid_map, ns->user_gid_map_cnt, in_uns);
        else if (kind == VFD_NS_SETGROUPS)
            len = append_str(buf, sizeof(buf), 0, ns->setgroups_deny ? "deny\n" : "allow\n");
        if (len > 0) {
            raw_syscall(__NR_write, mfd, (long)buf, (long)len, 0, 0, 0);
            raw_syscall(__NR_lseek, mfd, 0, 0, 0, 0, 0);
        }
    }
    return mfd;
}

static int parse_u32_tok(const char **pp, const char *end, uint32_t *out)
{
    const char *p = *pp;
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    if (p >= end || *p < '0' || *p > '9')
        return 0;
    uint64_t v = 0;
    while (p < end && *p >= '0' && *p <= '9') {
        v = v * 10u + (uint64_t)(*p++ - '0');
        if (v > 0xffffffffull)
            return 0;
    }
    *pp = p;
    *out = (uint32_t)v;
    return 1;
}

long ns_domain_proc_write(uint8_t kind, const char *buf, size_t len)
{
    if (!buf && len > 0)
        return -EFAULT;
    if (len == 0)
        return 0;
    struct svbox_ns_state *ns = &g_payload_config.ns;

    if (kind == VFD_NS_SETGROUPS) {
        size_t n = len;
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == ' ' || buf[n - 1] == '\t'))
            n--;
        if (n == 4 && !strncmp(buf, "deny", 4)) {
            ns->setgroups_deny = 1;
            return (long)len;
        }
        if (n == 5 && !strncmp(buf, "allow", 5)) {
            if (ns->setgroups_deny)
                return -EPERM;
            return (long)len;
        }
        return -EINVAL;
    }

    if (kind == VFD_NS_UID_MAP || kind == VFD_NS_GID_MAP) {
        int is_gid = (kind == VFD_NS_GID_MAP);
        uint32_t *cntp = is_gid ? &ns->user_gid_map_cnt : &ns->user_uid_map_cnt;
        struct ns_id_range *arr = is_gid ? ns->gid_map : ns->uid_map;
        if (*cntp > 0)
            return -EPERM; /* Linux: uid_map/gid_map may only be written once */

        struct ns_id_range parsed[NS_DOMAIN_MAX_IDMAPS];
        uint32_t pcnt = 0;
        const char *p = buf;
        const char *end = buf + len;
        while (p < end) {
            while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))
                p++;
            if (p >= end)
                break;
            if (pcnt >= NS_DOMAIN_MAX_IDMAPS)
                return -EINVAL;
            uint32_t in_id = 0, out_id = 0, cnt = 0;
            if (!parse_u32_tok(&p, end, &in_id) ||
                !parse_u32_tok(&p, end, &out_id) ||
                !parse_u32_tok(&p, end, &cnt) || cnt == 0)
                return -EINVAL;
            while (p < end && (*p == ' ' || *p == '\t')) p++;
            if (p < end && *p != '\n' && *p != '\r')
                return -EINVAL;
            parsed[pcnt].inside = in_id;
            parsed[pcnt].outside = out_id;
            parsed[pcnt].count = cnt;
            pcnt++;
        }
        if (pcnt == 0)
            return -EINVAL;

        memcpy(arr, parsed, pcnt * sizeof(parsed[0]));
        *cntp = pcnt;

        /* Remap current virtual euid/egid if it falls inside one of the mapped ranges. */
        uint32_t cur_id = fake_ids_effective(is_gid ? 1 : 0);
        uint32_t host_id = (uint32_t)raw_syscall(is_gid ? __NR_getegid : __NR_geteuid, 0, 0, 0, 0, 0, 0);
        for (uint32_t i = 0; i < pcnt; i++) {
            uint64_t o_lo = parsed[i].outside;
            uint64_t o_hi = o_lo + parsed[i].count;
            if ((uint64_t)cur_id >= o_lo && (uint64_t)cur_id < o_hi) {
                fake_ids_apply_userns_map(is_gid ? 1 : 0, parsed[i].inside + (cur_id - parsed[i].outside));
                break;
            }
            if ((uint64_t)host_id >= o_lo && (uint64_t)host_id < o_hi) {
                fake_ids_apply_userns_map(is_gid ? 1 : 0, parsed[i].inside + (host_id - parsed[i].outside));
                break;
            }
        }
        return (long)len;
    }

    return -EINVAL;
}

long ns_domain_setns(int fd, int nstype)
{
    extern uint8_t vfs_vfd_ns_kind(int fd);
    uint8_t k = vfs_vfd_ns_kind(fd);
    if (k == VFD_NS_GLOBAL_MNT) {
        if (nstype != 0 && (unsigned long)nstype != SV_CLONE_NEWNS)
            return -EINVAL;
        if (!fake_ids_capable(21 /* CAP_SYS_ADMIN */) && fake_ids_effective(0) != 0)
            return -EPERM;
        long rc = mounts_enter_global();
        if (rc == 0)
            vfs_dentry_invalidate();
        return rc;
    }
    return platform_has_cap(PLAT_CAP_SANDBOX_BLOCKED_EXT) ? -ENOSYS : -EINVAL;
}

static int ns_parse_proc_ns_path(const char *guest_path, const char **type_out,
                                 uint32_t *bit_out, uint32_t *kind_off_out)
{
    if (!guest_path || strncmp(guest_path, "/proc/", 6) != 0)
        return 0;
    const char *cur = guest_path + 6;
    if (!strncmp(cur, "self/ns/", 8)) {
        cur += 8;
    } else if (!strncmp(cur, "thread-self/ns/", 15)) {
        cur += 15;
    } else {
        if (*cur < '1' || *cur > '9') return 0;
        long pid = 0;
        while (*cur >= '0' && *cur <= '9') pid = pid * 10 + (*cur++ - '0');
        if (strncmp(cur, "/ns/", 4) != 0) return 0;
        long self_pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
        int32_t vpid = g_ns_pid_active ? ns_pid_real_to_vpid((int32_t)self_pid) : 0;
        if (pid != self_pid && !(g_ns_pid_active && (pid == 1 || (vpid > 0 && pid == vpid))))
            return 0;
        cur += 4;
    }

    uint32_t bit = 0, kind_off = 0;
    if (!strcmp(cur, "mnt"))          { bit = SV_CLONE_NEWNS;     kind_off = 1; }
    else if (!strcmp(cur, "user"))    { bit = SV_CLONE_NEWUSER;   kind_off = 2; }
    else if (!strcmp(cur, "uts"))     { bit = SV_CLONE_NEWUTS;    kind_off = 3; }
    else if (!strcmp(cur, "ipc"))     { bit = SV_CLONE_NEWIPC;    kind_off = 4; }
    else if (!strcmp(cur, "pid"))     { bit = SV_CLONE_NEWPID;    kind_off = 5; }
    else if (!strcmp(cur, "net"))     { bit = SV_CLONE_NEWNET;    kind_off = 6; }
    else if (!strcmp(cur, "cgroup"))  { bit = SV_CLONE_NEWCGROUP; kind_off = 7; }
    else if (!strcmp(cur, "time"))    { bit = SV_CLONE_NEWTIME;   kind_off = 8; }
    else return 0;

    *type_out = cur;
    *bit_out = bit;
    *kind_off_out = kind_off;
    return 1;
}

long ns_domain_proc_readlink_ns(const char *guest_path, char *out, size_t cap)
{
    const char *cur = NULL;
    uint32_t bit = 0, kind_off = 0;
    if (!ns_parse_proc_ns_path(guest_path, &cur, &bit, &kind_off))
        return -ENOENT;

    const struct svbox_ns_state *ns = &g_payload_config.ns;
    /* Always synthesize /proc/self/ns/user even in the initial domain (HongMeng
     * kernel omits CONFIG_USER_NS so /proc/self/ns/user does not exist on host,
     * which Chromium's KernelSupportsUnprivilegedNamespace checks via access()). */
    if (!(ns->active_mask & bit) && bit != SV_CLONE_NEWUSER)
        return -ENOENT;

    uint64_t ino = (ns->active_mask & bit)
        ? (4026532000ull + ((uint64_t)(ns->domain_id & 0xfffffu) << 4) + kind_off)
        : 4026531837ull; /* Linux PROC_USER_INIT_INO */
    char tmp[64];
    size_t pos = 0;
    pos = append_str(tmp, sizeof(tmp), pos, cur);
    pos = append_str(tmp, sizeof(tmp), pos, ":[");
    pos = append_u64_dec(tmp, sizeof(tmp), pos, ino);
    pos = append_str(tmp, sizeof(tmp), pos, "]");
    size_t n = pos < cap ? pos : cap;
    memcpy(out, tmp, n);
    return (long)n;
}

long ns_domain_proc_stat_access_ns(const char *guest_path, long number, const long a[6])
{
    const char *cur = NULL;
    uint32_t bit = 0, kind_off = 0;
    if (!ns_parse_proc_ns_path(guest_path, &cur, &bit, &kind_off))
        return -ENOENT;

    const struct svbox_ns_state *ns = &g_payload_config.ns;
    /* Handle access()/stat() on /proc/self/ns/<type> directly so vfs_resolve
     * does not chase procfs magic symlinks like "pid:[4026540030]" as literal
     * filesystem paths (which returns ENOENT under --root/--guard paths). */
    if (number == __NR_faccessat || number == __NR_faccessat2) {
        int mode = (int)a[2];
        if (mode & 3 /* W_OK | X_OK */)
            return -EACCES;
        return 0;
    }

    uint64_t ino = (ns->active_mask & bit)
        ? (4026532000ull + ((uint64_t)(ns->domain_id & 0xfffffu) << 4) + kind_off)
        : (4026531835ull + kind_off);
    if (number == __NR_newfstatat) {
        unsigned char *st = (unsigned char *)(uintptr_t)a[2];
        if (!st) return -EFAULT;
        int flags = (int)a[3];
        memset(st, 0, 128);
        uint64_t dev = 4;
        uint32_t mode = (flags & 0x100 /* AT_SYMLINK_NOFOLLOW */) ? (0120000u | 0777u) : (0100000u | 0444u);
        uint32_t nlink = 1;
        uint32_t uid = fake_ids_effective(0), gid = fake_ids_effective(1);
        uint32_t blksize = 4096;
        memcpy(st + 0, &dev, 8);
        memcpy(st + 8, &ino, 8);
        memcpy(st + 16, &mode, 4);
        memcpy(st + 20, &nlink, 4);
        memcpy(st + 24, &uid, 4);
        memcpy(st + 28, &gid, 4);
        memcpy(st + 56, &blksize, 4);
        return 0;
    }
    if (number == __NR_statx) {
        unsigned char *sx = (unsigned char *)(uintptr_t)a[4];
        if (!sx) return -EFAULT;
        int flags = (int)a[2];
        memset(sx, 0, 256);
        uint32_t mask = 0x7ffu;
        uint32_t blksize = 4096;
        uint32_t nlink = 1;
        uint32_t uid = fake_ids_effective(0), gid = fake_ids_effective(1);
        uint16_t mode = (flags & 0x100 /* AT_SYMLINK_NOFOLLOW */) ? (uint16_t)(0120000u | 0777u) : (uint16_t)(0100000u | 0444u);
        memcpy(sx + 0, &mask, 4);
        memcpy(sx + 4, &blksize, 4);
        memcpy(sx + 16, &nlink, 4);
        memcpy(sx + 20, &uid, 4);
        memcpy(sx + 24, &gid, 4);
        memcpy(sx + 28, &mode, 2);
        memcpy(sx + 32, &ino, 8);
        return 0;
    }
    return -ENOENT;
}

void ns_domain_set_pivot_old_root(void)
{
    __atomic_store_n(&g_pivot_old_root_pending, 1, __ATOMIC_RELEASE);
}

int ns_domain_pivot_old_root_pending(void)
{
    return __atomic_load_n(&g_pivot_old_root_pending, __ATOMIC_ACQUIRE) != 0;
}

int ns_domain_consume_pivot_old_root(const char *guest_target, int detach)
{
    if (!detach || !guest_target)
        return 0;
    if ((!strcmp(guest_target, "/") || !strcmp(guest_target, "/.") || !strcmp(guest_target, ".")) &&
        __atomic_exchange_n(&g_pivot_old_root_pending, 0, __ATOMIC_ACQ_REL))
        return 1;
    return 0;
}
