/* SPDX-License-Identifier: MIT */
#include <asm/unistd.h>
#include <linux/mman.h>
#include <linux/sched.h>
#include <errno.h>
#include <stdint.h>
#include "clone_notify.h"
#include "host_syscall.h"
#include "seccomp_emu.h"
extern long raw_syscall(long, long, long, long, long, long, long);

/* A pin prevents reuse while a reaper inspects immutable fields. Completing
 * either task is lock-free; no lock may strand a live task behind a dead reaper.
 * INIT is unpublished and cannot be reclaimed without knowing its full state.
 * BEFORE publishes immutable identity but leaves the cookie observer-owned;
 * no kernel clone can run until that phase is cleared by result publication. */
#define PARENT_DONE CLONE_CLEANUP_PARENT_ABANDONED
#define CHILD_DONE CLONE_CLEANUP_CHILD_ABANDONED
#define ACTIVE 4u
#define BEFORE 8u
#define PIN 16u
#define INIT 1u
#define FINALIZING 2u
struct clone_transaction {
    uint64_t state;
    struct clone_return saved;
    struct clone_event event;
    unsigned abandoned;
    int cow_prepped;
    long child_tid; /* 0 unknown, -1 no child (kernel error), positive known */
};
struct clone_pool { struct clone_transaction slots[CLONE_NOTIFY_CAPACITY]; };
static struct clone_pool *pool;

__attribute__((weak)) int clone_observer_before(struct clone_event *event)
{ (void)event; return 0; }
__attribute__((weak)) void clone_observer_finish(const struct clone_event *event, long result)
{ (void)event; (void)result; }

__attribute__((weak)) void clone_observer_cleanup(const struct clone_event *event, unsigned reasons)
{ (void)event; (void)reasons; }
/* The broker client's channel table (isolation mode); absent in unit tests. */
__attribute__((weak)) void broker_clone_finish(unsigned long flags, long result)
{ (void)flags; (void)result; }
/* The payload stacks (syscall_disp.c); absent in unit tests. */
__attribute__((weak)) void payload_stack_clone_finish(unsigned long flags, long result)
{ (void)flags; (void)result; }
/* The shared memory arena (hybrid_exec.c); absent in unit tests. */
__attribute__((weak)) void hybrid_arena_clone_finish(unsigned long flags, long result)
{ (void)flags; (void)result; }
/* Runtime profiler (prof.c); absent in unit tests. */
__attribute__((weak)) void prof_post_fork(void)
{}
/* Lazy exec engine (lazy_exec.c); absent in unit tests. */
__attribute__((weak)) void lazy_exec_post_fork(void)
{}
/* Process-private payload locks; weak so minimal unit tests still link cleanly. */
__attribute__((weak)) void vfs_cache_post_fork(void) {}
__attribute__((weak)) void hook_runtime_post_fork(void) {}
__attribute__((weak)) void vdev_core_post_fork(void) {}
__attribute__((weak)) void vpty_post_fork(void) {}
__attribute__((weak)) void dispatch_post_fork(void) {}
__attribute__((weak)) void platform_post_fork(void) {}
__attribute__((weak)) void vfs_bridge_post_fork(void) {}
__attribute__((weak)) void union_view_post_fork(void) {}
__attribute__((weak)) void net_stack_post_fork(void) {}
__attribute__((weak)) void sysv_ipc_post_fork(void) {}
__attribute__((weak)) void async_io_post_fork(void) {}
__attribute__((weak)) void ro_file_map_post_fork(void) {}
__attribute__((weak)) void integrity_post_fork(void) {}
__attribute__((weak)) void fake_ids_post_fork(void) {}

void clone_reset_child_locks(void)
{
    vfs_cache_post_fork();
    hook_runtime_post_fork();
    vdev_core_post_fork();
    vpty_post_fork();
    dispatch_post_fork();
    platform_post_fork();
    vfs_bridge_post_fork();
    union_view_post_fork();
    net_stack_post_fork();
    sysv_ipc_post_fork();
    async_io_post_fork();
    ro_file_map_post_fork();
    integrity_post_fork();
    fake_ids_post_fork();
    lazy_exec_post_fork();
    prof_post_fork();
    seccomp_emu_post_fork();
}
/* Namespace domain engine (ns_domain.c); absent in unit tests. */
__attribute__((weak)) int ns_domain_prepare_parent(unsigned long ns_flags)
{ (void)ns_flags; return 0; }
__attribute__((weak)) void ns_domain_abort_parent(unsigned long ns_flags, int prepared)
{ (void)ns_flags; (void)prepared; }
__attribute__((weak)) void ns_domain_enter_child(unsigned long ns_flags, int is_fork)
{ (void)ns_flags; (void)is_fork; }
__attribute__((weak)) long ns_pid_clone_parent(unsigned long flags, long real_child_pid)
{ (void)flags; (void)real_child_pid; return 0; }

/* Read by clone_entry.S: default 1 so standalone unit tests run full notify;
 * cleared in SVBOX_PR_BOOTSTRAP when no clone hooks need CLONE_THREAD interception. */
int g_clone_needs_hook = 1;

void clone_notify_set_hook_needed(int needed)
{
    __atomic_store_n(&g_clone_needs_hook, needed ? 1 : 0, __ATOMIC_RELEASE);
}

#include <stddef.h>
__attribute__((weak)) long svbox_internal_mmap(size_t len, int prot, int flags, int fd, long off);
__attribute__((weak)) void svbox_internal_munmap(void *addr, size_t len);

static struct clone_pool *get_pool(void)
{
    struct clone_pool *p = __atomic_load_n(&pool, __ATOMIC_ACQUIRE);
    if (p) return p;
    long mem = svbox_internal_mmap
        ? svbox_internal_mmap(sizeof(*p), PROT_READ | PROT_WRITE,
                              MAP_SHARED | MAP_ANONYMOUS, -1, 0)
        : raw_syscall(__NR_mmap, 0, sizeof(*p), PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)mem >= (unsigned long)-4095) return (void *)mem;
    struct clone_pool *fresh = (void *)mem;
    p = 0;
    if (__atomic_compare_exchange_n(&pool, &p, fresh, 0,
                                    __ATOMIC_RELEASE, __ATOMIC_ACQUIRE))
        return fresh;
    if (svbox_internal_munmap)
        svbox_internal_munmap((void *)mem, sizeof(*fresh));
    else
        raw_syscall(__NR_munmap, mem, sizeof(*fresh), 0, 0, 0, 0);
    return p;
}

static struct clone_transaction *reserve(struct clone_pool *p)
{
    for (unsigned i = 0; i < CLONE_NOTIFY_CAPACITY; i++) {
        uint64_t empty = 0;
        if (__atomic_compare_exchange_n(&p->slots[i].state, &empty, INIT, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return &p->slots[i];
    }
    return 0;
}

static int pin(struct clone_transaction *t)
{
    uint64_t old = __atomic_load_n(&t->state, __ATOMIC_ACQUIRE);
    for (;;) {
        if (!(old & ACTIVE) || old > UINT64_MAX - PIN) return 0;
        if (__atomic_compare_exchange_n(&t->state, &old, old + PIN, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return 1;
    }
}

/* No transaction fields may be read after this call: the slot may be reused.
 * Returns only newly completed roles, so concurrent reapers cannot double-count. */
static unsigned release(struct clone_transaction *t, unsigned done, unsigned drop_pin)
{
    uint64_t old = __atomic_load_n(&t->state, __ATOMIC_ACQUIRE);
    for (;;) {
        uint64_t next = (old | done) - drop_pin;
        if ((next & ~BEFORE) == (ACTIVE | PARENT_DONE | CHILD_DONE)) next = FINALIZING;
        unsigned added = done & ~(unsigned)old;
        if (__atomic_compare_exchange_n(&t->state, &old, next, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            if (next == FINALIZING) {
                /* Exclusive finalizer: no task role or reaper can still use
                 * the event, and reserve cannot reuse it until cleanup returns. */
                /* BEFORE never transferred cookie ownership. Its partial
                 * resources belong to the observer, not this finalizer. */
                if (!(old & BEFORE))
                    clone_observer_cleanup(&t->event,
                        __atomic_load_n(&t->abandoned, __ATOMIC_ACQUIRE));
                __atomic_store_n(&t->state, 0, __ATOMIC_RELEASE);
            }
            return added;
        }
    }
}

static int gone(long pid, long tid)
{
    /* ESRCH only. EPERM and all other errors do not establish task death. A
     * reused TID may delay reclamation, but must never cause early reclamation. */
    return pid > 0 && tid > 0 &&
        raw_syscall(__NR_tgkill, pid, tid, 0, 0, 0, 0) == -ESRCH;
}

/* Our pin keeps the incarnation stable. Recheck BEFORE in the CAS: a stale
 * phase read plus a later ESRCH must not classify a post-clone death as pre-clone. */
static unsigned abandon_before(struct clone_transaction *t)
{
    uint64_t old=__atomic_load_n(&t->state,__ATOMIC_ACQUIRE);
    while(old & BEFORE) {
        uint64_t next=old|PARENT_DONE|CHILD_DONE;
        if(__atomic_compare_exchange_n(&t->state,&old,next,0,
                                      __ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))
            return !(old & PARENT_DONE);
    }
    return 0;
}
static void publish_before_result(struct clone_transaction *t,int rejected)
{
    uint64_t old=__atomic_load_n(&t->state,__ATOMIC_ACQUIRE);
    for(;;) {
        uint64_t next=(old & ~BEFORE)|(rejected?CHILD_DONE:0);
        if(__atomic_compare_exchange_n(&t->state,&old,next,0,
                                      __ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return;
    }
}

unsigned clone_notify_reap(void)
{
    struct clone_pool *p = __atomic_load_n(&pool, __ATOMIC_ACQUIRE);
    if (!p) return 0;
    unsigned reaped = 0;
    for (unsigned i = 0; i < CLONE_NOTIFY_CAPACITY; i++) {
        struct clone_transaction *t = &p->slots[i];
        if (!pin(t)) continue;
        uint64_t state = __atomic_load_n(&t->state, __ATOMIC_ACQUIRE);
        if (state & BEFORE) {
            if (gone(t->event.parent_pid,t->event.parent_tid))
                reaped += abandon_before(t);
            /* If publication raced the probe, leave the normal phase for a
             * fresh pass; never reuse a pre-clone liveness decision there. */
            release(t,0,PIN);
            continue;
        }
        unsigned done = 0;
        if (!(state & PARENT_DONE) && gone(t->event.parent_pid, t->event.parent_tid))
            done |= PARENT_DONE;
        long child = __atomic_load_n(&t->child_tid, __ATOMIC_ACQUIRE);
        if (!(state & CHILD_DONE) && child != 0) {
            long pid = (t->event.flags & CLONE_THREAD) ? t->event.parent_pid : child;
            if (child < 0 || gone(pid, child)) done |= CHILD_DONE;
        }
        /* Retain our pin while publishing reasons. Only newly completed roles
         * count as abandoned: a stale liveness check can race normal finish. */
        unsigned added = release(t, done, 0);
        /* A kernel error means no child existed; this is not abandonment. */
        __atomic_fetch_or(&t->abandoned, child < 0 ? added & ~CHILD_DONE : added,
                          __ATOMIC_RELAXED);
        release(t, 0, PIN);
        reaped += !!(added & PARENT_DONE) + !!(added & CHILD_DONE);
    }
    return reaped;
}

long clone_notify_prepare(unsigned long saved_x9, unsigned long continuation,
                          unsigned long flags)
{
    /* A task can disappear even during these raw identity queries. Resolve
     * them before allocating/reserving anything, so that interval cannot
     * strand an unpublished INIT slot (which the reaper cannot inspect). */
    long parent_pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    if (parent_pid <= 0) return parent_pid < 0 ? parent_pid : -EIO;
    long parent_tid = raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    if (parent_tid <= 0) return parent_tid < 0 ? parent_tid : -EIO;
    struct clone_pool *p = get_pool();
    if ((uintptr_t)p >= (uintptr_t)-4095) return (long)p;
    struct clone_transaction *t = reserve(p);
    if (!t) {
        clone_notify_reap();
        t = reserve(p);
        if (!t) return -EAGAIN;
    }
    t->saved = (struct clone_return){saved_x9, continuation};
    t->event.flags = flags;
    t->event.parent_pid = parent_pid;
    t->event.parent_tid = parent_tid;
    t->event.cookie = 0;
    __atomic_store_n(&t->abandoned, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&t->child_tid, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&t->state,ACTIVE|BEFORE,__ATOMIC_RELEASE);
    int rc = clone_observer_before(&t->event);
    if (rc) {
        __atomic_store_n(&t->abandoned,CLONE_CLEANUP_REJECTED,__ATOMIC_RELAXED);
        publish_before_result(t,1);
        release(t,PARENT_DONE,0);
        return rc < 0 ? rc : -EINVAL;
    }
    publish_before_result(t,0);
    return (long)t;
}

__attribute__((weak)) int svbox_userspace_exec_enabled(void)
{
    return 0;
}

#define SV_CLONE_NEW_MASK_ 0x7e020080ul

struct clone_prepare clone_entry_prepare(unsigned long saved_x9, unsigned long continuation,
                                         unsigned long flags)
{
    unsigned long ns_flags = flags & SV_CLONE_NEW_MASK_;
    if (ns_flags && (flags & (CLONE_THREAD | CLONE_VM)))
        return (struct clone_prepare){-EINVAL, flags};
    if (svbox_userspace_exec_enabled() &&
        (flags & CLONE_VFORK) && !(flags & CLONE_THREAD) && !(flags & CLONE_FS)) {
        flags &= ~(unsigned long)(CLONE_VM | CLONE_VFORK);
    }
    long tx = clone_notify_prepare(saved_x9, continuation, flags);
    if (tx < 0 && tx > -4096)
        return (struct clone_prepare){tx, flags};
    struct clone_transaction *tx_ptr = (struct clone_transaction *)tx;
    tx_ptr->cow_prepped = ns_flags ? ns_domain_prepare_parent(ns_flags) : 0;
    /* Strip CLONE_NEW* before host kernel svc #0; child enters parallel domain
     * in clone_notify_finish() using the original flags saved in t->event.flags. */
    return (struct clone_prepare){tx, flags & ~SV_CLONE_NEW_MASK_};
}

struct clone_return clone_notify_finish(void *transaction, long result)
{
    struct clone_transaction *t = transaction;
    struct clone_return saved = t->saved;
    unsigned long ev_flags = t->event.flags;
    int cow_prepped = t->cow_prepped;
    if (result < 0 && cow_prepped)
        ns_domain_abort_parent(ev_flags & SV_CLONE_NEW_MASK_, 1);
    long child = result < 0 ? -1 : result ? result :
        raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
    /* A failed identity lookup is uncertainty, not proof that no child exists. */
    if (result || child > 0) {
        long unknown = 0;
        __atomic_compare_exchange_n(&t->child_tid, &unknown, child, 0,
                                    __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    }
    broker_clone_finish(ev_flags, result);
    payload_stack_clone_finish(ev_flags, result);
    hybrid_arena_clone_finish(ev_flags, result);
    if (result == 0 && !(ev_flags & CLONE_VM)) {
        clone_reset_child_locks();
        ns_domain_enter_child(ev_flags & SV_CLONE_NEW_MASK_, 1 | (cow_prepped ? 2 : 0));
    }
    clone_observer_finish(&t->event, result);
    release(t, result < 0 ? PARENT_DONE | CHILD_DONE :
               result ? PARENT_DONE : CHILD_DONE, 0);
    return saved;
}

struct clone_return clone_entry_finish(void *transaction, long result, unsigned long *saved_regs)
{
    struct clone_transaction *t = transaction;
    unsigned long ev_flags = t->event.flags;
    struct clone_return saved = clone_notify_finish(transaction, result);
    if (!saved_regs)
        return saved;
    if (result > 0) {
        long vp = ns_pid_clone_parent(ev_flags, result);
        if (vp > 0) {
            saved_regs[0] = (unsigned long)vp;
            if ((ev_flags & 0x00100000ul /* CLONE_PARENT_SETTID */) && saved_regs[2])
                __atomic_store_n((int32_t *)(uintptr_t)saved_regs[2], (int32_t)vp, __ATOMIC_RELEASE);
            if ((ev_flags & 0x01000000ul /* CLONE_CHILD_SETTID */) && (ev_flags & CLONE_VM) && saved_regs[4])
                __atomic_store_n((int32_t *)(uintptr_t)saved_regs[4], (int32_t)vp, __ATOMIC_RELEASE);
        }
    } else if (result == 0) {
        extern long ns_pid_clone_child_tid(void);
        long vt = ns_pid_clone_child_tid();
        if (vt > 0) {
            if ((ev_flags & CLONE_THREAD) && (ev_flags & 0x00100000ul /* CLONE_PARENT_SETTID */) && saved_regs[2])
                __atomic_store_n((int32_t *)(uintptr_t)saved_regs[2], (int32_t)vt, __ATOMIC_RELEASE);
            if ((ev_flags & 0x01000000ul /* CLONE_CHILD_SETTID */) && saved_regs[4])
                __atomic_store_n((int32_t *)(uintptr_t)saved_regs[4], (int32_t)vt, __ATOMIC_RELEASE);
        }
    }
    return saved;
}
