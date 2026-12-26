/* SPDX-License-Identifier: MIT */
/* Freestanding async-signal-safe 3-state futex mutex for svbox payload.
 *
 * Prevents two fatal failure modes in multi-threaded processes with
 * stop-the-world async signals (e.g. Boehm GC SIGPWR/SIGXCPU, ART signals):
 *   1. Signal re-entrancy / sigsuspend deadlock: async signals are blocked
 *      atomically before taking the lock and restored only after unlocking,
 *      so a thread can never be suspended or re-enter a signal handler while
 *      holding a payload lock. Synchronous fault signals (SIGILL, SIGTRAP,
 *      SIGABRT, SIGBUS, SIGFPE, SIGSEGV, SIGSYS) remain unblocked.
 *   2. Priority-inversion spinlock starvation: after a brief 64-iteration
 *      yield spin, waiters sleep via FUTEX_WAIT_PRIVATE instead of burning
 *      100% CPU in sched_yield() loops (which otherwise starve lower-priority
 *      lock holders when nice -16 audio threads contend). */
#ifndef SVBOX_SIGSAFE_LOCK_H
#define SVBOX_SIGSAFE_LOCK_H

#include <asm/unistd.h>
#include <stdint.h>

extern long raw_syscall(long number, long a1, long a2, long a3, long a4, long a5, long a6);

#define SVBOX_FUTEX_WAIT_PRIVATE_ 128L
#define SVBOX_FUTEX_WAKE_PRIVATE_ 129L

/* Mask of signals that must stay unblocked (sync faults + unblockable KILL/STOP). */
#define SVBOX_SYNC_SIG_MASK_ \
    ((1ULL << (4 - 1)) | (1ULL << (5 - 1)) | (1ULL << (6 - 1)) | \
     (1ULL << (7 - 1)) | (1ULL << (8 - 1)) | (1ULL << (9 - 1)) | \
     (1ULL << (11 - 1)) | (1ULL << (19 - 1)) | (1ULL << (31 - 1)))

#define SVBOX_ASYNC_BLOCK_MASK_ (~SVBOX_SYNC_SIG_MASK_)

struct svbox_sigsafe_lock {
    int state;              /* 0 = unlocked, 1 = locked, 2 = locked with waiters */
    uint8_t need_restore;   /* 1 if caller's sigmask must be restored on unlock */
    uint64_t saved_mask;    /* caller's previous sigmask (owned while locked) */
};

static inline void svbox_sigsafe_lock(struct svbox_sigsafe_lock *lk)
{
    uint64_t block_mask = SVBOX_ASYNC_BLOCK_MASK_;
    uint64_t old_mask = 0;
    uint8_t restore = 0;
    if (raw_syscall(__NR_rt_sigprocmask, 0 /* SIG_BLOCK */,
                    (long)&block_mask, (long)&old_mask, 8, 0, 0) == 0) {
        if ((old_mask & block_mask) != block_mask)
            restore = 1;
    }

    int expected = 0;
    if (!__atomic_compare_exchange_n(&lk->state, &expected, 1, 0,
                                     __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        int acquired = 0;
        for (int spin = 0; spin < 64; spin++) {
            if (__atomic_load_n(&lk->state, __ATOMIC_RELAXED) == 0) {
                expected = 0;
                if (__atomic_compare_exchange_n(&lk->state, &expected, 1, 0,
                                                 __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                    acquired = 1;
                    break;
                }
            }
            __asm__ volatile("yield" ::: "memory");
        }
        if (!acquired) {
            while (__atomic_exchange_n(&lk->state, 2, __ATOMIC_ACQUIRE) != 0) {
                raw_syscall(__NR_futex, (long)&lk->state,
                            SVBOX_FUTEX_WAIT_PRIVATE_, 2, 0, 0, 0);
            }
        }
    }
    lk->saved_mask = old_mask;
    lk->need_restore = restore;
}

static inline void svbox_sigsafe_unlock(struct svbox_sigsafe_lock *lk)
{
    uint64_t old_mask = lk->saved_mask;
    uint8_t restore = lk->need_restore;
    int prev = __atomic_exchange_n(&lk->state, 0, __ATOMIC_RELEASE);
    if (prev == 2) {
        raw_syscall(__NR_futex, (long)&lk->state,
                    SVBOX_FUTEX_WAKE_PRIVATE_, 1, 0, 0, 0);
    }
    if (restore) {
        raw_syscall(__NR_rt_sigprocmask, 2 /* SIG_SETMASK */,
                    (long)&old_mask, 0, 8, 0, 0);
    }
}

/* Reset a process-private lock in a newly forked (non-CLONE_VM) child.
 * Must only be called before the child creates additional threads. */
static inline void svbox_sigsafe_lock_reset(struct svbox_sigsafe_lock *lk)
{
    lk->state = 0;
    lk->need_restore = 0;
    lk->saved_mask = 0;
}

#endif
