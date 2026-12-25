/* SPDX-License-Identifier: MIT */
#include "sysv_ipc.h"
#include "syscall_nums.h"
#include "host_syscall.h"
#include "vfs_bridge.h"
#include "hook_runtime.h"
#include "fake_ids.h"
#include <string.h>

#include <stdint.h>
#include <stddef.h>
#include <errno.h>

extern long raw_syscall(long, long, long, long, long, long, long);

#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif
#ifndef O_RDWR
#define O_RDWR 2
#endif
#ifndef O_CREAT
#define O_CREAT 0100
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 02000000
#endif
#ifndef PROT_READ
#define PROT_READ 1
#endif
#ifndef PROT_WRITE
#define PROT_WRITE 2
#endif
#ifndef MAP_SHARED
#define MAP_SHARED 0x01
#endif
#ifndef MAP_FIXED
#define MAP_FIXED 0x10
#endif
#ifndef FUTEX_WAIT
#define FUTEX_WAIT 0
#endif
#ifndef FUTEX_WAKE
#define FUTEX_WAKE 1
#endif

#define SYSV_IPC_PRIVATE 0
#define SYSV_IPC_CREAT   01000
#define SYSV_IPC_EXCL    02000
#define SYSV_IPC_NOWAIT  04000
#define SYSV_IPC_RMID    0
#define SYSV_IPC_SET     1
#define SYSV_IPC_STAT    2
#define SYSV_IPC_64      0x0100

#define SYSV_GETPID  11
#define SYSV_GETVAL  12
#define SYSV_GETALL  13
#define SYSV_GETNCNT 14
#define SYSV_GETZCNT 15
#define SYSV_SETVAL  16
#define SYSV_SETALL  17

#define SYSV_SHM_RDONLY 010000
#define SYSV_SHM_RND    020000

#define SYSV_MAX_SEMS   128
#define SYSV_MAX_NSEMS  32
#define SYSV_MAX_SHMS   512
#define SYSV_MAX_ATTACH 512
#define SVBOX_MAX_TCPS  512

#define SYSV_TABLE_MAGIC 0x53564952U /* "SVIR" v3 (512 shms + 512 tcps) */
#define SYSV_SEMID_BASE  0x10000
#define SYSV_SHMID_BASE  0x20000

struct sysv_sembuf {
    uint16_t sem_num;
    int16_t sem_op;
    int16_t sem_flg;
};

/* Linux AArch64 64-bit struct ipc64_perm / shmid64_ds / semid64_ds ABI */
struct sysv_ipc64_perm {
    int32_t key;
    uint32_t uid;
    uint32_t gid;
    uint32_t cuid;
    uint32_t cgid;
    uint32_t mode;
    uint16_t seq;
    uint16_t __pad2;
    uint64_t __unused1;
    uint64_t __unused2;
};

struct sysv_shmid64_ds {
    struct sysv_ipc64_perm shm_perm;
    uint64_t shm_segsz;
    int64_t shm_atime;
    int64_t shm_dtime;
    int64_t shm_ctime;
    int32_t shm_cpid;
    int32_t shm_lpid;
    uint64_t shm_nattch;
    uint64_t __unused4;
    uint64_t __unused5;
};

struct sysv_semid64_ds {
    struct sysv_ipc64_perm sem_perm;
    int64_t sem_otime;
    int64_t sem_ctime;
    uint64_t sem_nsems;
    uint64_t __unused3;
    uint64_t __unused4;
};

struct sysv_sem_slot {
    uint32_t in_use;
    int32_t key;
    uint32_t id;
    uint32_t mode;
    uint32_t nsems;
    uint32_t lock;
    uint32_t gen;
    uint32_t nwaiters;
    int32_t last_pid;
    int32_t vals[SYSV_MAX_NSEMS];
};

struct sysv_shm_slot {
    uint32_t in_use;
    uint32_t removed;
    int32_t key;
    uint32_t id;
    uint32_t mode;
    int32_t cpid;
    int32_t lpid;
    uint32_t nattch;
    uint64_t size;
};

struct svbox_tcp_slot {
    uint32_t in_use;
    uint32_t family;      /* AF_INET=2, AF_INET6=10 */
    uint32_t state;       /* 0x0A=LISTEN, 0x01=ESTABLISHED, 0x07=CLOSE */
    uint32_t uid;
    int32_t  pid;
    int32_t  fd;
    uint64_t inode;
    uint8_t  local_ip[16];
    uint16_t local_port;
    uint16_t rem_port;
    uint8_t  rem_ip[16];
};

struct sysv_table {
    uint32_t magic;
    uint32_t global_lock;
    uint32_t tcp_lock;
    uint32_t next_sem_seq;
    uint32_t next_shm_seq;
    struct sysv_sem_slot sems[SYSV_MAX_SEMS];
    struct sysv_shm_slot shms[SYSV_MAX_SHMS];
    struct svbox_tcp_slot tcps[SVBOX_MAX_TCPS];
};

struct sysv_attach_entry {
    uintptr_t addr;
    size_t size;
    uint32_t shmid;
    int in_use;
};

static struct sysv_table *g_table = NULL;
static char g_ipc_dir[512];
static volatile int g_init_lock = 0;
static volatile int g_attach_lock = 0;
static struct sysv_attach_entry g_attaches[SYSV_MAX_ATTACH];

static void spin_lock_u32(volatile uint32_t *lk)
{
    while (__sync_lock_test_and_set(lk, 1)) {
        uint32_t v = __atomic_load_n(lk, __ATOMIC_RELAXED);
        if (v)
            raw_syscall(__NR_futex, (long)lk, FUTEX_WAIT, 1, 0, 0, 0);
    }
}

static void spin_unlock_u32(volatile uint32_t *lk)
{
    __sync_lock_release(lk);
    raw_syscall(__NR_futex, (long)lk, FUTEX_WAKE, 1, 0, 0, 0);
}

static size_t append_str(char *dst, size_t cap, size_t pos, const char *s)
{
    while (*s && pos + 1 < cap) dst[pos++] = *s++;
    dst[pos] = '\0';
    return pos;
}

static size_t append_u32(char *dst, size_t cap, size_t pos, uint32_t v)
{
    char tmp[16];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    else {
        while (v > 0 && n < 15) {
            tmp[n++] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    while (n > 0 && pos + 1 < cap) dst[pos++] = tmp[--n];
    dst[pos] = '\0';
    return pos;
}

static int resolve_ipc_dir(char *out, size_t cap)
{
    char gbuf[512];
    char hbuf[512];
    if (vfs_resolve_exec_path(AT_FDCWD, "/dev/shm", true, gbuf, hbuf, sizeof(hbuf), NULL) == 0 && hbuf[0] == '/') {
        size_t pos = append_str(out, cap, 0, hbuf);
        (void)pos;
        return 0;
    }
    if (vfs_resolve_exec_path(AT_FDCWD, "/tmp", true, gbuf, hbuf, sizeof(hbuf), NULL) == 0 && hbuf[0] == '/') {
        size_t pos = append_str(out, cap, 0, hbuf);
        (void)pos;
        return 0;
    }
    append_str(out, cap, 0, "/tmp");
    return 0;
}

static struct sysv_table *ensure_table(void)
{
    struct sysv_table *t = __atomic_load_n(&g_table, __ATOMIC_ACQUIRE);
    if (t) return t;

    while (__sync_lock_test_and_set(&g_init_lock, 1))
        __asm__ volatile("yield" ::: "memory");

    t = __atomic_load_n(&g_table, __ATOMIC_ACQUIRE);
    if (t) {
        __sync_lock_release(&g_init_lock);
        return t;
    }

    resolve_ipc_dir(g_ipc_dir, sizeof(g_ipc_dir));
    char path[600];
    size_t pos = append_str(path, sizeof(path), 0, g_ipc_dir);
    append_str(path, sizeof(path), pos, "/.svbox_sysv_table");

    long fd = raw_syscall(__NR_openat, AT_FDCWD, (long)path, O_RDWR | O_CREAT | O_CLOEXEC, 0600, 0, 0);
    if (fd < 0) {
        __sync_lock_release(&g_init_lock);
        return NULL;
    }

    size_t map_sz = (sizeof(struct sysv_table) + 4095ul) & ~4095ul;
    raw_syscall(__NR_ftruncate, fd, (long)map_sz, 0, 0, 0, 0);
    long addr = svbox_internal_mmap(map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, (int)fd, 0);
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    if (addr < 0 || addr == 0) {
        __sync_lock_release(&g_init_lock);
        return NULL;
    }
    hook_note_internal((uintptr_t)addr, map_sz);
    t = (struct sysv_table *)(uintptr_t)addr;
    if (__atomic_load_n(&t->magic, __ATOMIC_ACQUIRE) != SYSV_TABLE_MAGIC) {
        spin_lock_u32(&t->global_lock);
        if (t->magic != SYSV_TABLE_MAGIC) {
            memset(t->sems, 0, sizeof(t->sems));
            memset(t->shms, 0, sizeof(t->shms));
            memset(t->tcps, 0, sizeof(t->tcps));
            t->tcp_lock = 0;
            t->next_sem_seq = 1;
            t->next_shm_seq = 1;
            __atomic_store_n(&t->magic, SYSV_TABLE_MAGIC, __ATOMIC_RELEASE);
        }
        spin_unlock_u32(&t->global_lock);
    }
    __atomic_store_n(&g_table, t, __ATOMIC_RELEASE);
    __sync_lock_release(&g_init_lock);
    return t;
}

static void format_shm_path(char *out, size_t cap, uint32_t shmid)
{
    size_t pos = append_str(out, cap, 0, g_ipc_dir);
    pos = append_str(out, cap, pos, "/.svbox_shm_");
    append_u32(out, cap, pos, shmid);
}

/* ==================== System V Semaphores ==================== */

long sysv_semget(long key, long nsems, long semflg)
{
    struct sysv_table *t = ensure_table();
    if (!t) return -ENOSPC;
    if (nsems < 0 || nsems > SYSV_MAX_NSEMS) return -EINVAL;

    spin_lock_u32(&t->global_lock);
    int found = -1;
    int free_idx = -1;
    for (int i = 0; i < SYSV_MAX_SEMS; i++) {
        if (t->sems[i].in_use) {
            if (key != SYSV_IPC_PRIVATE && t->sems[i].key == (int32_t)key) {
                found = i;
                break;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }

    if (found >= 0) {
        if ((semflg & SYSV_IPC_CREAT) && (semflg & SYSV_IPC_EXCL)) {
            spin_unlock_u32(&t->global_lock);
            return -EEXIST;
        }
        if (nsems > 0 && (uint32_t)nsems > t->sems[found].nsems) {
            spin_unlock_u32(&t->global_lock);
            return -EINVAL;
        }
        long id = (long)t->sems[found].id;
        spin_unlock_u32(&t->global_lock);
        return id;
    }

    if (key != SYSV_IPC_PRIVATE && !(semflg & SYSV_IPC_CREAT)) {
        spin_unlock_u32(&t->global_lock);
        return -ENOENT;
    }
    if (nsems <= 0) {
        spin_unlock_u32(&t->global_lock);
        return -EINVAL;
    }
    if (free_idx < 0) {
        spin_unlock_u32(&t->global_lock);
        return -ENOSPC;
    }

    struct sysv_sem_slot *s = &t->sems[free_idx];
    memset(s, 0, sizeof(*s));
    s->in_use = 1;
    s->key = (int32_t)key;
    s->id = SYSV_SEMID_BASE + ((t->next_sem_seq++) << 8) + (uint32_t)free_idx;
    s->mode = (uint32_t)(semflg & 0777);
    s->nsems = (uint32_t)nsems;
    long id = (long)s->id;
    spin_unlock_u32(&t->global_lock);
    return id;
}

static struct sysv_sem_slot *find_sem_slot(struct sysv_table *t, long semid)
{
    if (semid < SYSV_SEMID_BASE) return NULL;
    uint32_t idx = (uint32_t)semid & 0xFFu;
    if (idx >= SYSV_MAX_SEMS) return NULL;
    struct sysv_sem_slot *s = &t->sems[idx];
    if (!s->in_use || s->id != (uint32_t)semid) return NULL;
    return s;
}

long sysv_semctl(long semid, long semnum, long cmd, unsigned long arg)
{
    struct sysv_table *t = ensure_table();
    if (!t) return -EINVAL;
    long base_cmd = cmd & ~SYSV_IPC_64;

    if (base_cmd == SYSV_IPC_RMID) {
        spin_lock_u32(&t->global_lock);
        struct sysv_sem_slot *s = find_sem_slot(t, semid);
        if (!s) {
            spin_unlock_u32(&t->global_lock);
            return -EINVAL;
        }
        spin_lock_u32(&s->lock);
        s->in_use = 0;
        __atomic_add_fetch(&s->gen, 1, __ATOMIC_RELEASE);
        raw_syscall(__NR_futex, (long)&s->gen, FUTEX_WAKE, 0x7FFFFFFF, 0, 0, 0);
        spin_unlock_u32(&s->lock);
        spin_unlock_u32(&t->global_lock);
        return 0;
    }

    struct sysv_sem_slot *s = find_sem_slot(t, semid);
    if (!s) return -EINVAL;

    spin_lock_u32(&s->lock);
    if (!s->in_use || s->id != (uint32_t)semid) {
        spin_unlock_u32(&s->lock);
        return -EIDRM;
    }

    long rc = 0;
    switch (base_cmd) {
    case SYSV_GETVAL:
        if (semnum < 0 || (uint32_t)semnum >= s->nsems) rc = -EINVAL;
        else rc = s->vals[semnum];
        break;
    case SYSV_SETVAL:
        if (semnum < 0 || (uint32_t)semnum >= s->nsems) {
            rc = -EINVAL;
        } else {
            int val = (int)(int32_t)(arg & 0xFFFFFFFFu);
            if (val < 0 || val > 32767) {
                rc = -ERANGE;
            } else {
                s->vals[semnum] = val;
                s->last_pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
                __atomic_add_fetch(&s->gen, 1, __ATOMIC_RELEASE);
                raw_syscall(__NR_futex, (long)&s->gen, FUTEX_WAKE, 0x7FFFFFFF, 0, 0, 0);
            }
        }
        break;
    case SYSV_GETALL: {
        uint16_t *arr = (uint16_t *)(uintptr_t)arg;
        if (!arr) rc = -EFAULT;
        else {
            for (uint32_t i = 0; i < s->nsems; i++) arr[i] = (uint16_t)s->vals[i];
        }
        break;
    }
    case SYSV_SETALL: {
        const uint16_t *arr = (const uint16_t *)(uintptr_t)arg;
        if (!arr) rc = -EFAULT;
        else {
            for (uint32_t i = 0; i < s->nsems; i++) s->vals[i] = (int32_t)arr[i];
            s->last_pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
            __atomic_add_fetch(&s->gen, 1, __ATOMIC_RELEASE);
            raw_syscall(__NR_futex, (long)&s->gen, FUTEX_WAKE, 0x7FFFFFFF, 0, 0, 0);
        }
        break;
    }
    case SYSV_GETPID:
        rc = s->last_pid;
        break;
    case SYSV_GETNCNT:
    case SYSV_GETZCNT:
        rc = (long)s->nwaiters;
        break;
    case SYSV_IPC_STAT: {
        struct sysv_semid64_ds *ds = (struct sysv_semid64_ds *)(uintptr_t)arg;
        if (!ds) rc = -EFAULT;
        else {
            memset(ds, 0, sizeof(*ds));
            ds->sem_perm.key = s->key;
            ds->sem_perm.uid = 1000;
            ds->sem_perm.gid = 1000;
            ds->sem_perm.cuid = 1000;
            ds->sem_perm.cgid = 1000;
            ds->sem_perm.mode = s->mode;
            ds->sem_nsems = s->nsems;
        }
        break;
    }
    case SYSV_IPC_SET: {
        const struct sysv_semid64_ds *ds = (const struct sysv_semid64_ds *)(uintptr_t)arg;
        if (ds) s->mode = ds->sem_perm.mode & 0777;
        break;
    }
    default:
        rc = -EINVAL;
        break;
    }
    spin_unlock_u32(&s->lock);
    return rc;
}

long sysv_semtimedop(long semid, const void *sops_ptr, unsigned long nsops, const void *timeout)
{
    struct sysv_table *t = ensure_table();
    if (!t) return -EINVAL;
    if (!sops_ptr || nsops == 0 || nsops > SYSV_MAX_NSEMS) return -EINVAL;
    const struct sysv_sembuf *sops = (const struct sysv_sembuf *)sops_ptr;

    struct sysv_sem_slot *s = find_sem_slot(t, semid);
    if (!s) return -EINVAL;

    for (;;) {
        spin_lock_u32(&s->lock);
        if (!s->in_use || s->id != (uint32_t)semid) {
            spin_unlock_u32(&s->lock);
            return -EIDRM;
        }

        int32_t tmp[SYSV_MAX_NSEMS];
        for (uint32_t i = 0; i < s->nsems; i++) tmp[i] = s->vals[i];

        int would_block = 0;
        int nowait = 0;
        for (unsigned long i = 0; i < nsops; i++) {
            uint16_t num = sops[i].sem_num;
            if (num >= s->nsems) {
                spin_unlock_u32(&s->lock);
                return -EFBIG;
            }
            int16_t op = sops[i].sem_op;
            if (op == 0) {
                if (tmp[num] != 0) {
                    would_block = 1;
                    if (sops[i].sem_flg & SYSV_IPC_NOWAIT) nowait = 1;
                }
            } else if (op < 0) {
                if (tmp[num] + (int32_t)op < 0) {
                    would_block = 1;
                    if (sops[i].sem_flg & SYSV_IPC_NOWAIT) nowait = 1;
                } else {
                    tmp[num] += (int32_t)op;
                }
            } else {
                if (tmp[num] + (int32_t)op > 32767) {
                    spin_unlock_u32(&s->lock);
                    return -ERANGE;
                }
                tmp[num] += (int32_t)op;
            }
        }

        if (!would_block) {
            for (uint32_t i = 0; i < s->nsems; i++) s->vals[i] = tmp[i];
            s->last_pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
            __atomic_add_fetch(&s->gen, 1, __ATOMIC_RELEASE);
            raw_syscall(__NR_futex, (long)&s->gen, FUTEX_WAKE, 0x7FFFFFFF, 0, 0, 0);
            spin_unlock_u32(&s->lock);
            return 0;
        }

        if (nowait) {
            spin_unlock_u32(&s->lock);
            return -EAGAIN;
        }

        uint32_t gen = __atomic_load_n(&s->gen, __ATOMIC_ACQUIRE);
        s->nwaiters++;
        spin_unlock_u32(&s->lock);

        long frc = raw_syscall(__NR_futex, (long)&s->gen, FUTEX_WAIT, (long)gen, (long)timeout, 0, 0);

        spin_lock_u32(&s->lock);
        if (s->nwaiters > 0) s->nwaiters--;
        spin_unlock_u32(&s->lock);

        if (frc == -ETIMEDOUT) return -EAGAIN;
        if (frc == -EINTR) return -EINTR;
    }
}

long sysv_semop(long semid, const void *sops, unsigned long nsops)
{
    return sysv_semtimedop(semid, sops, nsops, NULL);
}

/* ==================== System V Shared Memory ==================== */

static struct sysv_shm_slot *find_shm_slot(struct sysv_table *t, long shmid)
{
    if (shmid < SYSV_SHMID_BASE) return NULL;
    uint32_t idx = (uint32_t)shmid & 0x1FFu;
    if (idx >= SYSV_MAX_SHMS) return NULL;
    struct sysv_shm_slot *s = &t->shms[idx];
    if (!s->in_use || s->id != (uint32_t)shmid) return NULL;
    return s;
}

long sysv_shmget(long key, unsigned long size, long shmflg)
{
    struct sysv_table *t = ensure_table();
    if (!t) return -ENOSPC;

    spin_lock_u32(&t->global_lock);
    int found = -1;
    int free_idx = -1;
    for (int i = 0; i < SYSV_MAX_SHMS; i++) {
        if (t->shms[i].in_use) {
            if (key != SYSV_IPC_PRIVATE && !t->shms[i].removed && t->shms[i].key == (int32_t)key) {
                found = i;
                break;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }

    if (found >= 0) {
        if ((shmflg & SYSV_IPC_CREAT) && (shmflg & SYSV_IPC_EXCL)) {
            spin_unlock_u32(&t->global_lock);
            return -EEXIST;
        }
        if (size > t->shms[found].size) {
            spin_unlock_u32(&t->global_lock);
            return -EINVAL;
        }
        long id = (long)t->shms[found].id;
        spin_unlock_u32(&t->global_lock);
        return id;
    }

    if (key != SYSV_IPC_PRIVATE && !(shmflg & SYSV_IPC_CREAT)) {
        spin_unlock_u32(&t->global_lock);
        return -ENOENT;
    }
    if (size == 0) {
        spin_unlock_u32(&t->global_lock);
        return -EINVAL;
    }
    if (free_idx < 0) {
        spin_unlock_u32(&t->global_lock);
        return -ENOSPC;
    }

    uint32_t new_id = SYSV_SHMID_BASE + ((t->next_shm_seq++) << 9) + (uint32_t)free_idx;
    char path[600];
    format_shm_path(path, sizeof(path), new_id);
    long fd = raw_syscall(__NR_openat, AT_FDCWD, (long)path, O_RDWR | O_CREAT | O_CLOEXEC, 0600, 0, 0);
    if (fd < 0) {
        spin_unlock_u32(&t->global_lock);
        return fd;
    }
    uint64_t alloc_sz = (size + 4095ul) & ~4095ul;
    long trc = raw_syscall(__NR_ftruncate, fd, (long)alloc_sz, 0, 0, 0, 0);
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    if (trc < 0) {
        raw_syscall(__NR_unlinkat, AT_FDCWD, (long)path, 0, 0, 0, 0);
        spin_unlock_u32(&t->global_lock);
        return trc;
    }

    struct sysv_shm_slot *s = &t->shms[free_idx];
    memset(s, 0, sizeof(*s));
    s->in_use = 1;
    s->key = (int32_t)key;
    s->id = new_id;
    s->mode = (uint32_t)(shmflg & 0777);
    s->cpid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    s->size = size;
    spin_unlock_u32(&t->global_lock);
    return (long)new_id;
}

long sysv_shmat(long shmid, const void *shmaddr, long shmflg)
{
    struct sysv_table *t = ensure_table();
    if (!t) return -EINVAL;

    spin_lock_u32(&t->global_lock);
    struct sysv_shm_slot *s = find_shm_slot(t, shmid);
    if (!s) {
        spin_unlock_u32(&t->global_lock);
        return -EINVAL;
    }
    size_t map_sz = (size_t)((s->size + 4095ul) & ~4095ul);
    char path[600];
    format_shm_path(path, sizeof(path), s->id);
    int prot = (shmflg & SYSV_SHM_RDONLY) ? PROT_READ : (PROT_READ | PROT_WRITE);
    int oflg = (shmflg & SYSV_SHM_RDONLY) ? O_CLOEXEC : (O_RDWR | O_CLOEXEC);
    long fd = raw_syscall(__NR_openat, AT_FDCWD, (long)path, oflg, 0, 0, 0);
    if (fd < 0) {
        spin_unlock_u32(&t->global_lock);
        return -EIDRM;
    }
    int mflags = MAP_SHARED;
    uintptr_t hint = (uintptr_t)shmaddr;
    if (hint != 0) {
        if (shmflg & SYSV_SHM_RND) hint &= ~4095ul;
        mflags |= MAP_FIXED;
    }
    long mapped = raw_syscall(__NR_mmap, (long)hint, (long)map_sz, prot, mflags, fd, 0);
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    if ((unsigned long)mapped >= (unsigned long)-4095L) {
        spin_unlock_u32(&t->global_lock);
        return mapped;
    }
    s->nattch++;
    s->lpid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    spin_unlock_u32(&t->global_lock);

    while (__sync_lock_test_and_set(&g_attach_lock, 1))
        __asm__ volatile("yield" ::: "memory");
    for (int i = 0; i < SYSV_MAX_ATTACH; i++) {
        if (!g_attaches[i].in_use) {
            g_attaches[i].in_use = 1;
            g_attaches[i].addr = (uintptr_t)mapped;
            g_attaches[i].size = map_sz;
            g_attaches[i].shmid = (uint32_t)shmid;
            break;
        }
    }
    __sync_lock_release(&g_attach_lock);
    return mapped;
}

long sysv_shmdt(const void *shmaddr)
{
    uintptr_t addr = (uintptr_t)shmaddr;
    size_t sz = 0;
    uint32_t shmid = 0;
    int found = 0;

    while (__sync_lock_test_and_set(&g_attach_lock, 1))
        __asm__ volatile("yield" ::: "memory");
    for (int i = 0; i < SYSV_MAX_ATTACH; i++) {
        if (g_attaches[i].in_use && g_attaches[i].addr == addr) {
            sz = g_attaches[i].size;
            shmid = g_attaches[i].shmid;
            g_attaches[i].in_use = 0;
            found = 1;
            break;
        }
    }
    __sync_lock_release(&g_attach_lock);
    if (!found) return -EINVAL;

    raw_syscall(__NR_munmap, (long)addr, (long)sz, 0, 0, 0, 0);

    struct sysv_table *t = ensure_table();
    if (t) {
        spin_lock_u32(&t->global_lock);
        struct sysv_shm_slot *s = find_shm_slot(t, (long)shmid);
        if (s) {
            if (s->nattch > 0) s->nattch--;
            if (s->removed && s->nattch == 0) {
                char path[600];
                format_shm_path(path, sizeof(path), s->id);
                raw_syscall(__NR_unlinkat, AT_FDCWD, (long)path, 0, 0, 0, 0);
                s->in_use = 0;
            }
        }
        spin_unlock_u32(&t->global_lock);
    }
    return 0;
}

long sysv_shmctl(long shmid, long cmd, void *buf)
{
    struct sysv_table *t = ensure_table();
    if (!t) return -EINVAL;
    long base_cmd = cmd & ~SYSV_IPC_64;

    spin_lock_u32(&t->global_lock);
    struct sysv_shm_slot *s = find_shm_slot(t, shmid);
    if (!s) {
        spin_unlock_u32(&t->global_lock);
        return -EINVAL;
    }

    long rc = 0;
    if (base_cmd == SYSV_IPC_RMID) {
        s->removed = 1;
        if (s->nattch == 0) {
            char path[600];
            format_shm_path(path, sizeof(path), s->id);
            raw_syscall(__NR_unlinkat, AT_FDCWD, (long)path, 0, 0, 0, 0);
            s->in_use = 0;
        }
    } else if (base_cmd == SYSV_IPC_STAT) {
        struct sysv_shmid64_ds *ds = (struct sysv_shmid64_ds *)buf;
        if (!ds) rc = -EFAULT;
        else {
            memset(ds, 0, sizeof(*ds));
            ds->shm_perm.key = s->key;
            ds->shm_perm.uid = 1000;
            ds->shm_perm.gid = 1000;
            ds->shm_perm.cuid = 1000;
            ds->shm_perm.cgid = 1000;
            ds->shm_perm.mode = s->mode;
            ds->shm_segsz = s->size;
            ds->shm_cpid = s->cpid;
            ds->shm_lpid = s->lpid;
            ds->shm_nattch = s->nattch;
        }
    } else if (base_cmd == SYSV_IPC_SET) {
        const struct sysv_shmid64_ds *ds = (const struct sysv_shmid64_ds *)buf;
        if (ds) s->mode = ds->shm_perm.mode & 0777;
    } else {
        rc = -EINVAL;
    }
    spin_unlock_u32(&t->global_lock);
    return rc;
}

/* ==================== Per-Thread Robust Futex List ==================== */

#define ROBUST_MAX_THREADS 512

struct robust_slot {
    int32_t tid;
    void *head;
    unsigned long len;
};

static volatile int g_robust_lock = 0;
static struct robust_slot g_robust_slots[ROBUST_MAX_THREADS];
static uint32_t g_robust_evict = 0;

long svbox_set_robust_list(void *head, unsigned long len)
{
    if (len != 24ul && !(head == NULL && len == 0ul))
        return -EINVAL;
    int32_t tid = (int32_t)raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);

    while (__sync_lock_test_and_set(&g_robust_lock, 1))
        __asm__ volatile("yield" ::: "memory");

    int idx = -1;
    int empty = -1;
    for (int i = 0; i < ROBUST_MAX_THREADS; i++) {
        if (g_robust_slots[i].tid == tid) {
            idx = i;
            break;
        }
        if (empty < 0 && g_robust_slots[i].tid == 0)
            empty = i;
    }
    if (idx < 0) {
        idx = (empty >= 0) ? empty : (int)((g_robust_evict++) % ROBUST_MAX_THREADS);
    }
    if (head == NULL && len == 0ul) {
        g_robust_slots[idx].tid = 0;
        g_robust_slots[idx].head = NULL;
        g_robust_slots[idx].len = 0;
    } else {
        g_robust_slots[idx].tid = tid;
        g_robust_slots[idx].head = head;
        g_robust_slots[idx].len = len;
    }
    __sync_lock_release(&g_robust_lock);

    /* Forward best-effort to kernel so kernel-level robust futex cleanup still runs if supported. */
    (void)raw_syscall(__NR_set_robust_list, (long)head, (long)len, 0, 0, 0, 0);
    return 0;
}

long svbox_get_robust_list(long pid, void **head_ptr, unsigned long *len_ptr)
{
    if (!head_ptr || !len_ptr)
        return -EFAULT;
    int32_t target_tid = (pid == 0)
        ? (int32_t)raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0)
        : (int32_t)pid;

    while (__sync_lock_test_and_set(&g_robust_lock, 1))
        __asm__ volatile("yield" ::: "memory");

    void *found_head = NULL;
    unsigned long found_len = 0;
    int found = 0;
    for (int i = 0; i < ROBUST_MAX_THREADS; i++) {
        if (g_robust_slots[i].tid == target_tid) {
            found_head = g_robust_slots[i].head;
            found_len = g_robust_slots[i].len;
            found = 1;
            break;
        }
    }
    __sync_lock_release(&g_robust_lock);

    if (found) {
        *head_ptr = found_head;
        *len_ptr = found_len;
        return 0;
    }
    return raw_syscall(__NR_get_robust_list, pid, (long)head_ptr, (long)len_ptr, 0, 0, 0);
}

/* ==================== Shared TCP Socket Table (/proc/net/{tcp,tcp6}) ==================== */

#define SVBOX_AF_INET     2
#define SVBOX_AF_INET6    10
#define SVBOX_SOL_SOCKET  1
#define SVBOX_SO_TYPE     3
#define SVBOX_SOCK_STREAM 1
#define SVBOX_TCP_ESTAB   0x01u
#define SVBOX_TCP_CLOSE   0x07u
#define SVBOX_TCP_LISTEN  0x0Au

/* Per-process fast-path bitset so close() on non-TCP fds costs a single branch. */
static uint64_t g_tcp_fd_bits[16]; /* tracks fds 0..1023 */
static volatile int g_tcp_fd_any = 0;

static void tcp_fd_mark(int fd)
{
    if (fd >= 0 && fd < 1024)
        __atomic_fetch_or(&g_tcp_fd_bits[fd >> 6], 1ull << (fd & 63), __ATOMIC_RELAXED);
    __atomic_store_n(&g_tcp_fd_any, 1, __ATOMIC_RELAXED);
}

static int tcp_fd_maybe_tracked(int fd)
{
    if (!__atomic_load_n(&g_tcp_fd_any, __ATOMIC_RELAXED))
        return 0;
    if (fd >= 0 && fd < 1024)
        return (__atomic_load_n(&g_tcp_fd_bits[fd >> 6], __ATOMIC_RELAXED) >> (fd & 63)) & 1ull ? 1 : 0;
    return 1; /* fd >= 1024: conservatively check table */
}

static void tcp_fd_clear(int fd)
{
    if (fd >= 0 && fd < 1024)
        __atomic_fetch_and(&g_tcp_fd_bits[fd >> 6], ~(1ull << (fd & 63)), __ATOMIC_RELAXED);
}

static int parse_inet_sockaddr(const uint8_t *sa, unsigned len,
                               uint32_t *family, uint8_t ip[16], uint16_t *port)
{
    if (!sa || len < 8) return 0;
    uint16_t fam = (uint16_t)sa[0] | ((uint16_t)sa[1] << 8);
    if (fam == SVBOX_AF_INET && len >= 8) {
        *family = SVBOX_AF_INET;
        *port = (uint16_t)(((uint16_t)sa[2] << 8) | sa[3]);
        memset(ip, 0, 16);
        memcpy(ip, sa + 4, 4);
        return 1;
    }
    if (fam == SVBOX_AF_INET6 && len >= 24) {
        *family = SVBOX_AF_INET6;
        *port = (uint16_t)(((uint16_t)sa[2] << 8) | sa[3]);
        memcpy(ip, sa + 8, 16);
        return 1;
    }
    return 0;
}

static uint64_t fd_socket_inode(int fd)
{
    uint64_t st[16];
    memset(st, 0, sizeof(st));
    if (raw_syscall(__NR_fstat, fd, (long)st, 0, 0, 0, 0) != 0)
        return 0;
    return st[1]; /* offsetof(struct stat, st_ino) == 8 on AArch64 */
}

static int fd_is_tcp_stream(int fd)
{
    int stype = 0;
    unsigned slen = sizeof(stype);
    if (raw_syscall(__NR_getsockopt, fd, SVBOX_SOL_SOCKET, SVBOX_SO_TYPE,
                    (long)&stype, (long)&slen, 0) != 0)
        return 0;
    return stype == SVBOX_SOCK_STREAM;
}

void svbox_tcp_track_syscall(long sys_no, const long a[6], long ret)
{
    if (sys_no == __NR_close) {
        if (ret != 0) return;
        int fd = (int)a[0];
        if (!tcp_fd_maybe_tracked(fd)) return;
        tcp_fd_clear(fd);
        struct sysv_table *t = __atomic_load_n(&g_table, __ATOMIC_ACQUIRE);
        if (!t) return;
        int32_t pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
        spin_lock_u32(&t->tcp_lock);
        for (int i = 0; i < SVBOX_MAX_TCPS; i++) {
            if (t->tcps[i].in_use && t->tcps[i].pid == pid && t->tcps[i].fd == fd) {
                t->tcps[i].in_use = 0;
                break;
            }
        }
        spin_unlock_u32(&t->tcp_lock);
        return;
    }

    int fd = -1;
    uint32_t new_state = 0;
    const uint8_t *connect_sa = NULL;
    unsigned connect_len = 0;

    if (sys_no == __NR_bind && ret == 0) {
        fd = (int)a[0];
        new_state = SVBOX_TCP_CLOSE;
    } else if (sys_no == __NR_listen && ret == 0) {
        fd = (int)a[0];
        new_state = SVBOX_TCP_LISTEN;
    } else if (sys_no == __NR_connect && (ret == 0 || ret == -EINPROGRESS)) {
        fd = (int)a[0];
        new_state = SVBOX_TCP_ESTAB;
        connect_sa = (const uint8_t *)(uintptr_t)a[1];
        connect_len = (unsigned)a[2];
    } else if ((sys_no == __NR_accept || sys_no == __NR_accept4) && ret >= 0) {
        fd = (int)ret;
        new_state = SVBOX_TCP_ESTAB;
    } else {
        return;
    }

    if (fd < 0 || !fd_is_tcp_stream(fd))
        return;

    uint8_t lbuf[32];
    unsigned llen = sizeof(lbuf);
    if (raw_syscall(__NR_getsockname, fd, (long)lbuf, (long)&llen, 0, 0, 0) != 0)
        return;

    uint32_t fam = 0;
    uint8_t lip[16];
    uint16_t lport = 0;
    if (!parse_inet_sockaddr(lbuf, llen, &fam, lip, &lport))
        return;

    uint8_t rip[16];
    memset(rip, 0, sizeof(rip));
    uint16_t rport = 0;
    if (new_state == SVBOX_TCP_ESTAB) {
        uint8_t rbuf[32];
        unsigned rlen = sizeof(rbuf);
        uint32_t rfam = 0;
        if (raw_syscall(__NR_getpeername, fd, (long)rbuf, (long)&rlen, 0, 0, 0) == 0 &&
            parse_inet_sockaddr(rbuf, rlen, &rfam, rip, &rport)) {
            /* got peer from kernel */
        } else if (connect_sa && connect_len >= 8) {
            parse_inet_sockaddr(connect_sa, connect_len, &rfam, rip, &rport);
        }
    }

    uint64_t ino = fd_socket_inode(fd);
    if (ino == 0) return;

    struct sysv_table *t = ensure_table();
    if (!t) return;

    int32_t pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    uint32_t uid = fake_ids_effective(0);

    spin_lock_u32(&t->tcp_lock);
    int idx = -1;
    int free_idx = -1;
    for (int i = 0; i < SVBOX_MAX_TCPS; i++) {
        if (t->tcps[i].in_use) {
            if ((t->tcps[i].pid == pid && t->tcps[i].fd == fd) ||
                t->tcps[i].inode == ino) {
                idx = i;
                break;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    if (idx < 0 && free_idx < 0) {
        /* Reap stale entries whose owner pid has exited. */
        for (int i = 0; i < SVBOX_MAX_TCPS; i++) {
            if (t->tcps[i].in_use &&
                raw_syscall(__NR_kill, t->tcps[i].pid, 0, 0, 0, 0, 0) == -ESRCH) {
                t->tcps[i].in_use = 0;
                if (free_idx < 0) free_idx = i;
            }
        }
    }
    if (idx < 0) idx = free_idx;
    if (idx >= 0) {
        struct svbox_tcp_slot *s = &t->tcps[idx];
        s->in_use = 1;
        s->family = fam;
        s->state = new_state;
        s->uid = uid;
        s->pid = pid;
        s->fd = fd;
        s->inode = ino;
        memcpy(s->local_ip, lip, 16);
        s->local_port = lport;
        memcpy(s->rem_ip, rip, 16);
        s->rem_port = rport;
        tcp_fd_mark(fd);
    }
    spin_unlock_u32(&t->tcp_lock);
}

static size_t append_hex_n(char *dst, size_t cap, size_t pos, uint64_t val, int digits)
{
    static const char hx[] = "0123456789ABCDEF";
    for (int i = digits - 1; i >= 0 && pos + 1 < cap; i--)
        dst[pos++] = hx[(val >> (i * 4)) & 0xFu];
    if (pos < cap) dst[pos] = '\0';
    return pos;
}

static size_t append_u64_dec(char *dst, size_t cap, size_t pos, uint64_t v)
{
    char tmp[24];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    else {
        while (v > 0 && n < 22) {
            tmp[n++] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    while (n > 0 && pos + 1 < cap) dst[pos++] = tmp[--n];
    if (pos < cap) dst[pos] = '\0';
    return pos;
}

static size_t append_ip_proc_hex(char *dst, size_t cap, size_t pos, int is_v6, const uint8_t ip[16])
{
    int words = is_v6 ? 4 : 1;
    for (int w = 0; w < words; w++) {
        const uint8_t *b = ip + w * 4;
        /* Linux /proc/net/tcp prints each 32-bit word in host-endian hex on little-endian AArch64. */
        uint32_t u = (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
                     ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
        pos = append_hex_n(dst, cap, pos, u, 8);
    }
    return pos;
}

size_t svbox_tcp_format_proc(int is_v6, char *buf, size_t cap)
{
    if (!buf || cap < 64) return 0;
    struct sysv_table *t = ensure_table();
    if (!t) return 0;

    uint32_t want_fam = is_v6 ? SVBOX_AF_INET6 : SVBOX_AF_INET;
    size_t pos = 0;
    uint32_t sl = 0;

    spin_lock_u32(&t->tcp_lock);
    for (int i = 0; i < SVBOX_MAX_TCPS; i++) {
        struct svbox_tcp_slot *s = &t->tcps[i];
        if (!s->in_use || s->family != want_fam)
            continue;
        if (s->pid > 0 && raw_syscall(__NR_kill, s->pid, 0, 0, 0, 0, 0) == -ESRCH) {
            s->in_use = 0;
            continue;
        }
        if (pos + 180 >= cap) break;

        pos = append_str(buf, cap, pos, "  ");
        pos = append_u32(buf, cap, pos, sl++);
        pos = append_str(buf, cap, pos, ": ");
        pos = append_ip_proc_hex(buf, cap, pos, is_v6, s->local_ip);
        pos = append_str(buf, cap, pos, ":");
        pos = append_hex_n(buf, cap, pos, s->local_port, 4);
        pos = append_str(buf, cap, pos, " ");
        pos = append_ip_proc_hex(buf, cap, pos, is_v6, s->rem_ip);
        pos = append_str(buf, cap, pos, ":");
        pos = append_hex_n(buf, cap, pos, s->rem_port, 4);
        pos = append_str(buf, cap, pos, " ");
        pos = append_hex_n(buf, cap, pos, s->state, 2);
        pos = append_str(buf, cap, pos, " 00000000:00000000 00:00000000 00000000 ");
        pos = append_u32(buf, cap, pos, s->uid);
        pos = append_str(buf, cap, pos, " 0 ");
        pos = append_u64_dec(buf, cap, pos, s->inode);
        pos = append_str(buf, cap, pos, " 1 0000000000000000 100 0 0 10 0\n");
    }
    spin_unlock_u32(&t->tcp_lock);
    return pos;
}

