/* SPDX-License-Identifier: MIT */
#include <asm/unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <asm/ioctls.h>
#include <asm/termbits.h>
#include <asm/stat.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <sys/mman.h>
#include <elf.h>
#include "vm_write_guard.h"
#include "reentry_guard.h"
#include "fd_runtime.h"
#include "container_state.h"
#include "fs_policy.h"
#include "fd_handoff.h"
#include "config.h"
#include "fd_close_exec.h"
#include "clone_notify.h"
#include "dispatch.h"
#include "vfs_bridge.h"
#include "ns_domain.h"
#include <string.h>
/* The records: a direct table (FD n in slot n), mapped without reserve and
 * touched up to the highest FD held; outside the runtime, which a vfork
 * child copies (the copy takes only the slots in use). The exec snapshot is
 * mapped for the export or restore only. */
struct fd_runtime {
    struct fd_registry registry;
    struct fd_task_slot tasks[1];
    struct fd_table_slot tables[1];
    struct fd_record *records;
    struct fd_close_queue queue;
    struct fd_close_slot pending[8];
    struct fd_guard guard;
    struct fd_task_handle owner;
    int initialized, init_error;
    long owner_tid;
    struct vfs_open_origin cwd;
    struct vm_write_guard mappings;
    uint64_t stdio_output[2]; /* Local description IDs, never serialized as grants. */
    /* Threads of one process share this runtime (CLONE_VM|CLONE_FILES|CLONE_FS). */
    int lock;
    long tgid;
    size_t reserved; /* Record slots promised to creations still in the kernel. */
    uint64_t close_epoch;
    struct closed_fd { int fd; uint64_t epoch; } closed[64];
    /* Recorded numbers whose kernel close or dup3 replacement is in flight:
     * the kernel may already name another object than the record. */
    struct closing_fd { int fd; uint64_t generation; } closing[64];
    /* Such changes that found no free closing slot; while nonzero every
     * number counts as in transition. */
    unsigned untracked;
    /* The serialized table for exec handoff, kept off the guest stack: a
     * vfork child may run on musl's posix_spawn stack (about 5 KiB). Used
     * under the lock, or before the runtime is published. */
    size_t capacity;
};
static struct fd_runtime primary;

extern long raw_syscall(long,long,long,long,long,long,long);
/* Anonymous memory, no reserve: pages count once touched. */
static void *map_records(size_t count)
{
    long mem=raw_syscall(__NR_mmap,0,(long)(count*sizeof(struct fd_record)),3 /* RW */,
                         0x22 | 0x4000 /* MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE */,-1,0);
    return (unsigned long)mem>=(unsigned long)-4095 ? 0 : (void *)mem;
}
/* FD numbers held: below FD_RUNTIME_CAPACITY or the hard RLIMIT_NOFILE. */
static size_t runtime_capacity(void)
{
    size_t capacity=FD_RUNTIME_CAPACITY;
    struct { unsigned long cur, max; } limit;
    if(!raw_syscall(__NR_prlimit64,0,7 /* RLIMIT_NOFILE */,0,(long)&limit,0,0) && limit.max<capacity)
        capacity=limit.max ? limit.max : 1;
    return capacity;
}
/* vfork children of this process, each with a private FD arena (it shares
 * the VM but its FD changes must not reach the suspended parent's records)
 * and the path/exec scratch the parent reserved for it. Up to
 * REENTRY_VFORKS at once (Go's os/exec vforks from any goroutine); one more
 * waits for a slot. */
struct scratch_slot { void *address;size_t size;int used; };
struct vfork_state {
    struct fd_runtime rt;
    struct scratch_slot scratch[2];
    struct fd_record *records;
    size_t records_capacity;
    struct reentry_slot *lease;   /* the parent's, for its return */
    int busy;
};
static struct vfork_state vforks[REENTRY_VFORKS];
static int vforks_busy;
#include "fd_receive.h"
extern long raw_syscall(long,long,long,long,long,long,long);
static int start(struct fd_runtime *s);
#define FUTEX_WAIT_PRIVATE 128
#define FUTEX_WAKE_PRIVATE 129
/* Metadata mutex for the threads sharing a runtime. Held only around table,
 * cwd, mapping and reservation updates plus non-blocking kernel queries, never
 * across a guest operation that may block. Same-thread nested slow calls are
 * rejected at entry, so a signal handler cannot wait on its own thread. A
 * handler that never returns (siglongjmp out of a hook) is not supported. */
static void lock(struct fd_runtime *s)
{
    int c=0;
    if(__atomic_compare_exchange_n(&s->lock,&c,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))return;
    if(c!=2)c=__atomic_exchange_n(&s->lock,2,__ATOMIC_ACQUIRE);
    while(c) {
        raw_syscall(__NR_futex,(long)&s->lock,FUTEX_WAIT_PRIVATE,2,0,0,0);
        c=__atomic_exchange_n(&s->lock,2,__ATOMIC_ACQUIRE);
    }
}
static void unlock(struct fd_runtime *s)
{
    if(__atomic_fetch_sub(&s->lock,1,__ATOMIC_RELEASE)!=1) {
        __atomic_store_n(&s->lock,0,__ATOMIC_RELEASE);
        raw_syscall(__NR_futex,(long)&s->lock,FUTEX_WAKE_PRIVATE,1,0,0,0);
    }
}
static void lock_callback(void *s) { lock(s); }
static void unlock_callback(void *s) { unlock(s); }
#define CLOSE_RING (sizeof(primary.closed)/sizeof(primary.closed[0]))
/* Under lock, before the kernel can release a number (close, dup3 target).
 * While a recorded object nobody else is closing occupies the number, no
 * in-flight creation can receive it, so releasing that object is harmless.
 * A number without a record (possibly another thread's fresh, unrecorded
 * object) or one already being closed is announced. */
static int closing_index(const struct fd_runtime *s,int fd,uint64_t generation)
{
    for(size_t i=0;i<sizeof(s->closing)/sizeof(s->closing[0]);i++)
        if(s->closing[i].generation==generation && s->closing[i].fd==fd)return (int)i;
    return -1;
}
static void announce_close(struct fd_runtime *s,int fd,uint64_t generation)
{
    if(generation && closing_index(s,fd,generation)<0)return;
    uint64_t epoch=++s->close_epoch;
    s->closed[epoch%CLOSE_RING]=(struct closed_fd){fd,epoch};
}
/* Whether the record with this generation at fd is being closed or
 * replaced. An entry for an older generation is a finished object's close
 * whose slot is not cleared yet; the number may already hold a new one. */
static int in_transition(const struct fd_runtime *s,int fd,uint64_t generation)
{
    if(s->untracked)return 1;
    for(size_t i=0;i<sizeof(s->closing)/sizeof(s->closing[0]);i++)
        if(s->closing[i].generation==generation && s->closing[i].fd==fd)return 1;
    return 0;
}
/* A number announced closed after a creation began may now name another
 * thread's object. That creation records neither provenance nor grants. */
static int reused_since(const struct fd_runtime *s,int fd,uint64_t since)
{
    if(s->close_epoch-since>=CLOSE_RING)return s->close_epoch!=since;
    for(uint64_t e=since+1;e<=s->close_epoch;e++)
        if(s->closed[e%CLOSE_RING].fd==fd)return 1;
    return 0;
}
/* The vfork child this thread is, if any. */
static struct vfork_state *current_vfork(void)
{
    if(!__atomic_load_n(&vforks_busy,__ATOMIC_ACQUIRE))return 0;
    long tid=raw_syscall(__NR_gettid,0,0,0,0,0,0);
    for(int i=0;i<REENTRY_VFORKS;i++)
        if(__atomic_load_n(&vforks[i].busy,__ATOMIC_ACQUIRE) && vforks[i].rt.owner_tid==tid)
            return &vforks[i];
    return 0;
}
static struct fd_runtime *current(void)
{
    struct vfork_state *v=current_vfork();
    return v ? &v->rt : &primary;
}
static void scratch_discard(struct vfork_state *v)
{
    for(int i=0;i<2;i++) {
        if(v->scratch[i].address)
            raw_syscall(__NR_munmap,(long)v->scratch[i].address,v->scratch[i].size,0,0,0,0);
        v->scratch[i]=(struct scratch_slot){0};
    }
}
static int scratch_prepare(struct vfork_state *v)
{
    size_t sizes[]={vfs_bridge_scratch_size(),vfs_exec_scratch_size()};
    for(int i=0;i<2;i++) {
        long mem=raw_syscall(__NR_mmap,0,sizes[i],3,0x22,-1,0);
        if((unsigned long)mem>=(unsigned long)-4095) { scratch_discard(v);return mem; }
        v->scratch[i]=(struct scratch_slot){(void *)mem,sizes[i],0};
    }
    return 0;
}
/* A free slot, waiting while all are taken (a vfork child leaves the VM
 * soon: exec or exit). */
static struct vfork_state *vfork_claim(void)
{
    for(;;) {
        for(int i=0;i<REENTRY_VFORKS;i++) {
            int idle=0;
            if(__atomic_compare_exchange_n(&vforks[i].busy,&idle,1,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) {
                vforks[i].rt.owner_tid=0;
                __atomic_add_fetch(&vforks_busy,1,__ATOMIC_ACQ_REL);
                return &vforks[i];
            }
        }
        struct { long sec, nsec; } pause={0,1000000};
        raw_syscall(__NR_nanosleep,(long)&pause,0,0,0,0,0);
    }
}
static void vfork_release(struct vfork_state *v)
{
    scratch_discard(v);
    v->rt.owner_tid=0;
    __atomic_store_n(&v->busy,0,__ATOMIC_RELEASE);
    __atomic_sub_fetch(&vforks_busy,1,__ATOMIC_ACQ_REL);
}
/* pthread_create on musl and glibc: one thread group sharing VM, FS and FILES. */
#define THREAD_REQUIRED (CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD)
/* musl also passes CLONE_DETACHED, which the kernel ignores. */
#define THREAD_ALLOWED (THREAD_REQUIRED|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID| \
                        CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|CLONE_DETACHED)
static int thread_clone(unsigned long flags)
{
    return (flags&THREAD_REQUIRED)==THREAD_REQUIRED && !(flags&~(unsigned long)THREAD_ALLOWED);
}
static int vfork_clone(unsigned long flags)
{
    unsigned long req = CLONE_VM | CLONE_VFORK | 17ul;
    unsigned long opt = (g_payload_config.guard < GUARD_FILES) ? (CLONE_FS | CLONE_SETTLS) : 0ul;
    return (flags & req) == req && !(flags & ~(req | opt));
}
int clone_observer_before(struct clone_event *event)
{
    if(g_payload_config.guard == GUARD_NONE)return 0;
    unsigned long allowed=CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID;
    if(g_payload_config.guard < GUARD_FILES)
        allowed |= 0x7e020080ul; /* Stage 4 SV_CLONE_NEW_MASK (stripped before host clone) */
    int vf=vfork_clone(event->flags);
    int thread=thread_clone(event->flags);
    if(!vf && !thread && ((event->flags & 255)!=17 || (event->flags & ~(allowed|255ul))))return -ENOSYS;
    /* A vfork child itself cannot clone. Other threads of the parent keep
     * running and may still clone or vfork (each vfork child its own slot,
     * claimed before anything else is held). */
    if(current_vfork())return -ENOSYS;
    struct vfork_state *v=vf?vfork_claim():0;
    struct reentry_slot *slot=reentry_try_enter();
    if(!slot||(uintptr_t)slot>=(uintptr_t)-4095) {
        if(v)vfork_release(v);
        return !slot?-EDEADLK:(long)slot;
    }
    struct fd_runtime *s=&primary;
    int rc=start(s);
    if(rc<0) { if(v)vfork_release(v);reentry_leave(slot);return rc; }
    /* Threads share the runtime: nothing to copy. A fork copies the whole VM,
     * so hold the metadata lock across it for a consistent child snapshot;
     * the parent releases it in finish and the child resets its copy. */
    if(!thread)lock(s);
    if(vf) {
        rc=scratch_prepare(v);
        if(rc) { unlock(s);vfork_release(v);reentry_leave(slot);return rc; }
        if(v->records_capacity!=s->capacity) {
            if(v->records)
                raw_syscall(__NR_munmap,(long)v->records,(long)(v->records_capacity*sizeof(*v->records)),0,0,0,0);
            v->records=map_records(s->capacity);
            v->records_capacity=v->records?s->capacity:0;
        }
        if(!v->records) { unlock(s);vfork_release(v);reentry_leave(slot);return -ENOMEM; }
        v->rt=*s;
        /* Fix all pointers into the copied arena; copy the records in use. */
        v->rt.records=v->records;
        memcpy(v->records,s->records,s->tables[0].table.used*sizeof(*v->records));
        v->rt.registry.tasks=v->rt.tasks;
        v->rt.registry.tables=v->rt.tables;
        v->rt.tables[0].table.slots=v->rt.records;
        fd_close_queue_init(&v->rt.queue,v->rt.pending,8);
        v->rt.owner_tid=0;
        v->rt.lock=0;
        v->rt.reserved=0;
        v->lease=slot;
        unlock(s);
    }
    /* Only the returning parent dereferences this lease (a vfork's: through
     * its slot). A private-fork descendant may hold a private slot; child
     * finish/cleanup never touch it. */
    event->cookie=v?(void *)v:(void *)slot;
    return 0;
}
void clone_observer_finish(const struct clone_event *event,long result)
{
    if(g_payload_config.guard == GUARD_NONE)return;
    int vf=vfork_clone(event->flags);
    if(thread_clone(event->flags)) {
        /* The new thread starts in guest code with its own TID and slots; the
         * lease belongs to the calling thread only. */
        if(result)reentry_leave(event->cookie);
        return;
    }
    if(result) {
        if(vf) {
            /* Kernel vfork return proves the child left this VM (exec/exit),
             * or clone failed. Its FD changes never touched primary. */
            struct vfork_state *v=event->cookie;
            struct reentry_slot *lease=v->lease;
            reentry_vfork_end(result);
            vfork_release(v);
            reentry_leave(lease);
        } else {
            unlock(&primary);
            reentry_leave(event->cookie);
        }
        return;
    }
    struct fd_runtime *s=vf?&((struct vfork_state *)event->cookie)->rt:&primary;
    long tid=raw_syscall(__NR_gettid,0,0,0,0,0,0);
    if(vf)reentry_vfork_begin(tid);
    else {
        /* The child is single-threaded: only the copied state of the forking
         * thread survives. Other threads' in-flight reservations vanish. */
        reentry_private_fork(tid);
        s->lock=0;
        s->reserved=0;
        s->tgid=raw_syscall(__NR_getpid,0,0,0,0,0,0);
    }
    s->tasks[s->owner.slot].clone.child_tid=0;
    int rc=fd_registry_publish(&s->registry,s->owner,tid);
    if(rc) {
        s->init_error=rc;
        __atomic_store_n(&s->initialized,3,__ATOMIC_RELEASE);
        return;
    }
    s->owner_tid=tid;
}
/* Parent-owned reservations remove the child mmap/publication and
 * munmap/unregistration death windows for the migrated path/exec scratch. */
long fd_runtime_scratch_alloc(size_t size)
{
    struct vfork_state *v=current_vfork();
    if(!v)return raw_syscall(__NR_mmap,0,size,3,0x22,-1,0);
    int best=-1;
    for(int i=0;i<2;i++)if(!v->scratch[i].used && size<=v->scratch[i].size &&
        (best<0 || v->scratch[i].size<v->scratch[best].size))best=i;
    if(best>=0) {
        v->scratch[best].used=1;
        memset(v->scratch[best].address,0,size);
        return (long)v->scratch[best].address;
    }
    return -ENOMEM;
}
bool fd_runtime_shared_scratch(void) { return !current_vfork(); }
void fd_runtime_scratch_free(void *address,size_t size)
{
    struct vfork_state *v=current_vfork();
    if(v) {
        for(int i=0;i<2;i++)if(v->scratch[i].address==address) {
            v->scratch[i].used=0;return;
        }
        return;
    }
    raw_syscall(__NR_munmap,(long)address,size,0,0,0,0);
}
static int admit_stdio_output(struct fd_runtime *s)
{
    if(!g_payload_config.allow_stdio_output)return 0;
    if(g_payload_config.guard < GUARD_FILES)return -EINVAL;
    struct fd_table *table=fd_registry_table(&s->registry,s->owner);
    for(int fd=1;fd<=2;fd++) {
        struct stat st;
        _Static_assert(sizeof(st)==128 && offsetof(struct stat,st_mode)==16,
                       "AArch64 kernel stat layout required");
        if(raw_syscall(__NR_fstat,fd,(long)&st,0,0,0,0)<0)continue;
        unsigned type=st.st_mode&0170000;
        if(type==0020000) {
            struct termios settings;
            if(raw_syscall(__NR_ioctl,fd,TCGETS,(long)&settings,0,0,0)<0)continue;
        } else if(type!=0010000)continue; /* FIFO/pipe or verified TTY only. */
        long flags=raw_syscall(__NR_fcntl,fd,F_GETFL,0,0,0,0);
        long descriptor=raw_syscall(__NR_fcntl,fd,F_GETFD,0,0,0,0);
        if(flags<0 || descriptor<0 || (flags&O_PATH) || (flags&O_ACCMODE)==O_RDONLY)continue;
        /* New IDs exceed the restored serial; imported aliases cannot forge a
         * grant by claiming the same description in an unauthenticated blob. */
        int rc=fd_table_open(table,fd,(struct fd_origin){0,FD_ACCESS_UNKNOWN},!!(descriptor&FD_CLOEXEC));
        if(rc)return rc;
        s->stdio_output[fd-1]=fd_table_get(table,fd)->description;
    }
    return 0;
}
/* --pass-fd: an FD on the very object the initial loader recorded (dev,
 * ino) with the same access flags is the caller's grant: the FD's own
 * capability (what its access mode allows), outside the path policy, as a
 * direct call on it has. Looked for at the recorded numbers and at stdio;
 * anything else at those numbers (a later open) is not. */
static int admit_passed_fds(struct fd_runtime *s)
{
    if(!g_payload_config.passed_count || g_payload_config.guard < GUARD_FILES)return 0;
    struct fd_table *table=fd_registry_table(&s->registry,s->owner);
    int candidates[CONFIG_MAX_PASSED_FDS + 3], count=0;
    for(int fd=0;fd<=2;fd++)candidates[count++]=fd;
    for(int k=0;k<g_payload_config.passed_count && k<CONFIG_MAX_PASSED_FDS;k++) {
        int fd=g_payload_config.passed[k].fd, seen=0;
        for(int j=0;j<count;j++)seen|=candidates[j]==fd;
        if(!seen)candidates[count++]=fd;
    }
    for(int j=0;j<count;j++) {
        int fd=candidates[j];
        struct stat st;
        if(raw_syscall(__NR_fstat,fd,(long)&st,0,0,0,0)<0)continue;
        long flags=raw_syscall(__NR_fcntl,fd,F_GETFL,0,0,0,0);
        long descriptor=raw_syscall(__NR_fcntl,fd,F_GETFD,0,0,0,0);
        if(flags<0 || descriptor<0 || (flags&O_PATH))continue;
        int match=0;
        for(int k=0;k<g_payload_config.passed_count && k<CONFIG_MAX_PASSED_FDS && !match;k++) {
            const struct passed_fd *p=&g_payload_config.passed[k];
            match=p->dev==(uint64_t)st.st_dev && p->ino==(uint64_t)st.st_ino &&
                  p->flags==((uint32_t)flags&(O_ACCMODE|O_APPEND));
        }
        if(!match)continue;
        const struct fd_record *r=fd_table_get(table,fd);
        if(!(fd>=1 && fd<=2 && r && r->description && r->description==s->stdio_output[fd-1])) {
            int rc=fd_table_open(table,fd,(struct fd_origin){0,FD_ACCESS_UNKNOWN},!!(descriptor&FD_CLOEXEC));
            if(rc)return rc;
        }
        int rc=fd_table_grant_passed(table,fd);
        if(rc)return rc;
    }
    return 0;
}
/* The snapshot of an exec, read into memory mapped for it. */
static int restore_snapshot(struct fd_table *table,int transport)
{
    /* (fstat of the memfd is EACCES on HarmonyOS; its end is its size.) */
    long size=raw_syscall(__NR_lseek,transport,0,2 /* SEEK_END */,0,0,0);
    if(size<0)return (int)size;
    if((unsigned long)size>FD_SNAPSHOT_HEADER_BYTES+(unsigned long)table->capacity*FD_SNAPSHOT_ENTRY_BYTES)
        return -ENOSPC;
    long rc;
    /* Room for a header at least (fd_handoff_restore checks that first). */
    size_t length=(size_t)size+1+FD_SNAPSHOT_HEADER_BYTES;
    long mem=raw_syscall(__NR_mmap,0,(long)length,3,0x22,-1,0);
    if((unsigned long)mem>=(unsigned long)-4095)return (int)mem;
    rc=fd_handoff_restore(table,transport,(void *)mem,length);
    raw_syscall(__NR_munmap,mem,(long)length,0,0,0,0);
    return (int)rc;
}
static int start(struct fd_runtime *s)
{
    long tid=raw_syscall(__NR_gettid,0,0,0,0,0,0);
    if(tid<=0)return tid<0?(int)tid:-EIO;
    int state=__atomic_load_n(&s->initialized,__ATOMIC_ACQUIRE);
    if(state==2) {
        if(tid==s->owner_tid)return 0;
        /* Any thread of the owning process shares this runtime. */
        return raw_syscall(__NR_getpid,0,0,0,0,0,0)==s->tgid ? 0 : -EOPNOTSUPP;
    }
    if(state==3)return s->init_error;
    int empty=0;
    if(!__atomic_compare_exchange_n(&s->initialized,&empty,1,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return -EAGAIN;
    if(!s->records) {
        s->capacity=runtime_capacity();
        s->records=map_records(s->capacity);
        if(!s->records) {
            s->init_error=-ENOMEM;
            __atomic_store_n(&s->initialized,3,__ATOMIC_RELEASE);
            return -ENOMEM;
        }
    }
    fd_registry_init(&s->registry,s->tasks,1,s->tables,1,s->records,s->capacity);
    fd_table_direct(&s->tables[0].table);
    /* --fd-capacity: fewer records (capacity-boundary tests). */
    if(g_payload_config.fd_capacity>0 && (size_t)g_payload_config.fd_capacity<s->capacity)
        fd_table_limit(&s->tables[0].table,(size_t)g_payload_config.fd_capacity);
    fd_close_queue_init(&s->queue,s->pending,8);
    fd_registry_create(&s->registry,&s->owner);
    fd_registry_publish(&s->registry,s->owner,tid);
    if(g_payload_config.fd_state>=0) {
        struct fd_table *table=fd_registry_table(&s->registry,s->owner);
        int transport=g_payload_config.fd_state;
        int rc=restore_snapshot(table,transport);
        if(!rc)for(size_t i=0;i<table->used;i++) {
            struct fd_record *record=&table->slots[i];
            if(record->fd<0)continue;
            long flags=raw_syscall(__NR_fcntl,record->fd,F_GETFD,0,0,0,0);
            if(record->fd==transport || flags<0 || (flags&FD_CLOEXEC)) { rc=-ESTALE;break; }
            /* Serialized metadata is not permission authority. */
            record->origin=(struct fd_origin){0,FD_ACCESS_UNKNOWN};
            if(g_payload_config.revalidate_file_fds) {
                struct vfs_open_origin observed={0,false};
                if(!vfs_revalidate_regular_fd(record->fd,&observed) && observed.known)
                    record->origin=(struct fd_origin){observed.mount_id,FD_ACCESS_RW};
            }
        }
        raw_syscall(__NR_close,transport,0,0,0,0,0);
        g_payload_config.fd_state=-1;
        if(rc) {
            s->init_error=rc;
            __atomic_store_n(&s->initialized,3,__ATOMIC_RELEASE);
            return rc;
        }
    }
    if(g_payload_config.revalidate_file_fds) {
        /* exec does not carry cwd provenance; re-derive it like file FDs so
         * relative paths keep a known origin. Failure leaves cwd unknown. */
        struct vfs_open_origin cwd;
        if(!vfs_revalidate_cwd(&cwd))s->cwd=cwd;
    }
    int admission=admit_stdio_output(s);
    if(!admission)admission=admit_passed_fds(s);
    if(admission) {
        s->init_error=admission;
        __atomic_store_n(&s->initialized,3,__ATOMIC_RELEASE);
        return admission;
    }
    s->owner_tid=tid;
    s->tgid=raw_syscall(__NR_getpid,0,0,0,0,0,0);
    __atomic_store_n(&s->initialized,2,__ATOMIC_RELEASE);
    return 0;
}
bool fd_runtime_fd_origin(int fd, struct vfs_open_origin *out)
{
    if(!out)return false;
    *out=(struct vfs_open_origin){0,false};
    if(fd<0 || g_payload_config.guard<GUARD_PATHS)return false;
    struct fd_runtime *s=current();
    if(__atomic_load_n(&s->initialized,__ATOMIC_ACQUIRE)!=2)return false;
    lock(s);
    struct fd_table *t=fd_registry_table(&s->registry,s->owner);
    const struct fd_record *r=t?fd_table_get(t,fd):NULL;
    bool ok=r && r->origin.access!=FD_ACCESS_UNKNOWN;
    if(ok)*out=(struct vfs_open_origin){r->origin.mount_id,true};
    unlock(s);
    return ok;
}
void fd_runtime_on_root_rebase(void)
{
    if(g_payload_config.guard<GUARD_PATHS)return;
    struct fd_runtime *s=current();
    if(__atomic_load_n(&s->initialized,__ATOMIC_ACQUIRE)!=2)return;
    lock(s);
    struct fd_table *t=fd_registry_table(&s->registry,s->owner);
    if(t) {
        for(size_t i=0;i<t->used;i++) {
            if(t->slots[i].fd>=0 && t->slots[i].origin.access!=FD_ACCESS_UNKNOWN)
                t->slots[i].origin=(struct fd_origin){0,FD_ACCESS_UNKNOWN};
        }
    }
    s->cwd=(struct vfs_open_origin){0,false};
    unlock(s);
}
long fd_runtime_export(void)
{
    struct fd_runtime *s=current();
    /* FDs other threads create after this snapshot restore as unknown. */
    lock(s);
    struct fd_table *table=fd_registry_table(&s->registry,s->owner);
    size_t size=0;
    long rc=fd_snapshot_size(table,&size);
    long mem=rc?rc:raw_syscall(__NR_mmap,0,(long)size,3,0x22,-1,0);
    if((unsigned long)mem>=(unsigned long)-4095)rc=mem;
    else {
        rc=fd_handoff_create(table,(void *)mem,size);
        raw_syscall(__NR_munmap,mem,(long)size,0,0,0,0);
    }
    unlock(s);
    return rc;
}
/* Under lock: reserve record slots for a creation still in the kernel, so a
 * concurrent creation cannot take them. Returns the reserved count. */
static int room(struct fd_runtime *s,struct fd_table *t,int target,int assign,size_t need)
{
    if(target>=0 && fd_table_get(t,target))need=0;
    if(t->serial>UINT64_MAX-t->capacity && (assign || need))return -EOVERFLOW;
    size_t free_slots=0;
    free_slots=fd_table_free(t);
    if(free_slots<s->reserved+need)return -ENOSPC;
    s->reserved+=need;
    return (int)need;
}
int fd_runtime_mount_access(enum fs_access access[CONFIG_MOUNT_IDS], size_t *count)
{
    const char *v=g_payload_config.mount_access_observe;
    if(!v[0])return -ENODATA;
    size_t n=0;
    for(;n<CONFIG_MAX_BINDS+1 && v[n];n++) {
        if(v[n]!='d' && v[n]!='r' && v[n]!='w')return -EINVAL;
        access[n]=v[n]=='d'?FS_DENY:v[n]=='r'?FS_READ_ONLY:FS_READ_WRITE;
    }
    if(v[n])return -EINVAL;
    size_t configured=n;
    char slots[CONFIG_MAX_MOUNTS];
    int used=mounts_enabled()?mounts_access(slots,CONFIG_MAX_MOUNTS):0;
    for(int i=0;i<used;i++,n++)
        access[n]=slots[i]=='r'?FS_READ_ONLY:slots[i]=='w'?FS_READ_WRITE:FS_DENY;
    struct fs_policy policy={access,configured};
    int valid=fs_policy_validate(&policy,g_payload_config.bind_count);
    if(valid)return valid;
    *count=n;return 0;
}
static int mount_decision(size_t mount, bool known, enum fs_operation operation)
{
    enum fs_access access[CONFIG_MOUNT_IDS];
    size_t count;
    int rc=fd_runtime_mount_access(access,&count);
    if(rc)return rc;
    struct fs_policy policy={access,count};
    return fs_policy_check(&policy,mount,known,operation);
}
int fd_runtime_check_path_mutation(size_t mount, bool known)
{
    if(g_payload_config.guard < GUARD_PATHS)return 0;
    return mount_decision(mount,known,FS_MUTATE);
}
/* File-content and metadata mutations only. No syscall, allocation or path
 * lookup in this check. Kernel still owns the actual IO and access-mode checks.
 * Unknown inherited/imported/non-file FDs have no implicit write grant. */
static int check_fd_mutation(struct fd_table *t, struct fd_runtime *s, long n, long a[6])
{
    if(g_payload_config.guard < GUARD_FILES)return 0;
    int fd;
    switch(n) {
    case __NR_write: case __NR_writev: case __NR_pwrite64:
    case __NR_pwritev: case __NR_pwritev2:
    case __NR_ftruncate: case __NR_fallocate:
    case __NR_fchmod: case __NR_fchown:
    case __NR_fsetxattr: case __NR_fremovexattr:
    case __NR_sendfile: case __NR_vmsplice:
        fd=(int)a[0];break;
    case __NR_tee:
        fd=(int)a[1];break;
    case __NR_copy_file_range: case __NR_splice:
        fd=(int)a[2];break;
    case __NR_faccessat2:
        if(!((unsigned int)a[2]&2))return 0; /* W_OK only, not read visibility. */
        if(((unsigned int)a[2]&~7u) ||
           ((unsigned int)a[3]&~(AT_EACCESS|AT_SYMLINK_NOFOLLOW|AT_EMPTY_PATH)))
            return -EINVAL;
        if(!a[1] || ((const char *)a[1])[0] || !(a[3]&AT_EMPTY_PATH))return 0;
        fd=(int)a[0];break;
    case __NR_utimensat:
        if(a[1])return 0; /* Non-null paths use the PRoot guard. */
        fd=(int)a[0];break;
    case __NR_fchownat:
        if(!a[1] || ((const char *)a[1])[0] || !(a[4]&AT_EMPTY_PATH))return 0;
        fd=(int)a[0];break;
    default:return 0;
    }
    if(fd==AT_FDCWD && (n==__NR_utimensat || n==__NR_fchownat || n==__NR_faccessat2))
        return mount_decision(s->cwd.mount_id,s->cwd.known,FS_MUTATE);
    const struct fd_record *r=fd_table_get(t,fd);
    /* Local socket/eventfd/memfd output, including memfd sizing; never a
     * mount object and never inherited across exec. */
    if(r && r->local_writer)return 0;
    if(n==__NR_write && vfs_vfd_ns_kind(fd)!=VFD_NS_NONE)return 0;
    if((n==__NR_write || n==__NR_writev) && r && r->description &&
       (r->description==s->stdio_output[0] || r->description==s->stdio_output[1]))return 0;
    /* --pass-fd: writes through the caller's FD, as its access mode allows
     * (metadata changes are not FD capabilities: the guest filter refuses
     * them as direct calls too). */
    if(r && r->passed && n!=__NR_fchmod && n!=__NR_fchown &&
       n!=__NR_fsetxattr && n!=__NR_fremovexattr && n!=__NR_utimensat && n!=__NR_fchownat)return 0;
    if(g_payload_config.allow_pipe_output && r && r->pipe_writer &&
       (n==__NR_write || n==__NR_writev || n==__NR_sendfile || n==__NR_splice ||
        n==__NR_tee || n==__NR_vmsplice || n==__NR_copy_file_range))return 0;
    return mount_decision(r?r->origin.mount_id:0,
                          r && r->origin.access!=FD_ACCESS_UNKNOWN,FS_MUTATE);
}
/* Content reads in file access mode. Known file origins follow the mount
 * policy; locally created non-file objects carry a stream grant. Unknown
 * (inherited/imported/exec-restored) FDs are denied unless stream input is
 * explicitly allowed and the kernel object is a pipe, socket or a terminal
 * that answers TCGETS. Invalid FDs keep EBADF ahead of policy. */
static int check_fd_read(struct fd_table *t, int fd)
{
    const struct fd_record *r=fd_table_get(t,fd);
    if(r && (r->stream_reader || r->passed))return 0;
    if(r && r->origin.access!=FD_ACCESS_UNKNOWN)
        return mount_decision(r->origin.mount_id,true,FS_OBSERVE);
    struct stat st;
    long rc=raw_syscall(__NR_fstat,fd,(long)&st,0,0,0,0);
    if(rc<0)return (int)rc;
    if(!g_payload_config.allow_stream_input)return -EACCES;
    unsigned type=st.st_mode&0170000;
    if(type==0010000 || type==0140000)return 0;
    if(type!=0020000)return -EACCES;
    struct termios term;
    return raw_syscall(__NR_ioctl,fd,TCGETS,(long)&term,0,0,0)<0 ? -EACCES : 0;
}
static int check_read_call(struct fd_table *t, long n, long a[6])
{
    if(g_payload_config.guard != GUARD_READS)return 0;
    switch(n) {
    case __NR_read: case __NR_readv: case __NR_pread64:
    case __NR_preadv: case __NR_preadv2:
    case __NR_splice: case __NR_tee: case __NR_copy_file_range:
    case __NR_fgetxattr: case __NR_flistxattr:
        return check_fd_read(t,(int)a[0]);
    case __NR_sendfile:
        return check_fd_read(t,(int)a[1]);
    case __NR_mmap:
        /* Private file mappings read content too, not just shared ones. */
        return (a[3]&MAP_ANONYMOUS) ? 0 : check_fd_read(t,(int)a[4]);
    case __NR_readlinkat:
        /* Empty path reads the target of an O_PATH symlink FD itself. */
        if(!a[1] || ((const char *)a[1])[0])return 0;
        return check_fd_read(t,(int)a[0]);
    default:return 0;
    }
}

/* Only audited fcntl families are admitted in file-mutation mode. Advisory
 * locks do not grant content access: known visible sources may lock, while
 * access mode and flock validation remain the kernel's responsibility. */
static int check_fcntl(struct fd_table *t, long a[6])
{
    if(g_payload_config.guard < GUARD_FILES)return 0;
    enum fs_operation operation;
    switch(a[1]) {
    case F_DUPFD: case F_DUPFD_CLOEXEC: case F_GETFD: case F_SETFD:
    case F_GETFL: case F_GETOWN: case F_GETOWN_EX: case F_GETSIG:
    case F_GETLEASE: case F_GET_SEALS:
    case F_GETPIPE_SZ: case F_SETPIPE_SZ:
    case F_GET_RW_HINT: case F_GET_FILE_RW_HINT:
        return 0;
    case F_SETFL:
        /* Async signal ownership/notification is not admitted in this mode. */
        return a[2]&O_ASYNC ? -EOPNOTSUPP : 0;
    case F_GETLK: case F_SETLK: case F_SETLKW:
    case F_OFD_GETLK: case F_OFD_SETLK: case F_OFD_SETLKW:
        operation=FS_OBSERVE;break;
    case F_SET_RW_HINT: case F_SET_FILE_RW_HINT:
        operation=FS_MUTATE;break;
    default:
        /* Includes lease/notification/owner setters, seal mutation and new
         * commands; no kernel call or user-pointer access before rejection. */
        return -EOPNOTSUPP;
    }
    const struct fd_record *r=fd_table_get(t,(int)a[0]);
    if(r && r->passed)return 0; /* (locks and hints on the caller's FD) */
    return mount_decision(r?r->origin.mount_id:0,
                          r && r->origin.access!=FD_ACCESS_UNKNOWN,operation);
}

/* ioctl numbers do not describe their effects (nor all affected FDs).
 * Keep a small explicit command/type set in file-mutation mode. Never infer
 * safety from _IOC_READ/_IOC_WRITE: those bits describe argument copying. */
static int check_ioctl(struct fd_table *t, long a[6])
{
    if(g_payload_config.guard < GUARD_FILES)return 0;
    unsigned request=(unsigned)a[1];
    switch(request) {
    case FIOCLEX: case FIONCLEX: case FIONBIO:
        return 0; /* Generic descriptor/status controls; CLOEXEC tracked below. */
    case TIOCGPTPEER:
        return -ENOSYS; /* Existing unsupported FD-creation contract. */
    case FS_IOC_SETFLAGS: case FS_IOC_SETVERSION: case FS_IOC_FSSETXATTR: {
        const struct fd_record *r=fd_table_get(t,(int)a[0]);
        int rc=mount_decision(r?r->origin.mount_id:0,
                             r && r->origin.access!=FD_ACCESS_UNKNOWN,FS_MUTATE);
        if(rc)return rc;
        break;
    }
    case FS_IOC_GETFLAGS: case FS_IOC_GETVERSION: case FS_IOC_FSGETXATTR:
    case FIONREAD: case TCGETS: case TIOCGWINSZ: case TIOCGPGRP:
        break;
    default:
        /* Includes clone/dedupe's embedded descriptors, terminal injection,
         * device-specific mutations and unknown/new command numbers. */
        return -EOPNOTSUPP;
    }
    struct stat st;
    long rc=raw_syscall(__NR_fstat,a[0],(long)&st,0,0,0,0);
    if(rc<0)return rc;
    unsigned type=st.st_mode&0170000;
    if(request==FIONREAD) {
        if(type==0100000 || type==0010000 || type==0140000)return 0;
    } else if(request!=TCGETS && request!=TIOCGWINSZ && request!=TIOCGPGRP) {
        return type==0100000 || type==0040000 ? 0 : -EOPNOTSUPP;
    }
    /* Require a character FD with a successful native terminal query. */
    if(type!=0020000)return -EOPNOTSUPP;
    struct termios term;
    rc=raw_syscall(__NR_ioctl,a[0],TCGETS,(long)&term,0,0,0);
    return rc<0 ? (int)rc : 0;
}

static int mapping_range(long address, long length, uintptr_t *end)
{
    size_t page=0;
    for(size_t i=0;i+1<g_payload_config.guest_auxv_bytes/sizeof(uint64_t) &&
                      i+1<CONFIG_AUXV_PAIRS*2;i+=2)
        if(g_payload_config.guest_auxv[i]==AT_PAGESZ)page=g_payload_config.guest_auxv[i+1];
    if(!page || (page&(page-1)))return -EOPNOTSUPP;
    uintptr_t begin=(uintptr_t)address, len=(uintptr_t)length;
    if(begin&(page-1))return -EINVAL;
    if(!len || len>UINTPTR_MAX-(page-1))return -EINVAL;
    len=(len+page-1)&~(page-1);
    if(begin>UINTPTR_MAX-len)return -EINVAL;
    *end=begin+len;return 0;
}
/* All admitted shared file mappings require mutation rights even when first
 * mapped read-only; later mprotect cannot introduce an unchecked file writer.
 * Private/COW and anonymous mappings cannot write back to a file. */
/* Not inlined: its guard copy (about 2 KiB) must not sit in every call's
 * dispatch frame on a small spawn stack. */
__attribute__((noinline))
static long guarded_mapping(struct fd_runtime *s, struct fd_table *t, long n, long a[6])
{
    /* vfork shares VM but uses a private FD arena. Do not publish divergent
     * mapping records until shared-VM lifecycle accounting exists. Threads
     * share primary's records under the metadata lock. */
    if(s!=&primary)return -EOPNOTSUPP;
    if(n==__NR_pkey_mprotect)return -ENOSYS;
    if(n==__NR_mremap) {
        long result=dispatch_syscall(n,a);
        /* Remap/alias flags need no incorrect address inference: discard all
         * admissions after success; subsequent upgrades must fail closed. */
        if((unsigned long)result<(unsigned long)-4095)s->mappings.count=0;
        return result;
    }
    if(n==__NR_mprotect && !a[1])return dispatch_syscall(n,a);
    uintptr_t end;
    int rc=mapping_range(n==__NR_mmap?0:a[0],a[1],&end);
    if(rc)return rc;
    if(n==__NR_mmap) {
        unsigned long type=(unsigned long)a[3]&MAP_TYPE;
        if(type!=MAP_PRIVATE && type!=MAP_SHARED && type!=MAP_SHARED_VALIDATE)return -EINVAL;
        if(!(a[3]&MAP_ANONYMOUS) && type!=MAP_PRIVATE) {
            const struct fd_record *r=fd_table_get(t,(int)a[4]);
            /* A local memfd has no mount backing; the kernel refuses sockets. */
            rc=r && (r->local_writer || r->passed) ? 0 : mount_decision(r?r->origin.mount_id:0,
                             r && r->origin.access!=FD_ACCESS_UNKNOWN,FS_MUTATE);
            if(rc)return rc;
            /* The legacy executable-file fallback produces an anonymous copy,
             * which must not silently replace shared-file semantics here. */
            if(a[2]&PROT_EXEC)return -EOPNOTSUPP;
        }
        /* One possible new disjoint interval. Reserve before changing VM. */
        if(s->mappings.count==VM_WRITE_REGIONS)return -ENOSPC;
        long result=dispatch_syscall(n,a);
        if((unsigned long)result<(unsigned long)-4095) {
            uintptr_t finish;
            rc=mapping_range(result,a[1],&finish);
            if(rc || vm_write_add(&s->mappings,(uintptr_t)result,finish))
                s->mappings.count=0; /* Cannot grant using incomplete metadata. */
        }
        return result;
    }
    if(n==__NR_munmap) {
        struct vm_write_guard next=s->mappings;
        rc=vm_write_remove(&next,(uintptr_t)a[0],end);
        if(rc)return rc; /* A split may require one additional interval. */
        long result=dispatch_syscall(n,a);
        if(result==0)s->mappings=next;
        return result;
    }
    /* Executable upgrades also patch instructions, so they need admitted VM. */
    if((n==__NR_mprotect && (a[2]&(PROT_WRITE|PROT_EXEC))) ||
       (n==__NR_madvise && a[2]==MADV_REMOVE))
        if(!vm_write_covers(&s->mappings,(uintptr_t)a[0],end))return -EACCES;
    return dispatch_syscall(n,a);
}
/* The kernel result is returned unchanged. The number is announced before the
 * kernel can release it; only the generation observed then is withdrawn. */
static long close_descriptor(struct fd_runtime *s,struct fd_table *t,int fd)
{
    if(fd<0)return -EBADF;
    lock(s);
    const struct fd_record *r=fd_table_get(t,fd);
    uint64_t generation=r?r->generation:0;
    announce_close(s,fd,generation);
    int slot=generation?closing_index(s,0,0):-1;
    if(slot>=0)s->closing[slot]=(struct closing_fd){fd,generation};
    /* No free tracking slot: concurrent closes of this number stay announced. */
    else if(generation) { announce_close(s,fd,0);s->untracked++; }
    unlock(s);
    vfs_vfd_close(fd);
    long result=raw_syscall(__NR_close,fd,0,0,0,0,0);
    if(!generation)return result;
    lock(s);
    if(slot>=0)s->closing[slot]=(struct closing_fd){0,0};
    else s->untracked--;
    if(result==0 || result==-EBADF)fd_table_close_generation(t,fd,generation);
    else {
        /* Uncertain kernel effect: never keep authority or grants on a number
         * that may already be released and reused. */
        struct fd_record *live=(struct fd_record *)fd_table_get(t,fd);
        if(live && live->generation==generation) {
            live->origin=(struct fd_origin){0,FD_ACCESS_UNKNOWN};
            live->description=0;
            live->pipe_writer=live->stream_reader=live->local_writer=0;
        }
    }
    unlock(s);
    return result;
}
/* Under lock after kernel success. A number another thread announced closed
 * while the call ran is recorded as unknown, without provenance or grants. */
static int record(struct fd_runtime *s,struct fd_table *t,long n,long a[6],long result,
                  uint64_t since,int create,int pair,int setfd,int ioctl_setfd,
                  unsigned long openat2_flags,struct vfs_open_origin opened,
                  uint64_t source_generation)
{
    int rc;
    int local_output=g_payload_config.allow_local_output && g_payload_config.guard >= GUARD_FILES;
    if(pair) {
        /* Read only after kernel success; same address space for all threads. */
        const int *fds=(const int *)a[n==__NR_pipe2?0:3];
        int cloexec=!!(a[1]&O_CLOEXEC);
        for(int i=0;i<2;i++) {
            int fd=fds[i];
            if(reused_since(s,fd,since)) {
                rc=fd_table_import_unknown(t,fd,cloexec);
                if(rc)return rc;
                continue;
            }
            rc=(i==1 && n==__NR_pipe2 && g_payload_config.allow_pipe_output &&
                g_payload_config.guard >= GUARD_FILES)?
                fd_table_open_pipe_writer(t,fd,cloexec):
                fd_table_open(t,fd,(struct fd_origin){0,FD_ACCESS_UNKNOWN},cloexec);
            /* Non-file objects created here hold no mount content. */
            if(!rc)rc=fd_table_grant_stream(t,fd);
            if(!rc && n==__NR_socketpair && local_output)rc=fd_table_grant_local_writer(t,fd);
            if(rc)return rc;
        }
        return 0;
    }
    if(create) {
        /* MFD_CLOEXEC is bit 0, unlike O_CLOEXEC/EFD_CLOEXEC. */
        int cloexec=n==__NR_openat2?!!(openat2_flags&O_CLOEXEC):(n==__NR_pidfd_open || n==__NR_pidfd_getfd)?1:n==__NR_accept?0:(n==__NR_accept4 || n==__NR_signalfd4)?!!(a[3]&O_CLOEXEC):
            n==__NR_memfd_create?!!(a[1]&1):
            (n==__NR_epoll_create1 || n==__NR_inotify_init1)?!!(a[0]&O_CLOEXEC):
            (n==__NR_eventfd2 || n==__NR_timerfd_create || n==__NR_socket)?!!(a[1]&O_CLOEXEC):!!(a[2]&O_CLOEXEC);
        if(n==__NR_pidfd_getfd || reused_since(s,(int)result,since))
            return fd_table_import_unknown(t,(int)result,cloexec);
        /* Existing root/bind configuration is writable. This is a source
         * tag, not O_ACCMODE or permission enforcement; unknown anchors,
         * imported FDs and exec restore deliberately remain UNKNOWN. */
        rc=fd_table_open(t,(int)result,(struct fd_origin){opened.mount_id,
                         opened.known?FD_ACCESS_RW:FD_ACCESS_UNKNOWN},cloexec);
        int stream=n==__NR_memfd_create || n==__NR_eventfd2 || n==__NR_epoll_create1 ||
            n==__NR_timerfd_create || n==__NR_socket || n==__NR_accept || n==__NR_accept4 ||
            n==__NR_inotify_init1 || n==__NR_signalfd4;
        if(!rc && stream)rc=fd_table_grant_stream(t,(int)result);
        if(!rc && local_output && (n==__NR_socket || n==__NR_accept || n==__NR_accept4 ||
                                   n==__NR_eventfd2 || n==__NR_memfd_create))
            rc=fd_table_grant_local_writer(t,(int)result);
        return rc;
    }
    if(setfd)return fd_table_set_cloexec(t,(int)a[0],ioctl_setfd?(unsigned)a[1]==FIOCLEX:!!(a[2]&FD_CLOEXEC));
    int cloexec=n==__NR_dup3?!!(a[2]&O_CLOEXEC):n==__NR_fcntl && a[1]==F_DUPFD_CLOEXEC;
    /* The kernel copied whatever the source number named at that time. A
     * recorded source closed by another thread is not announced (no creation
     * can take its number), so also require the very record seen before the
     * call: any close and reuse of the number changes its generation. */
    const struct fd_record *source=fd_table_get(t,(int)a[0]);
    if(!source || !source_generation || source->generation!=source_generation ||
       in_transition(s,(int)a[0],source->generation) ||
       reused_since(s,(int)a[0],since) || reused_since(s,(int)result,since))
        return fd_table_import_unknown(t,(int)result,cloexec);
    return fd_table_dup(t,(int)a[0],(int)result,cloexec);
}
/* Admitted by the object a number names and never blocking: these run
 * while the lock is held, so no close or dup3 (both announce under it) can
 * swap the object between check and call. Content IO may block and keeps
 * the kernel's own access-mode check instead. -1: not such a call. */
static int held_fd(long n,const long a[6])
{
    if(g_payload_config.guard < GUARD_FILES)return -1;
    int fd=(int)a[0];
    switch(n) {
    case __NR_fchmod: case __NR_fchown: case __NR_ftruncate: case __NR_fallocate:
    case __NR_fsetxattr: case __NR_fremovexattr:
        break;
    case __NR_utimensat:
        if(a[1])return -1;
        break;
    case __NR_fchownat:
        if(!a[1] || ((const char *)a[1])[0] || !(a[4]&AT_EMPTY_PATH))return -1;
        break;
    case __NR_faccessat2:
        if(!a[1] || ((const char *)a[1])[0] || !(a[3]&AT_EMPTY_PATH))return -1;
        break;
    case __NR_ioctl:
        if((unsigned)a[1]!=FS_IOC_SETFLAGS && (unsigned)a[1]!=FS_IOC_SETVERSION &&
           (unsigned)a[1]!=FS_IOC_FSSETXATTR)return -1;
        break;
    case __NR_fcntl:
        if(a[1]!=F_SET_RW_HINT && a[1]!=F_SET_FILE_RW_HINT)return -1;
        break;
    default:
        return -1;
    }
    return fd<0?-1:fd;
}
/* Under the lock: wait while the record at fd is being closed or replaced
 * (the kernel may already hold another object there). Returns locked; 0,
 * or -EACCES when the transition does not settle (no known origin). */
static int settle(struct fd_runtime *s,struct fd_table *t,int fd)
{
    for(int spins=0;;spins++) {
        const struct fd_record *r=fd_table_get(t,fd);
        if(!r || !in_transition(s,fd,r->generation))return 0;
        if(spins==1000)return -EACCES;
        unlock(s);
        raw_syscall(__NR_sched_yield,0,0,0,0,0,0);
        lock(s);
    }
}

long fd_runtime_dispatch(long n,long a[6])
{
    struct fd_runtime *s=current();
    int rc=start(s);if(rc)return rc;
    struct fd_table *t=fd_registry_table(&s->registry,s->owner);
    /* No request/context ownership model exists for asynchronous IO. Deny
     * the whole family before reading guest structures or reaching the kernel,
     * including operations on inherited rings/contexts. Slow routing alone
     * does not authorize an iocb's FD or protect its completion lifetime. */
    if(g_payload_config.guard >= GUARD_FILES) {
        switch(n) {
        case __NR_io_setup: case __NR_io_destroy:
        case __NR_io_submit: case __NR_io_cancel:
        case __NR_io_getevents: case __NR_io_pgetevents:
        case __NR_io_uring_setup: case __NR_io_uring_enter: case __NR_io_uring_register:
            return -ENOSYS;
        }
    }
    /* Per-message pathname destinations would each need translation; refuse
     * them in guarded modes rather than let raw guest paths reach the host.
     * Connected and abstract/non-UNIX destinations keep native behavior. */
    if(n==__NR_sendmmsg && g_payload_config.mount_access_observe[0] && a[1]) {
        unsigned count=(unsigned)a[2]>1024?1024:(unsigned)a[2];
        for(unsigned i=0;i<count;i++) {
            const unsigned char *entry=(const unsigned char *)a[1]+i*64ul;
            const unsigned char *name;int length;
            memcpy(&name,entry,sizeof(name));memcpy(&length,entry+8,sizeof(length));
            if(name && length>2 && name[0]==1 && name[1]==0 && name[2])return -EOPNOTSUPP;
        }
    }
    /* Not bridged: the raw guest path would reach the host and reveal
     * existence/identity of hidden names. Handles have no read model. */
    if(g_payload_config.guard == GUARD_READS && n==__NR_name_to_handle_at)return -ENOSYS;
    if(n==__NR_prctl && a[0]==PR_ELF_FD_QUERY) {
        /* Diagnostic only: decision for a supplied mount ID, not an FD grant. */
        if(a[1]==6) {
            return mount_decision((size_t)a[2],true,(enum fs_operation)a[3]);
        }
        long value=-EINVAL;
        lock(s);
        const struct fd_record *r=fd_table_get(t,(int)a[2]);
        if(a[1]==0) { value=(long)fd_table_live(t); }
        else if(!r)value=-ENOENT;
        else if(a[1]==1)value=r->generation;
        else if(a[1]==2)value=r->description;
        else if(a[1]==3)value=r->cloexec;
        else if(a[1]==4)value=r->origin.mount_id;
        else if(a[1]==5)value=r->origin.access;
        unlock(s);
        return value;
    }
    /* advice is an int in the kernel ABI. Normalize before deciding whether
     * MADV_REMOVE needs mapping authorization; high bits cannot hide a punch. */
    if(n==__NR_madvise)a[2]=(int)a[2];
    /* Linux consumes unsigned int cmd. Normalize before both authorization
     * and FD-event classification, or high bits can hide dup/setfd effects. */
    if(n==__NR_fcntl)a[1]=(unsigned int)a[1];
    /* Checks read shared metadata under the lock; they issue only
     * non-blocking kernel queries (fstat, TCGETS). Content sources, including
     * private file mappings, come before mapping or destination checks. */
    lock(s);
    int held=held_fd(n,a);
    rc=held>=0?settle(s,t,held):0;
    if(!rc)rc=check_read_call(t,n,a);
    if(!rc && g_payload_config.guard >= GUARD_FILES &&
       (n==__NR_mmap || n==__NR_mprotect || n==__NR_munmap || n==__NR_mremap ||
        n==__NR_pkey_mprotect || (n==__NR_madvise && a[2]==MADV_REMOVE))) {
        /* Address-space changes and their admission records stay atomic. */
        long result=guarded_mapping(s,t,n,a);
        unlock(s);
        return result;
    }
    if(!rc && n==__NR_fcntl)rc=check_fcntl(t,a);
    if(!rc)rc=check_fd_mutation(t,s,n,a);
    if(!rc && n==__NR_ioctl)rc=check_ioctl(t,a);
    if(rc<0) { unlock(s);return rc; }
    if(held>=0) {
        long result;
        if(vfs_handles_syscall(n)) {
            struct vfs_path_context context={.cwd=s->cwd,.fd={held,AT_FDCWD}};
            const struct fd_record *r=fd_table_get(t,held);
            if(r && r->origin.access!=FD_ACCESS_UNKNOWN)
                context.directory[0]=(struct vfs_open_origin){r->origin.mount_id,true};
            result=vfs_context_syscall(n,a,&context);
        } else result=dispatch_syscall(n,a);
        unlock(s);
        return result;
    }
    if(n==__NR_getdents64 && g_payload_config.guard == GUARD_READS) {
        const struct fd_record *r=fd_table_get(t,(int)a[0]);
        if(r && r->passed) { unlock(s);return dispatch_syscall(n,a); } /* the caller's directory */
        struct vfs_open_origin anchor={0,false};
        if(r && r->origin.access!=FD_ACCESS_UNKNOWN)
            anchor=(struct vfs_open_origin){r->origin.mount_id,true};
        unlock(s);
        return vfs_getdents_visible((int)a[0],(void *)a[1],(unsigned int)a[2],&anchor);
    }
    if(n==__NR_chdir || n==__NR_fchdir || n==__NR_getcwd) {
        struct vfs_open_origin anchor=s->cwd,next={0,false};
        if(n==__NR_fchdir) {
            anchor=(struct vfs_open_origin){0,false};
            const struct fd_record *r=fd_table_get(t,(int)a[0]);
            if(r && r->origin.access!=FD_ACCESS_UNKNOWN)
                anchor=(struct vfs_open_origin){r->origin.mount_id,true};
        }
        unlock(s);
        long result=vfs_cwd(n,a,&anchor,&next);
        if(result>=0 && n!=__NR_getcwd) { lock(s);s->cwd=next;unlock(s); }
        return result;
    }
    unlock(s);
    /* No partial support for lifecycle or alternate FD creation in this mode. */
    switch(n) {
    case __NR_clone:
        /* Fork-like generic syscall(__NR_clone, flags, NULL, ...) (e.g.
         * bubblewrap's raw_clone with CLONE_NEW*): route through dispatch.c's
         * clone_entry_prepare/finish so Stage 4 namespace domains and FD
         * runtime observers both run cleanly. Thread/vfork/shared-VM clones
         * without a dedicated clone stub remain -ENOSYS. */
        if (a[1] == 0 && !(a[0] & (CLONE_VM | CLONE_VFORK | CLONE_THREAD)))
            return dispatch_syscall(n, a);
        return -ENOSYS;
    case __NR_clone3:
    case __NR_close_range:
#define FD_UNSUPPORTED(n) case n:
#include "fd_unsupported_syscalls.inc"
#undef FD_UNSUPPORTED
        return -ENOSYS;
    case __NR_unshare:
        if (g_payload_config.guard >= GUARD_FILES || !a[0] || (a[0] & 0x400L /* CLONE_FILES */))
            return -ENOSYS;
        break;
#ifdef __NR_seccomp
    case __NR_seccomp:
        /* Under GUARD_FILES (or for FD-creating NEW_LISTENER), keep seccomp
         * denied; under GUARD_PATHS route non-FD filter install/probes and
         * action-avail queries to user-space seccomp_emu. */
        if (g_payload_config.guard >= GUARD_FILES)
            return -ENOSYS;
        if (a[0] == 1 /* SECCOMP_SET_MODE_FILTER */ &&
            !(a[1] & 8L /* SECCOMP_FILTER_FLAG_NEW_LISTENER */))
            break;
        if (a[0] == 2 /* SECCOMP_GET_ACTION_AVAIL */ && !a[1] && a[2])
            break;
        return -ENOSYS;
#endif
    }
    /* TIOCGPTPEER returns a new FD; keep it unsupported under file/read
     * guards (guard >= GUARD_FILES), and track it as a creator otherwise so
     * dispatch.c can emulate it when host kernels/LSMs reject it. */
    if(n==__NR_ioctl && (unsigned)a[1]==TIOCGPTPEER && g_payload_config.guard>=GUARD_FILES)return -ENOSYS;
    if(n==__NR_close)return close_descriptor(s,t,(int)a[0]);
    unsigned long openat2_flags=0,openat2_mode=0,openat2_resolve=0;
    if(n==__NR_openat2) {
        /* Snapshot before use. Never silently discard resolve flags. */
        if(a[3]!=24)return -ENOSYS;
        if(!a[2])return -EFAULT;
        uint64_t how[3];memcpy(how,(void *)a[2],sizeof(how));
        if(how[2]==(0x10u|0x02u))
            return -ENOSYS; /* RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS: let callers (e.g. bwrap) fall back to openat */
        int in_root_ok = (g_payload_config.guard < GUARD_FILES) && how[2]==0x10u &&
            (g_payload_config.mode == CONFIG_MODE_CONTAINER ||
             ((how[0] & (O_PATH|O_NOFOLLOW)) != (O_PATH|O_NOFOLLOW)));
        int plain_ok = (g_payload_config.guard < GUARD_FILES) && how[2]==0 &&
            !(how[0] & O_PATH);
        int restricted_ok = (how[2]==0 || how[2]==8) && !how[1] &&
            !(how[0] & ~(uint64_t)(O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)) &&
            (how[0] & (O_PATH|O_NOFOLLOW))==(O_PATH|O_NOFOLLOW);
        if(!in_root_ok && !plain_ok && !restricted_ok)
            return -EOPNOTSUPP;
        openat2_flags=how[0];openat2_mode=how[1];openat2_resolve=how[2];
    }
    int duplicate=n==__NR_dup || n==__NR_dup3 ||
        (n==__NR_fcntl && (a[1]==F_DUPFD || a[1]==F_DUPFD_CLOEXEC));
    int ioctl_setfd=n==__NR_ioctl && ((unsigned)a[1]==FIOCLEX || (unsigned)a[1]==FIONCLEX);
    int setfd=(n==__NR_fcntl && a[1]==F_SETFD) || ioctl_setfd;
    int create=n==__NR_openat2 || n==__NR_openat || n==__NR_memfd_create || n==__NR_eventfd2 ||
        n==__NR_epoll_create1 || n==__NR_timerfd_create || n==__NR_socket ||
        n==__NR_accept || n==__NR_accept4 || n==__NR_inotify_init1 ||
        n==__NR_pidfd_open || n==__NR_pidfd_getfd ||
        (n==__NR_signalfd4 && (int)a[0]==-1) ||
        (n==__NR_ioctl && (unsigned)a[1]==TIOCGPTPEER);
    /* signalfd4 with an existing FD updates its mask, not its identity/flags.
     * Let the kernel validate it without requiring a new metadata slot. */
    int pair=n==__NR_pipe2 || n==__NR_socketpair;
    int execute=n==__NR_execve || n==__NR_execveat;
    int receive=n==__NR_recvmsg || n==__NR_recvmmsg;
    if(!create && !pair && !duplicate && !setfd && !receive && !execute) {
        if(vfs_handles_syscall(n)) {
            struct vfs_path_context context={.fd={(int)a[n==__NR_symlinkat?1:0],AT_FDCWD}};
            if(n==__NR_linkat || n==__NR_renameat || n==__NR_renameat2)
                context.fd[1]=(int)a[2];
            lock(s);
            context.cwd=s->cwd;
            for(size_t i=0;i<2;i++) {
                if(context.fd[i]==AT_FDCWD)continue;
                const struct fd_record *r=fd_table_get(t,context.fd[i]);
                if(r && r->origin.access!=FD_ACCESS_UNKNOWN)
                    context.directory[i]=(struct vfs_open_origin){r->origin.mount_id,true};
            }
            unlock(s);
            return vfs_context_syscall(n,a,&context);
        }
        return dispatch_syscall(n,a);
    }
    if(execute) {
        struct vfs_path_context context={.fd={AT_FDCWD,AT_FDCWD}};
        lock(s);
        context.cwd=s->cwd;
        if(n==__NR_execveat && (int)a[0]!=AT_FDCWD) {
            context.fd[0]=(int)a[0];
            const struct fd_record *r=fd_table_get(t,context.fd[0]);
            if(r && r->origin.access!=FD_ACCESS_UNKNOWN)
                context.directory[0]=(struct vfs_open_origin){r->origin.mount_id,true};
            /* fexecve loads the FD's object without any path check: under
             * the read guard it needs a known file origin the policy can
             * read (stream allowances do not cover program content). */
            if(g_payload_config.guard == GUARD_READS && a[1] && !((const char *)a[1])[0] &&
               (a[4]&AT_EMPTY_PATH)) {
                int settled=settle(s,t,context.fd[0]);
                r=fd_table_get(t,context.fd[0]);
                int denied=settled || !r || r->origin.access==FD_ACCESS_UNKNOWN ||
                    mount_decision(r->origin.mount_id,true,FS_OBSERVE)<0;
                if(denied) { unlock(s);return -EACCES; }
                /* Exec runs the object checked here, not whatever the number
                 * names later: a private copy, made before unlocking. */
                long flags=raw_syscall(__NR_fcntl,context.fd[0],F_GETFD,0,0,0,0);
                long pin=flags<0?flags:raw_syscall(__NR_fcntl,context.fd[0],F_DUPFD_CLOEXEC,256,0,0,0);
                if(pin<0) { unlock(s);return pin; }
                context.pinned=(int)pin;
                context.pinned_cloexec=(int)(flags&FD_CLOEXEC);
            }
        }
        unlock(s);
        long result=vfs_execve_context(n,a,&context);
        if(context.pinned)raw_syscall(__NR_close,context.pinned,0,0,0,0,0);
        return result;
    }
    if(receive) {
        struct fd_receive_sync sync={s,lock_callback,unlock_callback,&s->reserved};
        return n==__NR_recvmsg?fd_receive_message(t,a,&sync):fd_receive_messages(t,a,&sync);
    }
    /* Reserve, snapshot and announce under the lock; run the (possibly
     * blocking) kernel call unlocked; record under the lock with reuse checks. */
    lock(s);
    int reserved=room(s,t,n==__NR_dup3?(int)a[1]:setfd?(int)a[0]:-1,!setfd,pair?2:1);
    if(reserved<0) { unlock(s);return reserved; }
    struct vfs_open_origin opened={0,false},anchor=s->cwd;
    if((n==__NR_openat || n==__NR_openat2) && (int)a[0]!=AT_FDCWD) {
        anchor=(struct vfs_open_origin){0,false};
        const struct fd_record *directory=fd_table_get(t,(int)a[0]);
        if(directory && directory->origin.access!=FD_ACCESS_UNKNOWN)
            anchor=(struct vfs_open_origin){directory->origin.mount_id,true};
    }
    /* dup3 replaces its target atomically; announce it like a close and
     * keep the number in transition until the replacement is recorded. */
    int replacing=-1,replacing_untracked=0;
    if(n==__NR_dup3 && (int)a[0]!=(int)a[1]) {
        const struct fd_record *target=fd_table_get(t,(int)a[1]);
        uint64_t generation=target?target->generation:0;
        announce_close(s,(int)a[1],generation);
        if(generation) {
            replacing=closing_index(s,0,0);
            if(replacing>=0)s->closing[replacing]=(struct closing_fd){(int)a[1],generation};
            else { announce_close(s,(int)a[1],0);s->untracked++;replacing_untracked=1; }
        }
    }
    /* The record the kernel's copy must match; 0 (none or mid-change)
     * makes the copy unknown. */
    uint64_t since=s->close_epoch,source_generation=0;
    if(duplicate) {
        const struct fd_record *source=fd_table_get(t,(int)a[0]);
        if(source && !in_transition(s,(int)a[0],source->generation))
            source_generation=source->generation;
    }
    unlock(s);
    long result;
    if(n==__NR_openat2) {
        if(openat2_resolve==8)
            result=vfs_open_beneath((int)a[0],(const char *)a[1],openat2_flags,&anchor,&opened);
        else if(openat2_resolve==0x10u)
            result=vfs_open_in_root((int)a[0],(const char *)a[1],openat2_flags,openat2_mode,&anchor,&opened);
        else {
            /* resolve=0 adds no traversal constraints. Route through the guest
             * path backend, including absolute paths and bindings; never send
             * the guest spelling directly to the host. */
            long open_args[6]={a[0],a[1],openat2_flags,openat2_mode,0,0};
            result=vfs_openat(open_args,&anchor,&opened);
        }
    } else if(n==__NR_openat)result=vfs_openat(a,&anchor,&opened);
    else result=dispatch_syscall(n,a);
    lock(s);
    s->reserved-=(size_t)reserved;
    if(replacing>=0)s->closing[replacing]=(struct closing_fd){0,0};
    if(replacing_untracked)s->untracked--;
    rc=result<0?0:record(s,t,n,a,result,since,create,pair,setfd,ioctl_setfd,
                         openat2_flags,opened,source_generation);
    unlock(s);
    /* The reservation guarantees capacity/serial for the recording above. */
    if(rc)return rc;
    return result;
}
