/* SPDX-License-Identifier: MIT */
/* Internal interface shared across vdev_core.c, vdev_binder.c, and
 * vdev_compat32.c. External callers use include/vdev.h only. */
#ifndef SVBOX_VDEV_INTERNAL_H
#define SVBOX_VDEV_INTERNAL_H

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include "syscall_nums.h"
#include "config.h"
#include "fake_ids.h"
#include "hook_runtime.h"
#include "payload_util.h"
#include "vdev.h"
#include "vdev_proto.h"
#include "net_proto.h"

#define AF_UNIX_          SV_AF_UNIX
#define SOCK_STREAM_      SV_SOCK_STREAM
#define SOCK_CLOEXEC_     SV_SOCK_CLOEXEC
#define SOL_SOCKET_       SV_SOL_SOCKET
#define SCM_RIGHTS_       SV_SCM_RIGHTS
#define MSG_DONTWAIT_     SV_MSG_DONTWAIT
#define MSG_NOSIGNAL_     SV_MSG_NOSIGNAL
#define MSG_CMSG_CLOEXEC_ SV_MSG_CMSG_CLOEXEC
#define PROT_READ_        SV_PROT_READ
#define PROT_WRITE_       SV_PROT_WRITE
#define MAP_SHARED_       SV_MAP_SHARED
#define MAP_PRIVATE_      SV_MAP_PRIVATE
#define MAP_ANONYMOUS_    SV_MAP_ANONYMOUS

#define VDEV_MAX_OPEN        32
#define VDEV_MAX_DUP_FDS     16
#define VDEV_INIT_THREADS    256
#define VDEV_MAX_THREADS     4096
#define VDEV_BWR_STACK_CAP   8192u
#define VDEV_BWR_SCRATCH_CAP 262144u
#define VDEV_FDA_SLOTS       512u

struct vdev_thread_chan {
    int32_t tid;
    int32_t pid;
    int32_t rpc_fd;
    int32_t used;
    uint8_t *bwr_scratch; /* lazily cached 256 KiB scratch buffer for large BWR calls */
};

/* Per-transaction BINDER_TYPE_FDA file descriptors owned by the binder driver
 * until userspace frees the transaction buffer via BC_FREE_BUFFER. */
struct vdev_fda_entry {
    uint64_t buf_ptr;
    uint32_t fd_count;
    int32_t  fds[VDEV_MAX_FDS];
};

struct vdev_drm_gem_entry {
    uint32_t handle;
    int32_t  fd;
};

#define VDEV_DRM_GEM_CAP 512u

struct vdev_open_slot {
    int32_t active;
    int32_t vdev_idx;
    int32_t fd;          /* guest-visible notify socket FD */
    int32_t memfd;       /* backing shared memfd from daemon, or -1 */
    uint32_t proc_id;
    uint32_t major;
    uint32_t minor;
    uint32_t memfd_size;
    int32_t owner_pid;
    uint64_t map_base;
    uint64_t map_len;
    struct vdev_thread_chan *threads;
    uint32_t threads_cap;
    struct vdev_fda_entry *fda_entries;
    struct vdev_drm_gem_entry *drm_gems;
    uint32_t drm_gems_cap;
    uint32_t drm_next_handle;
    int32_t dup_fds[VDEV_MAX_DUP_FDS];
    uint32_t dup_count;
};

/* Shared core helpers (vdev_core.c). */
void vdev_lock(void);
void vdev_unlock(void);
void vdev_fill_chr_stat(struct stat *st, uint32_t major, uint32_t minor);
long vdev_send_msg(int fd, uint32_t op, uint32_t proc_id, uint64_t arg0, uint64_t arg1,
                   const void *payload, uint32_t len, const int *fds, uint32_t fd_count);
long vdev_recv_msg(int fd, struct vdev_hdr *hdr, void *payload, uint32_t cap,
                   int *out_fds, uint32_t max_fds, uint32_t *got_fds);
int vdev_get_thread_rpc_fd_ex(struct vdev_open_slot *slot, int32_t *out_pid, int32_t *out_tid);
int vdev_get_thread_rpc_fd(struct vdev_open_slot *slot);
uint8_t *vdev_get_thread_bwr_scratch(struct vdev_open_slot *slot, int32_t pid, int32_t tid);
void vdev_drop_thread_rpc_fd(struct vdev_open_slot *slot);

/* Android Binder sub-driver (vdev_binder.c). */
long vdev_binder_ioctl(struct vdev_open_slot *slot, unsigned long cmd, unsigned long arg);

/* Compat32 / Tango32 sub-driver (vdev_compat32.c). */
void vdev_compat32_fd_set(int fd);
int vdev_compat32_fd_has(int fd);
int vdev_compat32_fd_call(long number, long a[6], long *out);

#endif /* SVBOX_VDEV_INTERNAL_H */
