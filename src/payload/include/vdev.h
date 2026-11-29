/* SPDX-License-Identifier: MIT */
/* Generic userspace virtual character-device proxy (--vdev GUEST:SOCK[:TYPE]). */
#ifndef SVBOX_VDEV_H
#define SVBOX_VDEV_H

#include <stddef.h>
#include "config.h"

static inline int vdev_enabled(void)
{
    return g_payload_config.vdev_count > 0;
}

/* Returns 1 once this process has opened a VDEV_TYPE_COMPAT32 device
 * (e.g. /dev/tango32), indicating <4 GiB executable segments hold 32-bit
 * guest code rather than native AArch64 instructions. */
int vdev_compat32_active(void);

struct vdev_compat32_mm {
    uint64_t start_code;
    uint64_t end_code;
    uint64_t start_data;
    uint64_t end_data;
    uint64_t start_brk;
    uint64_t brk;
    uint64_t start_stack;
    uint64_t arg_start;
    uint64_t arg_end;
    uint64_t env_start;
    uint64_t env_end;
};

/* Copies the compat32 mm layout recorded via TANGO32_SET_MM; returns 1 if set. */
int vdev_compat32_get_mm(struct vdev_compat32_mm *out);

/* Returns vdev config index [0..vdev_count-1] if guest path matches, or -1. */
int vdev_match_path(const char *guest_path);

/* Handles openat / newfstatat / statx / faccessat / faccessat2 on a vdev path. */
long vdev_path_call(long number, long a[6], int vdev_idx);

/* Intercepts FD-based syscalls (ioctl, mmap, fstat, close, dup2, dup3) if the
 * target FD belongs to an active vdev. Returns 1 and stores result in *out if
 * handled; returns 0 to let normal dispatch continue. */
int vdev_fd_call(long number, long a[6], long *out);

/* Returns the guest device path (e.g. "/dev/binder") if fd belongs to an
 * active vdev (either the guest FD or its backing memfd), or NULL otherwise. */
const char *vdev_fd_guest_path(int fd);

/* Reverse-maps a host memfd path (e.g. "/memfd:svbox-<name> (deleted)" or
 * "/memfd:vdev-<name> (deleted)") to a configured --vdev guest path when the
 * suffix matches a configured vdev basename. Returns NULL if unmatched. */
const char *vdev_match_memfd(const char *path, size_t len);

/* Internal syscall helpers exported by syscall_disp.c for in-process virtual
 * compat32 device ioctls (full union/proc getdents64 and vdev-aware ioctl). */
long svbox_run_getdents64(int fd, void *dirp, unsigned long count);
long svbox_run_ioctl(int fd, unsigned long cmd, unsigned long arg);

#endif /* SVBOX_VDEV_H */
