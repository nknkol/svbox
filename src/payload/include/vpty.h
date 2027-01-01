/* SPDX-License-Identifier: MIT */
/* Generic userspace virtual Unix98 PTY payload interface (--pty-sock PATH). */
#ifndef SVBOX_VPTY_H
#define SVBOX_VPTY_H

#include <stddef.h>
#include <stdint.h>
#include "config.h"

static inline int vpty_enabled(void)
{
    return g_payload_config.pty_sock[0] != '\0';
}

/* Match /dev/ptmx, /dev/pts/ptmx, /dev/pts, /dev/pts/<N>, /dev/tty. */
int vpty_match_path(const char *guest);

/* Dispatch path-based syscalls (openat, openat2, newfstatat, statx, faccessat*,
 * statfs, fchmodat*, fchownat, readlinkat) for matched vpty paths. */
long vpty_path_call(long number, const char *guest, const long a[6]);

/* Pre-dispatch FD syscall hook (ioctl, fstatfs, fchmod, fchown, getdents64, lseek).
 * Returns 1 if handled (writing result into *out), 0 to fall through. */
int vpty_fd_call(long number, const long a[6], long *out);

/* Post-stat hook: rewrites S_IFSOCK fstat/statx(AT_EMPTY_PATH) for vpty FDs and
 * /dev/pts dir FDs into exact Unix98 PTY metadata. Returns 1 if rewritten. */
int vpty_post_stat(long number, const long a[6]);

/* Resolve /proc/<self>/fd/<fd> link target for vpty FDs. Returns 0 on match. */
int vpty_fd_guest_path(int fd, char *out, size_t cap);

/* Keep per-process vpty FD cache in sync with close/close_range/dup/fcntl. */
void vpty_on_close(int fd);
void vpty_on_close_range(unsigned first, unsigned last);
void vpty_on_dup(int oldfd, int newfd);

/* One-shot post-exec stdio (fd 0..2) scan so inherited vpty FDs are cached
 * immediately while non-PTY processes keep zero read/write fast-path overhead. */
void vpty_bootstrap_stdio(void);

/* Reset internal locks after fork(). */
void vpty_post_fork(void);

#endif /* SVBOX_VPTY_H */
