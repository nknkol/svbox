/* SPDX-License-Identifier: MIT */
/* Generic Layer 1 userspace System V IPC emulator (semget/semctl/semop/semtimedop
 * and shmget/shmat/shmdt/shmctl) backed by MAP_SHARED files + futex in /dev/shm.
 * Required on host kernels (e.g. HongMeng Kernel) where SysV IPC syscalls are
 * blocked by seccomp/kernel policy. Enables Steam tier0 IPC, X11 MIT-SHM, etc. */
#ifndef SVBOX_SYSV_IPC_H
#define SVBOX_SYSV_IPC_H

long sysv_semget(long key, long nsems, long semflg);
long sysv_semctl(long semid, long semnum, long cmd, unsigned long arg);
long sysv_semtimedop(long semid, const void *sops, unsigned long nsops, const void *timeout);
long sysv_semop(long semid, const void *sops, unsigned long nsops);

long sysv_shmget(long key, unsigned long size, long shmflg);
long sysv_shmat(long shmid, const void *shmaddr, long shmflg);
long sysv_shmdt(const void *shmaddr);
long sysv_shmctl(long shmid, long cmd, void *buf);

#include <stddef.h>

long svbox_set_robust_list(void *head, unsigned long len);
long svbox_get_robust_list(long pid, void **head_ptr, unsigned long *len_ptr);

/* Generic Layer 1 shared TCP socket table for virtual /proc/net/{tcp,tcp6}
 * when host sandbox denies /proc/net/tcp (e.g. HongMeng Kernel). */
void svbox_tcp_track_syscall(long sys_no, const long a[6], long ret);
size_t svbox_tcp_format_proc(int is_v6, char *buf, size_t cap);

#endif /* SVBOX_SYSV_IPC_H */
