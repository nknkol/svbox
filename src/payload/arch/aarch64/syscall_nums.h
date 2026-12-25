#ifndef SYSCALL_NUMS_H
#define SYSCALL_NUMS_H

/* Prefer target AArch64 ABI headers (also in .S); explicitly supplement guest
 * calls missing from older host headers below. */
#include <asm/unistd.h>
/* Older host headers omit this AArch64 entry. Ubuntu guest libc's fchmodat
 * wrapper emits syscall 452 when flags are present. Keep it interceptable. */
#ifndef __NR_fchmodat2
#define __NR_fchmodat2 452
#endif
/* The new mount API (Linux 5.2-5.12), refused under emulated mounts. */
#ifndef __NR_mount_setattr
#define __NR_mount_setattr 442
#endif
/* Path-taking calls newer than the target headers (Linux 6.13-6.17). The
 * backends do not translate them, and a raw pass would resolve guest paths
 * on the host: they are routed slowly and refused with ENOSYS, as an older
 * kernel would, so libc and programs fall back to the translated calls. */
#ifndef __NR_setxattrat
#define __NR_setxattrat 463
#endif
#ifndef __NR_futex_waitv
#define __NR_futex_waitv 449
#endif
#ifndef __NR_getxattrat
#define __NR_getxattrat 464
#endif
#ifndef __NR_listxattrat
#define __NR_listxattrat 465
#endif
#ifndef __NR_removexattrat
#define __NR_removexattrat 466
#endif
#ifndef __NR_open_tree_attr
#define __NR_open_tree_attr 467
#endif
#ifndef __NR_file_getattr
#define __NR_file_getattr 468
#endif
#ifndef __NR_file_setattr
#define __NR_file_setattr 469
#endif
#ifndef __NR_set_robust_list
#define __NR_set_robust_list 99
#endif
#ifndef __NR_get_robust_list
#define __NR_get_robust_list 100
#endif
#ifndef __NR_semget
#define __NR_semget 190
#endif
#ifndef __NR_semctl
#define __NR_semctl 191
#endif
#ifndef __NR_semtimedop
#define __NR_semtimedop 192
#endif
#ifndef __NR_semop
#define __NR_semop 193
#endif
#ifndef __NR_shmget
#define __NR_shmget 194
#endif
#ifndef __NR_shmctl
#define __NR_shmctl 195
#endif
#ifndef __NR_shmat
#define __NR_shmat 196
#endif
#ifndef __NR_shmdt
#define __NR_shmdt 197
#endif
#endif /* SYSCALL_NUMS_H */
