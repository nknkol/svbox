/* SPDX-License-Identifier: MIT */
/* Stage 4: User-space Linux Namespace ABI -> parallel svbox isolation domains. */
#ifndef NS_DOMAIN_H
#define NS_DOMAIN_H

#include <stddef.h>
#include <stdint.h>

#define SV_CLONE_NEWTIME    0x00000080ul
#define SV_CLONE_VM         0x00000100ul
#define SV_CLONE_FS         0x00000200ul
#define SV_CLONE_FILES      0x00000400ul
#define SV_CLONE_SIGHAND    0x00000800ul
#define SV_CLONE_VFORK      0x00004000ul
#define SV_CLONE_THREAD     0x00010000ul
#define SV_CLONE_NEWNS      0x00020000ul
#define SV_CLONE_SYSVSEM    0x00040000ul
#define SV_CLONE_NEWCGROUP  0x02000000ul
#define SV_CLONE_NEWUTS     0x04000000ul
#define SV_CLONE_NEWIPC     0x08000000ul
#define SV_CLONE_NEWUSER    0x10000000ul
#define SV_CLONE_NEWPID     0x20000000ul
#define SV_CLONE_NEWNET     0x40000000ul

#define SV_CLONE_NEW_MASK   (SV_CLONE_NEWTIME | SV_CLONE_NEWNS | SV_CLONE_NEWCGROUP | \
                             SV_CLONE_NEWUTS | SV_CLONE_NEWIPC | SV_CLONE_NEWUSER | \
                             SV_CLONE_NEWPID | SV_CLONE_NEWNET)

#define VFD_NS_NONE         0u
#define VFD_NS_UID_MAP      1u
#define VFD_NS_GID_MAP      2u
#define VFD_NS_SETGROUPS    3u
#define VFD_NS_GLOBAL_MNT   5u
#define VFD_NS_LSM_ACCESS   6u
#define VFD_NS_LSM_CONTEXT  7u
#define VFD_NS_LSM_CREATE   8u
#define VFD_NS_LSM_ATTR     9u

/* Global flag read by entry.S (Stage 4B) and clone_notify. */
extern int g_ns_pid_active;

/* Initialize namespace runtime state on process start (SVBOX_PR_BOOTSTRAP). */
void ns_domain_init(void);

/* unshare(2) and setns(2) emulation for CLONE_NEW* and safe non-namespace flags. */
long ns_domain_unshare(unsigned long flags);
long ns_domain_setns(int fd, int nstype);

/* Called in the child process right after clone(CLONE_NEW*) or fork() with
 * pending unshare(CLONE_NEWPID). */
void ns_domain_enter_child(unsigned long ns_flags, int is_fork);

/* Called right before execve handoff to materialize any lazy COW mount table. */
void ns_domain_prepare_exec(void);

/* UTS namespace sethostname/setdomainname/uname hooks. */
int  ns_domain_uts_active(void);
long ns_domain_sethostname(const char *name, long len);
long ns_domain_setdomainname(const char *name, long len);

/* User namespace virtual /proc/{self,<pid>}/{uid_map,gid_map,setgroups}. */
int  ns_domain_match_proc_file(const char *guest_path, uint8_t *kind_out);
long ns_domain_proc_open(const char *guest_path, int flags, uint8_t *kind_out);
long ns_domain_proc_write(uint8_t kind, const char *buf, size_t len);
long ns_domain_proc_readlink_ns(const char *guest_path, char *out, size_t cap);
long ns_domain_proc_stat_access_ns(const char *guest_path, long number, const long a[6]);

/* Pivot-root pending old-root detach flag (supports bwrap pivot_root(".", ".") + umount2(".", MNT_DETACH)). */
int  ns_domain_consume_pivot_old_root(const char *guest_target, int detach);
void ns_domain_set_pivot_old_root(void);
int  ns_domain_pivot_old_root_pending(void);

/* Stage 4B: Lightweight asymmetric CLONE_NEWPID & CLONE_NEWNET. */
int  ns_pid_active(void);
int  ns_net_active(void);
long ns_pid_syscall(long nr, long a[6], long *result);
long ns_pid_clone_parent(unsigned long flags, long real_child_pid);
int32_t ns_pid_real_to_vpid(int32_t real_pid);
int32_t ns_pid_vpid_to_real(int32_t vpid);
long ns_net_check_sockaddr(long number, uint16_t family, const void *addr, unsigned int len);
long ns_net_socket_rtnl(long type);
int  ns_net_rtnl_syscall(long nr, long a[6], long *result);
void ns_net_on_close(int fd);

#endif /* NS_DOMAIN_H */
