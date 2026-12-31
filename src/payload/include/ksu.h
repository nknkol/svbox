/* SPDX-License-Identifier: MIT */
/* KernelSU-compatible syscall-level root & app-profile subsystem for svbox.
 * Binary-compatible with official KernelSU UAPI v7 (reboot + ioctl driver fd)
 * as well as legacy v1 prctl(0xDEADBEEF) supercalls. */
#ifndef SVBOX_KSU_H
#define SVBOX_KSU_H

#include <stddef.h>
#include <stdint.h>

#define SVBOX_KSU_VERSION       32600u /* >= MINIMAL_SUPPORTED_KERNEL (32513) */
#define SVBOX_KSU_UAPI_VERSION  7u

#define KSU_INSTALL_MAGIC1      0xDEADBEEFu
#define KSU_INSTALL_MAGIC2      0xCAFEBABEu

#define KSU_APP_PROFILE_VER     4u
#define KSU_MAX_PACKAGE_NAME    256u
#define KSU_MAX_GROUPS          32u
#define KSU_SELINUX_DOMAIN      64u
#define KSU_NOBODY_UID          9999u
#define KSU_INVALID_APPID       0xffffffffu
#define KSU_PER_USER_RANGE      100000u

#define KSU_NS_INHERITED        0
#define KSU_NS_GLOBAL           1
#define KSU_NS_INDIVIDUAL       2

#define FLAG_KSU_NO_NEW_PRIVS   (1ull << 0)

#define KSU_GET_INFO_FLAG_LKM        (1u << 0)
#define KSU_GET_INFO_FLAG_MANAGER    (1u << 1)
#define KSU_GET_INFO_FLAG_LATE_LOAD  (1u << 2)
#define KSU_GET_INFO_FLAG_PR_BUILD   (1u << 3)
#define KSU_GET_INFO_FLAG_BUNDLED    (1u << 4)
#define KSU_GET_INFO_FLAG_PREINIT    (1u << 5)

#define KSU_EVENT_POST_FS_DATA    1u
#define KSU_EVENT_BOOT_COMPLETED  2u
#define KSU_EVENT_MODULE_MOUNTED  3u
#define KSU_EVENT_SERVICES        4u

#define KSU_FEATURE_SU_COMPAT         0u
#define KSU_FEATURE_KERNEL_UMOUNT     1u
#define KSU_FEATURE_SULOG             2u
#define KSU_FEATURE_ADB_ROOT          3u
#define KSU_FEATURE_SELINUX_HIDE      4u
#define KSU_FEATURE_SHELL_SU_ADB_ONLY 6u
#define KSU_FEATURE_MAX               7u

#define KSU_FEATURE_FLAG_SUPPORTED    (1u << 0)
#define KSU_FEATURE_FLAG_FORCED       (1u << 1)

#define KSU_UMOUNT_WIPE 0u
#define KSU_UMOUNT_ADD  1u
#define KSU_UMOUNT_DEL  2u

/* Virtual FD kinds for vfd_table.c */
#define VFD_KSU_NONE       0u
#define VFD_KSU_DRIVER     1u /* anon_inode:[ksu_driver] */
#define VFD_KSU_SU_SESSION 2u /* anon_inode:[ksu_driver_su] */

/* Exact AArch64 UAPI structs matching tiann/KernelSU uapi/app_profile.h */
struct ksu_root_profile {
    int32_t  uid;
    int32_t  gid;
    uint32_t groups_count;
    int32_t  groups[KSU_MAX_GROUPS];
    struct {
        uint64_t effective;
        uint64_t permitted;
        uint64_t inheritable;
    } capabilities;
    char     selinux_domain[KSU_SELINUX_DOMAIN];
    int32_t  namespaces;
    uint64_t flags;
};

struct ksu_non_root_profile {
    uint8_t umount_modules;
};

struct ksu_app_profile {
    uint32_t version;
    char     key[KSU_MAX_PACKAGE_NAME];
    int32_t  curr_uid;
    uint8_t  allow_su;
    union {
        struct {
            uint8_t use_default;
            char    template_name[KSU_MAX_PACKAGE_NAME];
            struct ksu_root_profile profile;
        } rp_config;
        struct {
            uint8_t use_default;
            struct ksu_non_root_profile profile;
        } nrp_config;
    };
};

_Static_assert(sizeof(struct ksu_root_profile) == 248, "ksu_root_profile ABI");
_Static_assert(sizeof(struct ksu_app_profile) == 784, "ksu_app_profile ABI");
_Static_assert(offsetof(struct ksu_app_profile, rp_config.profile) == 536, "rp_config.profile offset");
_Static_assert(offsetof(struct ksu_app_profile, nrp_config.profile) == 273, "nrp_config.profile offset");

/* Exact UAPI ioctl commands (verified against tiann/KernelSU uapi/supercall.h) */
#define KSU_IOCTL_GRANT_ROOT              0x00004b01u
#define KSU_IOCTL_GET_INFO                0x80104b02u
#define KSU_IOCTL_GET_INFO_LEGACY         0x80004b02u
#define KSU_IOCTL_REPORT_EVENT            0x40004b03u
#define KSU_IOCTL_SET_SEPOLICY            0xc0004b04u
#define KSU_IOCTL_CHECK_SAFEMODE          0x80004b05u
#define KSU_IOCTL_GET_ALLOW_LIST          0xc0004b06u
#define KSU_IOCTL_GET_DENY_LIST           0xc0004b07u
#define KSU_IOCTL_NEW_GET_ALLOW_LIST      0xc0044b06u
#define KSU_IOCTL_NEW_GET_DENY_LIST       0xc0044b07u
#define KSU_IOCTL_UID_GRANTED_ROOT        0xc0004b08u
#define KSU_IOCTL_UID_SHOULD_UMOUNT       0xc0004b09u
#define KSU_IOCTL_GET_MANAGER_APPID       0x80004b0au
#define KSU_IOCTL_GET_APP_PROFILE         0xc0004b0bu
#define KSU_IOCTL_SET_APP_PROFILE         0x40004b0cu
#define KSU_IOCTL_GET_FEATURE             0xc0004b0du
#define KSU_IOCTL_SET_FEATURE             0x40004b0eu
#define KSU_IOCTL_GET_WRAPPER_FD          0x40004b0fu
#define KSU_IOCTL_MANAGE_MARK             0xc0004b10u
#define KSU_IOCTL_NUKE_EXT4_SYSFS         0x40004b11u
#define KSU_IOCTL_ADD_TRY_UMOUNT          0x40004b12u
#define KSU_IOCTL_SET_INIT_PGRP           0x00004b13u
#define KSU_IOCTL_GET_SULOG_FD            0x40044b14u
#define KSU_IOCTL_DISABLE_ESCAPE_TO_ROOT  0x00004b15u
#define KSU_IOCTL_CHECK_FASTBOOTD         0x80004b17u
#define KSU_IOCTL_GET_UID_POLICY_SNAPSHOT 0xc0204b18u
#define KSU_IOCTL_GET_UID_POLICY_EVENT_FD 0x40104b19u

/* Payload hooks */
int ksu_enabled(void);
void ksu_init_inherited_fd(void);
long ksu_handle_reboot(long a[6], int *handled);
long ksu_handle_prctl(long a[6], int *handled);
long ksu_handle_ioctl(int fd, uint8_t ksu_kind, unsigned int cmd, unsigned long arg);
void ksu_on_setresuid(uint32_t old_uid, uint32_t new_uid);
int ksu_sucompat_match_path(const char *path);
int ksu_sucompat_allowed(void);
const char *ksu_sucompat_target_guest(void);
int ksu_escape_with_root_profile(void);
int ksu_install_su_session_fd(void);

#endif /* SVBOX_KSU_H */
