/* SPDX-License-Identifier: MIT */
/* KernelSU-compatible syscall-level root, App Profile, sucompat, and
 * kernel_umount subsystem for svbox. */
#define PAYLOAD_BUILD 1
#include <asm/stat.h>
#include <asm/unistd.h>
#include <errno.h>
#include <linux/fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "config.h"
#include "container_state.h"
#include "fake_ids.h"
#include "hook_runtime.h"
#include "ksu.h"
#include "ns_domain.h"
#include "payload_util.h"
#include "vfs_bridge.h"

extern long raw_syscall(long number, long a1, long a2, long a3, long a4, long a5, long a6);
extern void vfs_dentry_invalidate(void);
extern void vfs_vfd_record_ksu(int fd, uint8_t ksu_kind);
extern void vfs_vfd_dup(int oldfd, int newfd);

#define SVBOX_KSU_SHM_MAGIC   0x55534B56u /* "VKSU" */
#define SVBOX_KSU_SHM_VER     1u
#define SVBOX_KSU_SHM_BYTES   (256u * 1024u)
#define SVBOX_KSU_MAX_PROFILES 256u
#define SVBOX_KSU_MAX_UMOUNTS  64u

#define KSU_ALLOWLIST_MAGIC   0x7f4b5355u /* "\x7fKSU" */
#define KSU_ALLOWLIST_VER     4u

#define KSU_FIRST_APP_UID     10000u
#define KSU_LAST_APP_UID      19999u
#define KSU_FIRST_ISO_UID     99000u
#define KSU_LAST_ISO_UID      99999u
#define KSU_WEBVIEW_ZYGOTE    1053u
#define KSU_SHELL_UID         2000u
#define KSU_SYSTEM_UID        1000u

struct svbox_ksu_umount {
    char     path[256];
    uint32_t flags;
    uint32_t _pad;
};

struct svbox_ksu_shm {
    uint32_t magic;
    uint32_t version;
    uint32_t lock;
    uint32_t loaded_persist;
    uint64_t generation;
    uint32_t manager_appid;
    uint32_t default_umount_modules;
    int64_t  pkglist_mtime_sec;
    int64_t  pkglist_mtime_nsec;
    int64_t  pkglist_size;
    uint32_t su_compat_enabled;
    uint32_t kernel_umount_enabled;
    uint32_t sulog_enabled;
    uint32_t adb_root_enabled;
    uint32_t selinux_hide_enabled;
    uint32_t shell_su_adb_only;
    uint32_t module_mounted;
    uint32_t safe_mode;
    uint32_t services_started;
    uint32_t profile_count;
    uint32_t umount_count;
    uint32_t _reserved[5];
    struct ksu_app_profile profiles[SVBOX_KSU_MAX_PROFILES];
    struct svbox_ksu_umount umounts[SVBOX_KSU_MAX_UMOUNTS];
};

_Static_assert(sizeof(struct svbox_ksu_shm) <= SVBOX_KSU_SHM_BYTES, "svbox_ksu_shm fits 256 KiB");

/* UAPI ioctl parameter structs */
struct ksu_get_info_cmd {
    uint32_t version;
    uint32_t flags;
    uint32_t features;
    uint32_t uapi_version;
};

struct ksu_get_info_legacy_cmd {
    uint32_t version;
    uint32_t flags;
    uint32_t features;
};

struct ksu_report_event_cmd {
    uint32_t event;
};

struct ksu_check_safemode_cmd {
    uint8_t in_safe_mode;
};

struct ksu_check_fastbootd_cmd {
    uint8_t requested;
};

struct ksu_get_allow_list_cmd {
    uint32_t uids[128];
    uint32_t count;
    uint8_t  allow;
};

struct ksu_new_get_allow_list_cmd {
    uint16_t count;
    uint16_t total_count;
    uint32_t uids[0];
};

struct ksu_uid_granted_root_cmd {
    uint32_t uid;
    uint8_t  granted;
};

struct ksu_uid_should_umount_cmd {
    uint32_t uid;
    uint8_t  should_umount;
};

struct ksu_get_manager_appid_cmd {
    uint32_t appid;
};

struct ksu_get_app_profile_cmd {
    struct ksu_app_profile profile;
};

struct ksu_set_app_profile_cmd {
    struct ksu_app_profile profile;
};

struct ksu_get_feature_cmd {
    uint32_t feature_id;
    uint64_t value;
    uint8_t  supported;
};

struct ksu_set_feature_cmd {
    uint32_t feature_id;
    uint64_t value;
};

struct ksu_get_wrapper_fd_cmd {
    uint32_t fd;
    uint32_t flags;
};

struct ksu_manage_mark_cmd {
    uint32_t operation;
    int32_t  pid;
    uint32_t result;
};

struct ksu_add_try_umount_cmd {
    uint64_t arg;
    uint32_t flags;
    uint8_t  mode;
};

struct ksu_uid_policy {
    uint32_t uid;
    uint8_t  allow_su;
    uint8_t  umount_modules;
    uint16_t reserved;
};

struct ksu_get_uid_policy_snapshot_cmd {
    uint64_t entries;
    uint64_t generation;
    uint32_t capacity;
    uint32_t count;
    uint32_t manager_appid;
    uint8_t  default_umount_modules;
    uint8_t  reserved[3];
};

struct ksu_get_uid_policy_event_fd_cmd {
    uint64_t generation;
    uint32_t flags;
    uint32_t reserved;
};

static struct svbox_ksu_shm *g_ksu_shm = NULL;
static int g_ksu_shm_state = 0; /* 0=uninit, 2=mapped, 3=failed */
static int g_ksu_inherited_init = 0;

int ksu_enabled(void)
{
    return g_payload_config.ksu_shm_path[0] != '\0' && !g_payload_config.isolate;
}

void ksu_init_inherited_fd(void)
{
    if (__atomic_load_n(&g_ksu_inherited_init, __ATOMIC_ACQUIRE))
        return;
    __atomic_store_n(&g_ksu_inherited_init, 1, __ATOMIC_RELEASE);
    int fd = g_payload_config.ksu_su_fd;
    if (fd >= 0 && raw_syscall(__NR_fcntl, fd, 1 /* F_GETFD */, 0, 0, 0, 0) >= 0)
        vfs_vfd_record_ksu(fd, VFD_KSU_SU_SESSION);
}

static void ksu_lock(struct svbox_ksu_shm *s)
{
    for (unsigned long spins = 0;; spins++) {
        uint32_t zero = 0;
        if (__atomic_compare_exchange_n(&s->lock, &zero, 1u, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return;
        if (spins > 200000) {
            __atomic_store_n(&s->lock, 1u, __ATOMIC_SEQ_CST);
            return;
        }
        raw_syscall(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
    }
}

static void ksu_unlock(struct svbox_ksu_shm *s)
{
    __atomic_store_n(&s->lock, 0u, __ATOMIC_RELEASE);
}

static void ksu_fill_default_root_profile(struct ksu_root_profile *rp)
{
    memset(rp, 0, sizeof(*rp));
    rp->uid = 0;
    rp->gid = 0;
    rp->groups_count = 1;
    rp->groups[0] = 0;
    uint64_t full = (1ull << 41) - 1ull;
    rp->capabilities.effective = full;
    rp->capabilities.permitted = full;
    rp->capabilities.inheritable = 0;
    strcpy(rp->selinux_domain, "u:r:ksu:s0");
    rp->namespaces = KSU_NS_INHERITED;
    rp->flags = 0;
}

static const char *ksu_find_sub(const char *hay, const char *needle)
{
    size_t nlen = strlen(needle);
    if (!nlen) return hay;
    for (const char *p = hay; *p; p++) {
        if (*p == *needle && !strncmp(p, needle, nlen))
            return p;
    }
    return NULL;
}

static int ksu_derive_data_subpath(const char *rel, char *out, size_t cap)
{
    const char *p = g_payload_config.ksu_persist_path;
    if (!p[0])
        return -1;
    /* ksu_persist_path is e.g. "<dataBase>/data/adb/ksu/.allowlist" or "<dataBase>/adb/ksu/.allowlist".
     * Locate "/adb/" segment to recover the host <dataBase> directory. */
    const char *adb = ksu_find_sub(p, "/adb/");
    if (!adb)
        return -1;
    size_t base_len = (size_t)(adb - p);
    size_t rel_len = strlen(rel);
    if (base_len + rel_len >= cap)
        return -1;
    memcpy(out, p, base_len);
    memcpy(out + base_len, rel, rel_len + 1);
    return 0;
}

static void ksu_load_persist_locked(struct svbox_ksu_shm *s)
{
    if (s->loaded_persist)
        return;
    s->loaded_persist = 1;
    const char *pp = g_payload_config.ksu_persist_path;
    if (!pp[0])
        return;
    long fd = raw_syscall(__NR_openat, AT_FDCWD, (long)pp, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0)
        return;
    uint32_t hdr[2] = {0, 0};
    long n = raw_syscall(__NR_read, fd, (long)hdr, (long)sizeof(hdr), 0, 0, 0);
    if (n != (long)sizeof(hdr) || hdr[0] != KSU_ALLOWLIST_MAGIC || hdr[1] != KSU_ALLOWLIST_VER) {
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        return;
    }
    struct ksu_app_profile tmp;
    while (s->profile_count < SVBOX_KSU_MAX_PROFILES) {
        long r = raw_syscall(__NR_read, fd, (long)&tmp, (long)sizeof(tmp), 0, 0, 0);
        if (r != (long)sizeof(tmp))
            break;
        tmp.key[KSU_MAX_PACKAGE_NAME - 1] = '\0';
        if ((uint32_t)tmp.curr_uid == KSU_NOBODY_UID && !strcmp(tmp.key, "$")) {
            s->default_umount_modules = tmp.nrp_config.profile.umount_modules ? 1u : 0u;
            continue;
        }
        /* Upsert by curr_uid */
        uint32_t idx = s->profile_count;
        for (uint32_t i = 0; i < s->profile_count; i++) {
            if (s->profiles[i].curr_uid == tmp.curr_uid) {
                idx = i;
                break;
            }
        }
        s->profiles[idx] = tmp;
        if (idx == s->profile_count)
            s->profile_count++;
    }
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
}

static void ksu_save_persist_locked(const struct svbox_ksu_shm *s)
{
    const char *pp = g_payload_config.ksu_persist_path;
    if (!pp[0])
        return;
    char tmp_path[CONFIG_MAX_PATH + 8];
    size_t plen = strlen(pp);
    if (plen + 5 >= sizeof(tmp_path))
        return;
    memcpy(tmp_path, pp, plen);
    memcpy(tmp_path + plen, ".tmp", 5);

    long fd = raw_syscall(__NR_openat, AT_FDCWD, (long)tmp_path,
                          O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600, 0, 0);
    if (fd < 0)
        return;
    uint32_t hdr[2] = { KSU_ALLOWLIST_MAGIC, KSU_ALLOWLIST_VER };
    long ok = (raw_syscall(__NR_write, fd, (long)hdr, (long)sizeof(hdr), 0, 0, 0) == (long)sizeof(hdr));
    /* Persist default non-root umount policy at NOBODY_UID (9999) */
    if (ok) {
        struct ksu_app_profile def_nrp;
        memset(&def_nrp, 0, sizeof(def_nrp));
        def_nrp.version = KSU_APP_PROFILE_VER;
        def_nrp.key[0] = '$';
        def_nrp.curr_uid = (int32_t)KSU_NOBODY_UID;
        def_nrp.allow_su = 0;
        def_nrp.nrp_config.use_default = 0;
        def_nrp.nrp_config.profile.umount_modules = s->default_umount_modules ? 1u : 0u;
        ok = (raw_syscall(__NR_write, fd, (long)&def_nrp, (long)sizeof(def_nrp), 0, 0, 0) == (long)sizeof(def_nrp));
    }
    for (uint32_t i = 0; ok && i < s->profile_count; i++) {
        ok = (raw_syscall(__NR_write, fd, (long)&s->profiles[i],
                          (long)sizeof(s->profiles[i]), 0, 0, 0) == (long)sizeof(s->profiles[i]));
    }
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    if (ok)
        raw_syscall(__NR_renameat, AT_FDCWD, (long)tmp_path, AT_FDCWD, (long)pp, 0, 0);
    else
        raw_syscall(__NR_unlinkat, AT_FDCWD, (long)tmp_path, 0, 0, 0, 0);
}

static void ksu_refresh_manager_locked(struct svbox_ksu_shm *s)
{
    char pkglist[CONFIG_MAX_PATH];
    if (ksu_derive_data_subpath("/system/packages.list", pkglist, sizeof(pkglist)) < 0)
        return;
    struct stat st;
    if (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)pkglist, (long)&st, 0, 0, 0) < 0)
        return;
    if (s->pkglist_mtime_sec == (int64_t)st.st_mtime &&
        s->pkglist_mtime_nsec == (int64_t)st.st_mtime_nsec &&
        s->pkglist_size == (int64_t)st.st_size)
        return;

    long fd = raw_syscall(__NR_openat, AT_FDCWD, (long)pkglist, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0)
        return;

    uint32_t primary_appid = KSU_INVALID_APPID;
    uint32_t fallback_appid = KSU_INVALID_APPID;
    char buf[4096];
    char line[512];
    size_t lpos = 0;
    for (;;) {
        long n = raw_syscall(__NR_read, fd, (long)buf, (long)sizeof(buf), 0, 0, 0);
        if (n <= 0)
            break;
        for (long i = 0; i < n; i++) {
            char c = buf[i];
            if (c == '\n' || c == '\r') {
                line[lpos] = '\0';
                if (lpos > 0) {
                    /* Format: "<pkg> <uid> ..." */
                    char *sp = strchr(line, ' ');
                    if (sp) {
                        *sp = '\0';
                        int is_primary = !strcmp(line, "me.weishu.kernelsu");
                        int is_fallback = !is_primary &&
                            (!strcmp(line, "com.rifsxd.ksunext") ||
                             !strcmp(line, "org.svbox.ksumanager"));
                        if (is_primary || is_fallback) {
                            const char *u = sp + 1;
                            while (*u == ' ') u++;
                            uint32_t uid = 0;
                            int digits = 0;
                            while (*u >= '0' && *u <= '9') {
                                uid = uid * 10u + (uint32_t)(*u - '0');
                                u++;
                                digits = 1;
                            }
                            if (digits && uid >= KSU_FIRST_APP_UID) {
                                uint32_t appid = uid % KSU_PER_USER_RANGE;
                                if (is_primary)
                                    primary_appid = appid;
                                else if (fallback_appid == KSU_INVALID_APPID)
                                    fallback_appid = appid;
                            }
                        }
                    }
                }
                lpos = 0;
            } else if (lpos + 1 < sizeof(line)) {
                line[lpos++] = c;
            }
        }
    }
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);

    s->pkglist_mtime_sec = (int64_t)st.st_mtime;
    s->pkglist_mtime_nsec = (int64_t)st.st_mtime_nsec;
    s->pkglist_size = (int64_t)st.st_size;
    uint32_t chosen = primary_appid != KSU_INVALID_APPID ? primary_appid : fallback_appid;
    if (chosen != s->manager_appid) {
        s->manager_appid = chosen;
        s->generation++;
    }
}

static struct svbox_ksu_shm *ksu_shm(void)
{
    int st = __atomic_load_n(&g_ksu_shm_state, __ATOMIC_ACQUIRE);
    if (st == 2)
        return __atomic_load_n(&g_ksu_shm, __ATOMIC_ACQUIRE);
    if (st == 3 || !ksu_enabled())
        return NULL;

    long fd = raw_syscall(__NR_openat, AT_FDCWD, (long)g_payload_config.ksu_shm_path,
                          O_RDWR | O_CREAT | O_CLOEXEC, 0600, 0, 0);
    if (fd < 0) {
        __atomic_store_n(&g_ksu_shm_state, 3, __ATOMIC_RELEASE);
        return NULL;
    }
    struct stat sst;
    if (raw_syscall(__NR_fstat, fd, (long)&sst, 0, 0, 0, 0) < 0 ||
        (uint64_t)sst.st_size < SVBOX_KSU_SHM_BYTES) {
        if (raw_syscall(__NR_ftruncate, fd, (long)SVBOX_KSU_SHM_BYTES, 0, 0, 0, 0) < 0) {
            raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
            __atomic_store_n(&g_ksu_shm_state, 3, __ATOMIC_RELEASE);
            return NULL;
        }
    }
    long mapped = svbox_internal_mmap(SVBOX_KSU_SHM_BYTES, SV_PROT_READ | SV_PROT_WRITE,
                                      SV_MAP_SHARED, (int)fd, 0);
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    if (mapped < 0 && mapped >= -4095) {
        __atomic_store_n(&g_ksu_shm_state, 3, __ATOMIC_RELEASE);
        return NULL;
    }
    struct svbox_ksu_shm *cand = (struct svbox_ksu_shm *)(uintptr_t)mapped;
    struct svbox_ksu_shm *expected = NULL;
    if (!__atomic_compare_exchange_n(&g_ksu_shm, &expected, cand, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        svbox_internal_munmap(cand, SVBOX_KSU_SHM_BYTES);
        cand = expected;
    } else {
        hook_note_internal((uintptr_t)cand, SVBOX_KSU_SHM_BYTES);
    }

    ksu_lock(cand);
    if (cand->magic != SVBOX_KSU_SHM_MAGIC || cand->version != SVBOX_KSU_SHM_VER) {
        uint32_t saved_lock = cand->lock;
        memset(cand, 0, sizeof(*cand));
        cand->lock = saved_lock;
        cand->magic = SVBOX_KSU_SHM_MAGIC;
        cand->version = SVBOX_KSU_SHM_VER;
        cand->generation = 1;
        cand->manager_appid = KSU_INVALID_APPID;
        cand->default_umount_modules = 1;
        cand->su_compat_enabled = 1;
        cand->kernel_umount_enabled = 1;
        cand->adb_root_enabled = g_payload_config.ksu_allow_shell ? 1u : 0u;
    }
    ksu_load_persist_locked(cand);
    ksu_refresh_manager_locked(cand);
    ksu_unlock(cand);

    __atomic_store_n(&g_ksu_shm_state, 2, __ATOMIC_RELEASE);
    return cand;
}

static uint32_t ksu_cur_uid(void)
{
    uint32_t cur[8];
    fake_ids_current(cur);
    return cur[0]; /* real UID */
}

static int ksu_is_uid_manager_locked(const struct svbox_ksu_shm *s, uint32_t uid)
{
    return s->manager_appid != KSU_INVALID_APPID &&
           (uid % KSU_PER_USER_RANGE) == s->manager_appid;
}

static const struct ksu_app_profile *ksu_find_profile_locked(const struct svbox_ksu_shm *s,
                                                             uint32_t uid)
{
    for (uint32_t i = 0; i < s->profile_count; i++) {
        if ((uint32_t)s->profiles[i].curr_uid == uid)
            return &s->profiles[i];
    }
    return NULL;
}

static int ksu_uid_granted_root_locked(const struct svbox_ksu_shm *s, uint32_t uid)
{
    if (uid == 0)
        return 1;
    if (uid < KSU_SHELL_UID && uid != KSU_SYSTEM_UID)
        return 0;
    if (ksu_is_uid_manager_locked(s, uid))
        return 1;
    if (uid == KSU_SHELL_UID && g_payload_config.ksu_allow_shell)
        return 1;
    const struct ksu_app_profile *p = ksu_find_profile_locked(s, uid);
    return p && p->allow_su;
}

static int ksu_uid_should_umount_locked(const struct svbox_ksu_shm *s, uint32_t uid)
{
    if (uid == 0)
        return 0;
    if (ksu_is_uid_manager_locked(s, uid))
        return 0;
    const struct ksu_app_profile *p = ksu_find_profile_locked(s, uid);
    if (!p)
        return s->default_umount_modules ? 1 : 0;
    if (p->allow_su)
        return 0;
    if (p->nrp_config.use_default)
        return s->default_umount_modules ? 1 : 0;
    return p->nrp_config.profile.umount_modules ? 1 : 0;
}

static int ksu_alloc_driver_fd(uint8_t ksu_kind, int cloexec)
{
    const char *mname = ksu_kind == VFD_KSU_SU_SESSION ? "[ksu_driver_su]" : "[ksu_driver]";
    long fd = raw_syscall(__NR_memfd_create, (long)mname, cloexec ? 1 /* MFD_CLOEXEC */ : 0,
                          0, 0, 0, 0);
    if (fd < 0)
        fd = raw_syscall(__NR_eventfd2, 0, cloexec ? 02000000 /* EFD_CLOEXEC */ : 0, 0, 0, 0, 0);
    if (fd < 0)
        return (int)fd;
    vfs_vfd_record_ksu((int)fd, ksu_kind);
    return (int)fd;
}

int ksu_install_su_session_fd(void)
{
    if (!ksu_enabled())
        return -1;
    return ksu_alloc_driver_fd(VFD_KSU_SU_SESSION, 0 /* survive exec into ksud */);
}

int ksu_escape_with_root_profile(void)
{
    if (!ksu_enabled())
        return -EPERM;
    if (g_payload_config.ksu_no_escape)
        return -EPERM;
    struct svbox_ksu_shm *s = ksu_shm();
    if (!s)
        return -EIO;

    uint32_t cur[8];
    fake_ids_current(cur);
    uint32_t uid = cur[0];
    uint32_t euid = cur[1];

    struct ksu_root_profile rp;
    ksu_fill_default_root_profile(&rp);

    ksu_lock(s);
    ksu_refresh_manager_locked(s);
    if (!ksu_uid_granted_root_locked(s, uid)) {
        ksu_unlock(s);
        return -EPERM;
    }
    const struct ksu_app_profile *ap = ksu_find_profile_locked(s, uid);
    if (ap && ap->allow_su && !ap->rp_config.use_default)
        rp = ap->rp_config.profile;
    ksu_unlock(s);

    /* Already root: still honor requested namespace transition if needed. */
    if (euid != 0 || rp.uid != 0) {
        uint32_t gids[KSU_MAX_GROUPS];
        uint32_t ng = rp.groups_count;
        if (ng > KSU_MAX_GROUPS)
            ng = KSU_MAX_GROUPS;
        for (uint32_t i = 0; i < ng; i++)
            gids[i] = (uint32_t)rp.groups[i];
        fake_ids_ksu_escalate((uint32_t)rp.uid, (uint32_t)rp.gid, gids, (int)ng,
                              rp.capabilities.effective, rp.capabilities.permitted,
                              rp.capabilities.inheritable);
    }

    if (rp.flags & FLAG_KSU_NO_NEW_PRIVS)
        g_payload_config.ksu_no_escape = 1;

    if (rp.namespaces == KSU_NS_GLOBAL) {
        (void)mounts_enter_global();
    } else if (rp.namespaces == KSU_NS_INDIVIDUAL) {
        (void)ns_domain_unshare(SV_CLONE_NEWNS);
    }
    return 0;
}

long ksu_handle_reboot(long a[6], int *handled)
{
    *handled = 0;
    if (!ksu_enabled())
        return 0;
    if ((uint32_t)a[0] != KSU_INSTALL_MAGIC1 || (uint32_t)a[1] != KSU_INSTALL_MAGIC2)
        return 0;
    *handled = 1;

    struct svbox_ksu_shm *s = ksu_shm();
    if (!s)
        return -EPERM;
    uint32_t uid = ksu_cur_uid();
    ksu_lock(s);
    ksu_refresh_manager_locked(s);
    int ok = ksu_uid_granted_root_locked(s, uid);
    ksu_unlock(s);
    if (!ok)
        return -EPERM;

    int fd = ksu_alloc_driver_fd(VFD_KSU_DRIVER, 1 /* CLOEXEC */);
    if (fd < 0)
        return fd;
    if (a[3])
        *(int *)(uintptr_t)a[3] = fd;
    return 0;
}

static int ksu_caller_is_manager_or_root(struct svbox_ksu_shm *s, int *out_is_mgr)
{
    uint32_t uid = ksu_cur_uid();
    int is_mgr = ksu_is_uid_manager_locked(s, uid);
    if (out_is_mgr)
        *out_is_mgr = is_mgr;
    return (uid == 0 || is_mgr);
}

static int ksu_profile_valid(const struct ksu_app_profile *p)
{
    if (!p)
        return 0;
    if (strnlen(p->key, KSU_MAX_PACKAGE_NAME) >= KSU_MAX_PACKAGE_NAME)
        return 0;
    if (p->version != KSU_APP_PROFILE_VER)
        return 0;
    if (p->allow_su && !p->rp_config.use_default) {
        if (p->rp_config.profile.groups_count > KSU_MAX_GROUPS)
            return 0;
    }
    return 1;
}

static long ksu_set_app_profile_locked(struct svbox_ksu_shm *s, const struct ksu_app_profile *in)
{
    if (!ksu_profile_valid(in))
        return -EINVAL;
    if ((uint32_t)in->curr_uid == KSU_NOBODY_UID && !strcmp(in->key, "$")) {
        s->default_umount_modules = in->nrp_config.profile.umount_modules ? 1u : 0u;
        s->generation++;
        ksu_save_persist_locked(s);
        return 0;
    }
    int found = -1;
    for (uint32_t i = 0; i < s->profile_count; i++) {
        if (s->profiles[i].curr_uid == in->curr_uid) {
            found = (int)i;
            break;
        }
    }
    if (found >= 0) {
        s->profiles[found] = *in;
    } else {
        if (s->profile_count >= SVBOX_KSU_MAX_PROFILES)
            return -ENOSPC;
        s->profiles[s->profile_count++] = *in;
    }
    s->generation++;
    ksu_save_persist_locked(s);
    return 0;
}

long ksu_handle_ioctl(int fd, uint8_t ksu_kind, unsigned int cmd, unsigned long arg)
{
    (void)fd;
    if (!ksu_enabled())
        return -ENOTTY;
    struct svbox_ksu_shm *s = ksu_shm();
    if (!s)
        return -EIO;

    uint32_t uid = ksu_cur_uid();
    int su_sess = (ksu_kind == VFD_KSU_SU_SESSION);

    switch (cmd) {
    case KSU_IOCTL_GRANT_ROOT:
        return ksu_escape_with_root_profile();

    case KSU_IOCTL_GET_INFO: {
        if (!arg) return -EFAULT;
        struct ksu_get_info_cmd out;
        memset(&out, 0, sizeof(out));
        out.version = SVBOX_KSU_VERSION;
        out.flags = KSU_GET_INFO_FLAG_LKM;
        ksu_lock(s);
        ksu_refresh_manager_locked(s);
        if (ksu_is_uid_manager_locked(s, uid))
            out.flags |= KSU_GET_INFO_FLAG_MANAGER;
        ksu_unlock(s);
        out.features = KSU_FEATURE_MAX;
        out.uapi_version = SVBOX_KSU_UAPI_VERSION;
        memcpy((void *)(uintptr_t)arg, &out, sizeof(out));
        return 0;
    }

    case KSU_IOCTL_GET_INFO_LEGACY: {
        if (!arg) return -EFAULT;
        struct ksu_get_info_legacy_cmd out;
        memset(&out, 0, sizeof(out));
        out.version = SVBOX_KSU_VERSION;
        out.flags = KSU_GET_INFO_FLAG_LKM;
        ksu_lock(s);
        ksu_refresh_manager_locked(s);
        if (ksu_is_uid_manager_locked(s, uid))
            out.flags |= KSU_GET_INFO_FLAG_MANAGER;
        ksu_unlock(s);
        out.features = KSU_FEATURE_MAX;
        memcpy((void *)(uintptr_t)arg, &out, sizeof(out));
        return 0;
    }

    case KSU_IOCTL_CHECK_SAFEMODE: {
        if (!arg) return -EFAULT;
        struct ksu_check_safemode_cmd out;
        out.in_safe_mode = (uint8_t)(s->safe_mode ? 1 : 0);
        memcpy((void *)(uintptr_t)arg, &out, sizeof(out));
        return 0;
    }

    case KSU_IOCTL_CHECK_FASTBOOTD: {
        if (!arg) return -EFAULT;
        if (uid != 0) return -EPERM;
        struct ksu_check_fastbootd_cmd out;
        out.requested = 0;
        memcpy((void *)(uintptr_t)arg, &out, sizeof(out));
        return 0;
    }

    case KSU_IOCTL_REPORT_EVENT: {
        if (!arg) return -EFAULT;
        if (uid != 0) return -EPERM;
        struct ksu_report_event_cmd c;
        memcpy(&c, (const void *)(uintptr_t)arg, sizeof(c));
        ksu_lock(s);
        long rc = 0;
        if (c.event == KSU_EVENT_POST_FS_DATA) {
            s->services_started = 0;
        } else if (c.event == KSU_EVENT_MODULE_MOUNTED) {
            s->module_mounted = 1;
        } else if (c.event == KSU_EVENT_SERVICES) {
            if (!s->services_started) {
                s->services_started = 1;
                rc = 1;
            }
        }
        ksu_unlock(s);
        return rc;
    }

    case KSU_IOCTL_SET_SEPOLICY:
    case KSU_IOCTL_NUKE_EXT4_SYSFS:
    case KSU_IOCTL_SET_INIT_PGRP: {
        ksu_lock(s);
        int ok = ksu_caller_is_manager_or_root(s, NULL);
        ksu_unlock(s);
        return ok ? 0 : -EPERM;
    }

    case KSU_IOCTL_DISABLE_ESCAPE_TO_ROOT: {
        if (uid != 0 && !su_sess)
            return -EPERM;
        g_payload_config.ksu_no_escape = 1;
        return 0;
    }

    case KSU_IOCTL_GET_WRAPPER_FD: {
        if (!arg) return -EFAULT;
        ksu_lock(s);
        int ok = su_sess || ksu_caller_is_manager_or_root(s, NULL);
        ksu_unlock(s);
        if (!ok)
            return -EPERM;
        struct ksu_get_wrapper_fd_cmd c;
        memcpy(&c, (const void *)(uintptr_t)arg, sizeof(c));
        int fcmd = (c.flags & O_CLOEXEC) ? 1030 /* F_DUPFD_CLOEXEC */ : 0 /* F_DUPFD */;
        long dupfd = raw_syscall(__NR_fcntl, (long)(int)c.fd, fcmd, 3, 0, 0, 0);
        if (dupfd >= 0)
            vfs_vfd_dup((int)c.fd, (int)dupfd);
        return dupfd;
    }

    case KSU_IOCTL_MANAGE_MARK: {
        if (!arg) return -EFAULT;
        ksu_lock(s);
        int ok = ksu_caller_is_manager_or_root(s, NULL);
        ksu_unlock(s);
        if (!ok) return -EPERM;
        struct ksu_manage_mark_cmd c;
        memcpy(&c, (const void *)(uintptr_t)arg, sizeof(c));
        if (c.operation == 1 /* KSU_MARK_GET */)
            c.result = 1;
        else
            c.result = 0;
        memcpy((void *)(uintptr_t)arg, &c, sizeof(c));
        return 0;
    }

    case KSU_IOCTL_GET_ALLOW_LIST:
    case KSU_IOCTL_GET_DENY_LIST: {
        if (!arg) return -EFAULT;
        uint8_t want_allow = (cmd == KSU_IOCTL_GET_ALLOW_LIST) ? 1u : 0u;
        ksu_lock(s);
        if (!ksu_caller_is_manager_or_root(s, NULL)) {
            ksu_unlock(s);
            return -EPERM;
        }
        struct ksu_get_allow_list_cmd out;
        memset(&out, 0, sizeof(out));
        out.allow = want_allow;
        for (uint32_t i = 0; i < s->profile_count && out.count < 128u; i++) {
            uint32_t puid = (uint32_t)s->profiles[i].curr_uid;
            if (puid == KSU_NOBODY_UID || ksu_is_uid_manager_locked(s, puid))
                continue;
            if ((s->profiles[i].allow_su ? 1u : 0u) == want_allow)
                out.uids[out.count++] = puid;
        }
        ksu_unlock(s);
        memcpy((void *)(uintptr_t)arg, out.uids, sizeof(uint32_t) * out.count);
        memcpy((char *)(uintptr_t)arg + offsetof(struct ksu_get_allow_list_cmd, count),
               &out.count, sizeof(out.count));
        return 0;
    }

    case KSU_IOCTL_NEW_GET_ALLOW_LIST:
    case KSU_IOCTL_NEW_GET_DENY_LIST: {
        if (!arg) return -EFAULT;
        uint8_t want_allow = (cmd == KSU_IOCTL_NEW_GET_ALLOW_LIST) ? 1u : 0u;
        struct ksu_new_get_allow_list_cmd hdr;
        memcpy(&hdr, (const void *)(uintptr_t)arg, sizeof(hdr));
        uint16_t cap = hdr.count;
        uint16_t written = 0, total = 0;
        uint32_t *dst_uids = (uint32_t *)((char *)(uintptr_t)arg + sizeof(hdr));

        ksu_lock(s);
        if (!ksu_caller_is_manager_or_root(s, NULL)) {
            ksu_unlock(s);
            return -EPERM;
        }
        for (uint32_t i = 0; i < s->profile_count; i++) {
            uint32_t puid = (uint32_t)s->profiles[i].curr_uid;
            if (puid == KSU_NOBODY_UID || ksu_is_uid_manager_locked(s, puid))
                continue;
            if ((s->profiles[i].allow_su ? 1u : 0u) == want_allow) {
                if (written < cap)
                    dst_uids[written++] = puid;
                total++;
            }
        }
        ksu_unlock(s);
        hdr.count = written;
        hdr.total_count = total;
        memcpy((void *)(uintptr_t)arg, &hdr, sizeof(hdr));
        return 0;
    }

    case KSU_IOCTL_UID_GRANTED_ROOT: {
        if (!arg) return -EFAULT;
        struct ksu_uid_granted_root_cmd c;
        memcpy(&c, (const void *)(uintptr_t)arg, sizeof(c));
        ksu_lock(s);
        if (!ksu_caller_is_manager_or_root(s, NULL)) {
            ksu_unlock(s);
            return -EPERM;
        }
        c.granted = (uint8_t)ksu_uid_granted_root_locked(s, c.uid);
        ksu_unlock(s);
        memcpy((void *)(uintptr_t)arg, &c, sizeof(c));
        return 0;
    }

    case KSU_IOCTL_UID_SHOULD_UMOUNT: {
        if (!arg) return -EFAULT;
        struct ksu_uid_should_umount_cmd c;
        memcpy(&c, (const void *)(uintptr_t)arg, sizeof(c));
        ksu_lock(s);
        if (!ksu_caller_is_manager_or_root(s, NULL)) {
            ksu_unlock(s);
            return -EPERM;
        }
        c.should_umount = (uint8_t)ksu_uid_should_umount_locked(s, c.uid);
        ksu_unlock(s);
        memcpy((void *)(uintptr_t)arg, &c, sizeof(c));
        return 0;
    }

    case KSU_IOCTL_GET_MANAGER_APPID: {
        if (!arg) return -EFAULT;
        struct ksu_get_manager_appid_cmd c;
        ksu_lock(s);
        if (!ksu_caller_is_manager_or_root(s, NULL)) {
            ksu_unlock(s);
            return -EPERM;
        }
        ksu_refresh_manager_locked(s);
        c.appid = s->manager_appid;
        ksu_unlock(s);
        memcpy((void *)(uintptr_t)arg, &c, sizeof(c));
        return 0;
    }

    case KSU_IOCTL_GET_APP_PROFILE: {
        if (!arg) return -EFAULT;
        struct ksu_get_app_profile_cmd *u = (struct ksu_get_app_profile_cmd *)(uintptr_t)arg;
        uint32_t q_uid = (uint32_t)u->profile.curr_uid;
        ksu_lock(s);
        if (!ksu_caller_is_manager_or_root(s, NULL)) {
            ksu_unlock(s);
            return -EPERM;
        }
        if (q_uid == KSU_NOBODY_UID) {
            struct ksu_app_profile def_nrp;
            memset(&def_nrp, 0, sizeof(def_nrp));
            def_nrp.version = KSU_APP_PROFILE_VER;
            def_nrp.key[0] = '$';
            def_nrp.curr_uid = (int32_t)KSU_NOBODY_UID;
            def_nrp.allow_su = 0;
            def_nrp.nrp_config.use_default = 0;
            def_nrp.nrp_config.profile.umount_modules = s->default_umount_modules ? 1u : 0u;
            u->profile = def_nrp;
            ksu_unlock(s);
            return 0;
        }
        const struct ksu_app_profile *p = ksu_find_profile_locked(s, q_uid);
        if (!p) {
            ksu_unlock(s);
            return -ENOENT;
        }
        u->profile = *p;
        ksu_unlock(s);
        return 0;
    }

    case KSU_IOCTL_SET_APP_PROFILE: {
        if (!arg) return -EFAULT;
        struct ksu_set_app_profile_cmd c;
        memcpy(&c, (const void *)(uintptr_t)arg, sizeof(c));
        ksu_lock(s);
        if (!ksu_caller_is_manager_or_root(s, NULL)) {
            ksu_unlock(s);
            return -EPERM;
        }
        long rc = ksu_set_app_profile_locked(s, &c.profile);
        ksu_unlock(s);
        return rc;
    }

    case KSU_IOCTL_GET_FEATURE: {
        if (!arg) return -EFAULT;
        struct ksu_get_feature_cmd c;
        memcpy(&c, (const void *)(uintptr_t)arg, sizeof(c));
        ksu_lock(s);
        if (!ksu_caller_is_manager_or_root(s, NULL)) {
            ksu_unlock(s);
            return -EPERM;
        }
        c.supported = 0;
        c.value = 0;
        switch (c.feature_id) {
        case KSU_FEATURE_SU_COMPAT:
            c.supported = KSU_FEATURE_FLAG_SUPPORTED;
            c.value = s->su_compat_enabled ? 1u : 0u;
            break;
        case KSU_FEATURE_KERNEL_UMOUNT:
            c.supported = KSU_FEATURE_FLAG_SUPPORTED;
            c.value = s->kernel_umount_enabled ? 1u : 0u;
            break;
        case KSU_FEATURE_ADB_ROOT:
            c.supported = KSU_FEATURE_FLAG_SUPPORTED;
            c.value = s->adb_root_enabled ? 1u : 0u;
            break;
        case KSU_FEATURE_SELINUX_HIDE:
            c.supported = KSU_FEATURE_FLAG_SUPPORTED;
            c.value = s->selinux_hide_enabled ? 1u : 0u;
            break;
        case KSU_FEATURE_SHELL_SU_ADB_ONLY:
            c.supported = KSU_FEATURE_FLAG_SUPPORTED;
            c.value = s->shell_su_adb_only ? 1u : 0u;
            break;
        default:
            break;
        }
        ksu_unlock(s);
        memcpy((void *)(uintptr_t)arg, &c, sizeof(c));
        return 0;
    }

    case KSU_IOCTL_SET_FEATURE: {
        if (!arg) return -EFAULT;
        struct ksu_set_feature_cmd c;
        memcpy(&c, (const void *)(uintptr_t)arg, sizeof(c));
        ksu_lock(s);
        if (!ksu_caller_is_manager_or_root(s, NULL)) {
            ksu_unlock(s);
            return -EPERM;
        }
        long rc = 0;
        uint32_t v = c.value ? 1u : 0u;
        switch (c.feature_id) {
        case KSU_FEATURE_SU_COMPAT:         s->su_compat_enabled = v; break;
        case KSU_FEATURE_KERNEL_UMOUNT:     s->kernel_umount_enabled = v; break;
        case KSU_FEATURE_ADB_ROOT:          s->adb_root_enabled = v; break;
        case KSU_FEATURE_SELINUX_HIDE:      s->selinux_hide_enabled = v; break;
        case KSU_FEATURE_SHELL_SU_ADB_ONLY: s->shell_su_adb_only = v; break;
        default: rc = -EOPNOTSUPP; break;
        }
        ksu_unlock(s);
        return rc;
    }

    case KSU_IOCTL_ADD_TRY_UMOUNT: {
        if (!arg) return -EFAULT;
        struct ksu_add_try_umount_cmd c;
        memcpy(&c, (const void *)(uintptr_t)arg, sizeof(c));
        ksu_lock(s);
        if (!ksu_caller_is_manager_or_root(s, NULL)) {
            ksu_unlock(s);
            return -EPERM;
        }
        long rc = 0;
        if (c.mode == KSU_UMOUNT_WIPE) {
            s->umount_count = 0;
        } else if (c.mode == KSU_UMOUNT_ADD || c.mode == KSU_UMOUNT_DEL) {
            const char *path = (const char *)(uintptr_t)c.arg;
            if (!path || !path[0] || strlen(path) >= 256) {
                rc = -EINVAL;
            } else if (c.mode == KSU_UMOUNT_ADD) {
                int dup = 0;
                for (uint32_t i = 0; i < s->umount_count; i++) {
                    if (!strcmp(s->umounts[i].path, path)) {
                        s->umounts[i].flags = c.flags;
                        dup = 1;
                        break;
                    }
                }
                if (!dup) {
                    if (s->umount_count >= SVBOX_KSU_MAX_UMOUNTS) {
                        rc = -ENOSPC;
                    } else {
                        strcpy(s->umounts[s->umount_count].path, path);
                        s->umounts[s->umount_count].flags = c.flags;
                        s->umount_count++;
                    }
                }
                if (rc == 0)
                    s->module_mounted = 1;
            } else {
                for (uint32_t i = 0; i < s->umount_count; i++) {
                    if (!strcmp(s->umounts[i].path, path)) {
                        for (uint32_t j = i + 1; j < s->umount_count; j++)
                            s->umounts[j - 1] = s->umounts[j];
                        s->umount_count--;
                        break;
                    }
                }
            }
        } else {
            rc = -EINVAL;
        }
        ksu_unlock(s);
        return rc;
    }

    case KSU_IOCTL_GET_UID_POLICY_SNAPSHOT: {
        if (!arg) return -EFAULT;
        struct ksu_get_uid_policy_snapshot_cmd c;
        memcpy(&c, (const void *)(uintptr_t)arg, sizeof(c));
        if (c.reserved[0] || c.reserved[1] || c.reserved[2])
            return -EINVAL;
        ksu_lock(s);
        if (!ksu_caller_is_manager_or_root(s, NULL)) {
            ksu_unlock(s);
            return -EPERM;
        }
        ksu_refresh_manager_locked(s);
        uint32_t needed = 0;
        for (uint32_t i = 0; i < s->profile_count; i++) {
            if ((uint32_t)s->profiles[i].curr_uid != KSU_NOBODY_UID)
                needed++;
        }
        c.generation = s->generation;
        c.count = needed;
        c.manager_appid = s->manager_appid;
        c.default_umount_modules = s->default_umount_modules ? 1u : 0u;
        if (needed > c.capacity) {
            ksu_unlock(s);
            memcpy((void *)(uintptr_t)arg, &c, sizeof(c));
            return -ENOSPC;
        }
        struct ksu_uid_policy *out = (struct ksu_uid_policy *)(uintptr_t)c.entries;
        if (needed && !out) {
            ksu_unlock(s);
            return -EFAULT;
        }
        uint32_t w = 0;
        for (uint32_t i = 0; i < s->profile_count; i++) {
            uint32_t puid = (uint32_t)s->profiles[i].curr_uid;
            if (puid == KSU_NOBODY_UID)
                continue;
            out[w].uid = puid;
            out[w].allow_su = (uint8_t)ksu_uid_granted_root_locked(s, puid);
            out[w].umount_modules = (uint8_t)ksu_uid_should_umount_locked(s, puid);
            out[w].reserved = 0;
            w++;
        }
        ksu_unlock(s);
        memcpy((void *)(uintptr_t)arg, &c, sizeof(c));
        return 0;
    }

    case KSU_IOCTL_GET_UID_POLICY_EVENT_FD: {
        if (!arg) return -EFAULT;
        struct ksu_get_uid_policy_event_fd_cmd c;
        memcpy(&c, (const void *)(uintptr_t)arg, sizeof(c));
        if (c.flags || c.reserved)
            return -EINVAL;
        ksu_lock(s);
        if (!ksu_caller_is_manager_or_root(s, NULL)) {
            ksu_unlock(s);
            return -EPERM;
        }
        ksu_unlock(s);
        return raw_syscall(__NR_eventfd2, 0, 02000000 /* EFD_CLOEXEC */, 0, 0, 0, 0);
    }

    case KSU_IOCTL_GET_SULOG_FD:
        return -EOPNOTSUPP;

    default:
        return -ENOTTY;
    }
}

/* Legacy KernelSU v1 prctl(0xDEADBEEF, cmd, arg3, arg4, &result) support. */
long ksu_handle_prctl(long a[6], int *handled)
{
    *handled = 0;
    if (!ksu_enabled() || (uint32_t)a[0] != KSU_INSTALL_MAGIC1)
        return 0;

    struct svbox_ksu_shm *s = ksu_shm();
    if (!s)
        return 0;

    uint32_t uid = ksu_cur_uid();
    ksu_lock(s);
    ksu_refresh_manager_locked(s);
    int allowed = ksu_uid_granted_root_locked(s, uid);
    int is_mgr = ksu_is_uid_manager_locked(s, uid);
    ksu_unlock(s);

    /* Stealth: unauthorized apps cannot probe legacy prctl supercall. */
    if (!allowed)
        return 0;

    *handled = 1;
    uint32_t cmd = (uint32_t)a[1];
    uint32_t *res = (uint32_t *)(uintptr_t)a[4];

    switch (cmd) {
    case 0: /* CMD_GRANT_ROOT */
        if (ksu_escape_with_root_profile() == 0 && res)
            *res = KSU_INSTALL_MAGIC1;
        return 0;

    case 1: /* CMD_BECOME_MANAGER (used by host tests / explicit manager crown) */
        if (uid == 0 && a[2]) {
            uint32_t appid = (uint32_t)a[2] % KSU_PER_USER_RANGE;
            ksu_lock(s);
            s->manager_appid = appid;
            s->generation++;
            ksu_unlock(s);
            if (res) *res = KSU_INSTALL_MAGIC1;
        }
        return 0;

    case 2: /* CMD_GET_VERSION */
        if (a[2]) *(uint32_t *)(uintptr_t)a[2] = SVBOX_KSU_VERSION;
        if (a[3]) *(uint32_t *)(uintptr_t)a[3] = KSU_GET_INFO_FLAG_LKM | (is_mgr ? KSU_GET_INFO_FLAG_MANAGER : 0u);
        if (res) *res = KSU_INSTALL_MAGIC1;
        return 0;

    case 9: /* CMD_CHECK_SAFEMODE */
        if (a[2]) *(uint32_t *)(uintptr_t)a[2] = s->safe_mode ? 1u : 0u;
        if (res) *res = KSU_INSTALL_MAGIC1;
        return 0;

    case 12: /* CMD_UID_GRANTED_ROOT */
        if (uid == 0 || is_mgr) {
            ksu_lock(s);
            uint8_t g = (uint8_t)ksu_uid_granted_root_locked(s, (uint32_t)a[2]);
            ksu_unlock(s);
            if (a[3]) *(uint8_t *)(uintptr_t)a[3] = g;
            if (res) *res = KSU_INSTALL_MAGIC1;
        }
        return 0;

    case 13: /* CMD_UID_SHOULD_UMOUNT */
        if (uid == 0 || is_mgr) {
            ksu_lock(s);
            uint8_t u = (uint8_t)ksu_uid_should_umount_locked(s, (uint32_t)a[2]);
            ksu_unlock(s);
            if (a[3]) *(uint8_t *)(uintptr_t)a[3] = u;
            if (res) *res = KSU_INSTALL_MAGIC1;
        }
        return 0;

    case 15: /* CMD_GET_APP_PROFILE */
        if ((uid == 0 || is_mgr) && a[2]) {
            if (ksu_handle_ioctl(-1, VFD_KSU_DRIVER, KSU_IOCTL_GET_APP_PROFILE, (unsigned long)a[2]) == 0 && res)
                *res = KSU_INSTALL_MAGIC1;
        }
        return 0;

    case 16: /* CMD_SET_APP_PROFILE */
        if ((uid == 0 || is_mgr) && a[2]) {
            if (ksu_handle_ioctl(-1, VFD_KSU_DRIVER, KSU_IOCTL_SET_APP_PROFILE, (unsigned long)a[2]) == 0 && res)
                *res = KSU_INSTALL_MAGIC1;
        }
        return 0;

    case 17: /* CMD_IS_SU_ENABLED */
        if (a[2]) *(uint8_t *)(uintptr_t)a[2] = s->su_compat_enabled ? 1u : 0u;
        if (res) *res = KSU_INSTALL_MAGIC1;
        return 0;

    case 18: /* CMD_ENABLE_SU */
        if (uid == 0 || is_mgr) {
            ksu_lock(s);
            s->su_compat_enabled = a[2] ? 1u : 0u;
            ksu_unlock(s);
            if (res) *res = KSU_INSTALL_MAGIC1;
        }
        return 0;

    default:
        return 0;
    }
}

void ksu_on_setresuid(uint32_t old_uid, uint32_t new_uid)
{
    if (!ksu_enabled())
        return;
    if (old_uid != 0)
        return;
    uint32_t appid = new_uid % KSU_PER_USER_RANGE;
    int is_app = (appid >= KSU_FIRST_APP_UID && appid <= KSU_LAST_APP_UID);
    int is_iso = (appid >= KSU_FIRST_ISO_UID && appid <= KSU_LAST_ISO_UID);
    if (!is_app && !is_iso && new_uid != KSU_WEBVIEW_ZYGOTE)
        return;

    struct svbox_ksu_shm *s = ksu_shm();
    if (!s)
        return;

    int install_mgr_fd = 0;
    int do_umount = 0;
    uint32_t n_umounts = 0;
    char umount_paths[SVBOX_KSU_MAX_UMOUNTS][256];

    ksu_lock(s);
    ksu_refresh_manager_locked(s);
    if (ksu_is_uid_manager_locked(s, new_uid)) {
        install_mgr_fd = 1;
    } else if (s->kernel_umount_enabled && s->module_mounted &&
               (is_iso || ksu_uid_should_umount_locked(s, new_uid))) {
        do_umount = 1;
        n_umounts = s->umount_count;
        if (n_umounts > SVBOX_KSU_MAX_UMOUNTS)
            n_umounts = SVBOX_KSU_MAX_UMOUNTS;
        for (uint32_t i = 0; i < n_umounts; i++)
            strcpy(umount_paths[i], s->umounts[i].path);
    }
    ksu_unlock(s);

    if (install_mgr_fd) {
        (void)ksu_alloc_driver_fd(VFD_KSU_DRIVER, 1 /* CLOEXEC */);
        return;
    }

    if (do_umount && n_umounts > 0 && mounts_enabled()) {
        /* Only unmount when this process already has (or enters) its private
         * mount namespace (Zygote CLONE_NEWNS); never touch global mounts! */
        if (!(g_payload_config.ns.active_mask & SV_CLONE_NEWNS))
            (void)ns_domain_unshare(SV_CLONE_NEWNS);
        for (uint32_t i = 0; i < n_umounts; i++) {
            if (mounts_remove(umount_paths[i], 1 /* detach */) < 0)
                (void)mounts_unmount_bind(umount_paths[i], 1 /* detach */);
        }
        vfs_dentry_invalidate();
    }
}

int ksu_sucompat_match_path(const char *path)
{
    if (!path || path[0] != '/')
        return 0;
    return !strcmp(path, "/system/bin/su") || !strcmp(path, "/system/xbin/su");
}

int ksu_sucompat_allowed(void)
{
    if (!ksu_enabled() || g_payload_config.ksu_no_escape)
        return 0;
    struct svbox_ksu_shm *s = ksu_shm();
    if (!s || !s->su_compat_enabled)
        return 0;
    uint32_t uid = ksu_cur_uid();
    ksu_lock(s);
    ksu_refresh_manager_locked(s);
    int ok = ksu_uid_granted_root_locked(s, uid);
    ksu_unlock(s);
    return ok;
}

const char *ksu_sucompat_target_guest(void)
{
    char host_ksud[CONFIG_MAX_PATH];
    if (ksu_derive_data_subpath("/adb/ksud", host_ksud, sizeof(host_ksud)) == 0) {
        struct stat st;
        if (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)host_ksud, (long)&st, 0, 0, 0) == 0 &&
            (st.st_mode & 0170000u) == 0100000u && (st.st_mode & 0111u))
            return "/data/adb/ksud";
    }
    if (g_payload_config.ksu_su_bin[0])
        return g_payload_config.ksu_su_bin;
    return "/data/adb/ksud";
}
