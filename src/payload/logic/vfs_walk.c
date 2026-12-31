/* SPDX-License-Identifier: MIT */
/* VFS path resolution, merged-view lookup, reverse mapping, guarded mount
 * root walking, and union copy-up/create preparation. */
#include "vfs_bridge_internal.h"
#include "ns_domain.h"
#include "payload_util.h"

bool vfs_guest_in_nodac(Bridge *b, const char *guest)
{
    if (!b || !guest || !guest[0])
        return false;
    size_t mid = 0;
    if (binding_table_mount_id(&b->table, guest, &mid) < 0 || mid == 0)
        return false;
    size_t bc = (size_t)g_payload_config.bind_count;
    if (mid <= bc)
        return (g_payload_config.binds[mid - 1].flags & BIND_FLAG_NODAC) != 0;
    size_t slot = mid - 1 - bc;
    return slot < (size_t)b->mount_count && (b->mounts[slot].flags & MOUNT_FLAG_NODAC) != 0;
}

/* The view holding a host path (union_find), NULL if none. */
static const struct union_view *bridge_view(Bridge *b, const char *host, int *layer, const char **rel)
{
    int v = union_find(b->views, b->view_count, host, layer, rel);
    return v < 0 ? NULL : &b->views[v];
}

int vfs_bridge_alias(Bridge *b, const char *host, char *out)
{
    return b->root_union ? union_alias(&b->views[0], host, out) : 0;
}

/* The view whose upper holds host (the longest), NULL if none. */
static const struct union_view *upper_view(Bridge *b, const char *host)
{
    const struct union_view *best = NULL;
    for (int v = 0; v < b->view_count; v++) {
        const struct union_view *u = &b->views[v];
        size_t n = u->length[0];
        if (!strncmp(host, u->layer[0], n) && (host[n] == 0 || host[n] == '/') &&
            (!best || n > best->length[0]))
            best = u;
    }
    return best;
}

static void respell(void *opaque, char *path)
{
    Bridge *b = opaque;
    for (size_t i = 0; i < b->table.count && i < (size_t)g_payload_config.bind_count; i++) {
        const PathBinding *e = &b->table.entries[i];
        uint32_t fold = g_payload_config.binds[i].fold;
        if (!fold || e->guest == UNMOUNTED) continue;
        size_t from = fold - 1, n = strlen(e->guest), k = from;
        if (strncmp(path, e->guest, from)) continue;
        for (; k < n; k++) {
            char x = path[k], y = e->guest[k];
            if (x >= 'A' && x <= 'Z') x |= 0x20;
            if (y >= 'A' && y <= 'Z') y |= 0x20;
            if (x != y) break;
        }
        if (k == n && (path[n] == '\0' || path[n] == '/'))
            memcpy(path + from, e->guest + from, n - from);
    }
}

static PathFrame *deep_frames(void *opaque)
{
    Bridge *b = opaque;
    if (!b->deep_frames) {
        long mem = svbox_internal_mmap(DEEP_FRAMES_SIZE, 3, 0x22, -1, 0);
        if ((unsigned long)mem >= (unsigned long)-4095)
            return NULL;
        b->deep_frames = (PathFrame *)mem;
    }
    return b->deep_frames;
}

static int host_map_hit(Bridge *b, const char *guest, char *host, struct union_hit *hit_out)
{
    if (!hit_out && b->last_map_valid && !strcmp(guest, b->last_map_guest)) {
        strcpy(host, b->last_map_host);
        b->map_view = b->last_map_view;
        return 0;
    }
    int rc = binding_table_map(&b->table, GUEST, guest, host);
    if (rc >= 0 && !strcmp(host, "/dev/full")) {
        /* HarmonyOS SELinux denies access to /dev/full with EACCES, breaking
         * bwrap --dev /dev which bind-mounts /dev/{null,zero,full,random,urandom,tty}.
         * On hosts where /dev/full is inaccessible, fall back to /dev/zero. */
        static int dev_full_denied = -1;
        int d = __atomic_load_n(&dev_full_denied, __ATOMIC_ACQUIRE);
        if (d < 0) {
            struct stat fst;
            long sret = raw_syscall(__NR_newfstatat, AT_FDCWD, (long)"/dev/full",
                                    (long)&fst, AT_SYMLINK_NOFOLLOW, 0, 0);
            d = (sret == -EACCES || sret == -EPERM) ? 1 : 0;
            __atomic_store_n(&dev_full_denied, d, __ATOMIC_RELEASE);
        }
        if (d)
            strcpy(host, "/dev/zero");
    }
    if (rc >= 0 && b->union_on) {
        vfs_bridge_alias(b, host, host);
        const struct union_view *view = upper_view(b, host);
        b->map_view = view;
        if (view) {
            int u = union_map(view, host, hit_out, &b->umemo);
            if (u < 0) return u;
        } else if (hit_out) {
            hit_out->layer = -1;
            hit_out->has_stat = false;
            hit_out->dirs = 0;
        }
    } else if (hit_out) {
        hit_out->layer = -1;
        hit_out->has_stat = false;
        hit_out->dirs = 0;
    }
    if (rc >= 0 && strlen(guest) < PATH_MAX && strlen(host) < PATH_MAX) {
        strcpy(b->last_map_guest, guest);
        strcpy(b->last_map_host, host);
        b->last_map_view = b->map_view;
        b->last_map_valid = true;
    }
    return rc;
}

int vfs_host_map(void *opaque, const char *guest, char *host)
{
    return host_map_hit(opaque, guest, host, NULL);
}

/* Lexical decision for a canonical guest path, before any host lookup. */
int vfs_path_visibility(Bridge *b, const char *guest)
{
    if (!b->reads) return FS_VISIBLE;
    size_t length = strnlen(guest, PATH_MAX);
    if (length == PATH_MAX) return -ENAMETOOLONG;
    memcpy(b->classified, guest, length + 1);
    for (;;) {
        if (length > 1 && b->classified[length - 1] == '/') b->classified[--length] = 0;
        else if (length > 2 && !strcmp(b->classified + length - 2, "/."))
            b->classified[length -= 2] = 0;
        else break;
    }
    if (!length || !strcmp(b->classified, "/.")) strcpy(b->classified, "/");
    size_t mount;
    int rc = binding_table_mount_id(&b->table, b->classified, &mount);
    if (rc < 0) return rc;
    return fs_policy_visibility(&b->policy, mount, b->classified, b->exposed, b->exposed_count);
}

int vfs_watch_hides_child(Bridge *b, const char *guest)
{
    size_t length = strlen(guest);
    for (size_t i = 0; b->reads && i < b->table.count; i++) {
        const char *child = b->table.entries[i].guest;
        size_t parent = 0;
        for (size_t j = 1; child[j]; j++)
            if (child[j] == '/') parent = j;
        if (!parent) parent = 1; /* Direct child of "/". */
        if (parent != length || strncmp(child, guest, length)) continue;
        int visibility = vfs_path_visibility(b, child);
        if (visibility < 0) return visibility;
        if (visibility == FS_HIDDEN) return -EACCES;
    }
    return 0;
}

static int host_lookup(void *opaque, Finality finality, unsigned int depth,
                       const char *guest, char *host)
{
    (void)depth;
    Bridge *b = opaque;
    int visibility = vfs_path_visibility(b, guest);
    if (visibility < 0) return visibility;
    if (visibility == FS_HIDDEN) return -EACCES;

    struct union_hit hit;
    hit.layer = -1;
    hit.has_stat = false;
    hit.dirs = 0;
    int rc = host_map_hit(b, guest, host, b->union_on ? &hit : NULL);
    if (rc < 0)
        return rc;

    if (b->optimistic && (!strcmp(guest, "/") || !vfs_glue_ancestor(b, guest))) {
        for (int i = 0; b->hints && i < b->hints->count; i++)
            if (!strcmp(b->hints->path[i], host))
                return 1;
        return 0;
    }

    /* If union_map already gave us the stat of a final symlink during a
     * deferred open, report it immediately so openat skips the wasted ELOOP. */
    if (finality == FINAL_NORMAL && b->defer_final && b->follow_final &&
        hit.has_stat && (hit.st.st_mode & S_IFMT) == S_IFLNK) {
        b->final_symlink_followed = true;
        return 1;
    }

    if (finality == FINAL_NORMAL && (!b->follow_final || b->defer_final))
        return 0;
    if (!strcmp(guest, "/"))
        return 0;
    for (size_t i = 0; i < b->table.count; i++)
        if (!strcmp(guest, b->table.entries[i].guest)) {
            if (!IS_FINAL(finality) && !b->bypass_dac && owners_dac_active() &&
                !vfs_guest_in_nodac(b, guest) &&
                strncmp(guest, "/proc", 5) != 0) {
                struct stat mst;
                if (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)host, (long)&mst,
                                AT_SYMLINK_NOFOLLOW, 0, 0) == 0 &&
                    (mst.st_mode & S_IFMT) == S_IFDIR &&
                    owners_check_dac(&mst, 1u /* X_OK */) < 0)
                    return -EACCES;
            }
            return 0;
        }

    struct stat st;
    if (b->union_on && b->map_view) {
        if (hit.has_stat) {
            st = hit.st;
            goto have_stat;
        }
        if (hit.layer == -1 && hit.dirs == 0) {
            if (vfs_glue_ancestor(b, guest))
                return 0;
            return IS_FINAL(finality) ? 0 : -ENOENT;
        }
    }

    long ret = raw_syscall(__NR_newfstatat, AT_FDCWD, (long)host, (long)&st,
                          AT_SYMLINK_NOFOLLOW, 0, 0);
    if (ret == -ENOENT && vfs_glue_ancestor(b, guest))
        return 0;
    if (ret == -EACCES) {
        char probe[1];
        long link = raw_syscall(__NR_readlinkat, AT_FDCWD, (long)host, (long)probe, 1, 0, 0);
        if (link >= 0) {
            if (IS_FINAL(finality)) b->final_symlink_followed = true;
            return 1;
        }
        if (link == -EINVAL)
            return 0;
    }
    if (ret < 0)
        return IS_FINAL(finality) ? 0 : (int)ret;

have_stat:;
    if ((st.st_mode & S_IFMT) == S_IFREG && owners_is_symlink(&st))
        st.st_mode = (st.st_mode & ~S_IFMT) | S_IFLNK | 0777;
    unsigned int type = st.st_mode & S_IFMT;
    if (!IS_FINAL(finality) && type != S_IFDIR && type != S_IFLNK)
        return -ENOTDIR;
    if (!IS_FINAL(finality) && type == S_IFDIR && !b->bypass_dac && owners_dac_active() &&
        !vfs_guest_in_nodac(b, guest) && strncmp(guest, "/proc", 5) != 0) {
        if (owners_check_dac(&st, 1u /* X_OK */) < 0)
            return -EACCES;
    }
    if (IS_FINAL(finality) && type != S_IFLNK && strlen(host) < PATH_MAX) {
        b->final_stat = st;
        strcpy(b->final_host, host);
        b->final_valid = true;
    }
    /* Kernel procfs magic symlinks (/proc/<pid>/fd/<n> -> "socket:[...]",
     * "pipe:[...]", "anon_inode:[...]", "/memfd:...", or /proc/<pid>/ns/* ->
     * "net:[...]") do not name filesystem paths: let the host kernel resolve
     * the final magic symlink directly on stat/open instead of expanding it
     * as a relative path under /proc/<pid>/fd/. */
    if (IS_FINAL(finality) && type == S_IFLNK &&
        (strncmp(guest, "/proc/", 6) == 0 ||
         (mounts_enabled() && strncmp(host, "/proc/", 6) == 0))) {
        char probe[32];
        long ln = raw_syscall(__NR_readlinkat, AT_FDCWD, (long)host,
                              (long)probe, (long)(sizeof(probe) - 1), 0, 0);
        if (ln > 0) {
            probe[ln] = '\0';
            if (probe[0] != '/' || strncmp(probe, "/memfd:", 7) == 0)
                return 0;
        }
    }
    if (type == S_IFLNK && IS_FINAL(finality))
        b->final_symlink_followed = true;
    return type == S_IFLNK;
}

int vfs_host_readlink(void *opaque, const char *path, char *out, size_t size)
{
    const Bridge *b = opaque;
    for (int i = 0; b->optimistic && b->hints && i < b->hints->count; i++)
        if (!strcmp(b->hints->path[i], path)) {
            size_t n = strlen(b->hints->target[i]);
            if (n > size) n = size;
            memcpy(out, b->hints->target[i], n);
            return (int)n;
        }
    if (b->root_union && !g_payload_config.isolate) {
        int cached = vfs_ro_readlink(path, out, size);
        if (cached != -EAGAIN)
            return cached;
    }
    long rc = raw_syscall(__NR_readlinkat, AT_FDCWD, (long)path, (long)out,
                          size, 0, 0);
    /* HongMeng Kernel reports /proc/self -> "/proc/<pid>" (absolute) instead of
     * Linux's relative "<pid>", breaking openat(proc_fd, "self/...") after
     * pivot_root moves /proc to /oldroot/proc. Normalize to Linux relative form. */
    if (rc > 6 && (!strcmp(path, "/proc/self") || !strcmp(path, "/proc/thread-self")) &&
        !strncmp(out, "/proc/", 6)) {
        rc -= 6;
        memmove(out, out + 6, (size_t)rc);
    }
    if (rc == -EINVAL && owners_has_symlinks()) {
        struct stat st;
        if (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)path, (long)&st,
                        AT_SYMLINK_NOFOLLOW, 0, 0) == 0 &&
            (st.st_mode & S_IFMT) == S_IFREG && owners_is_symlink(&st)) {
            long fd = raw_syscall(__NR_openat, AT_FDCWD, (long)path,
                                  O_RDONLY | O_CLOEXEC, 0, 0, 0);
            if (fd >= 0) {
                long n = raw_syscall(__NR_read, fd, (long)out, size, 0, 0, 0);
                raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
                if (n >= 0)
                    return (int)n;
            }
        }
    }
    return (int)rc;
}

int vfs_guest_link_target(Bridge *b, char *target)
{
    if (target[0] != '/') return 0;
    if (ro_file_map_reverse(target, b->proc_guest, PATH_MAX)) {
        strcpy(target, b->proc_guest);
        return 0;
    }
    int guarded = g_payload_config.guard == GUARD_READS;
    int rc = vfs_preferred_guest_path(b, target, b->proc_guest);
    if (rc < 0) return guarded ? -EACCES : 0;
    rc = vfs_path_visibility(b, b->proc_guest);
    if (rc < 0) return rc;
    if (rc == FS_HIDDEN) return -EACCES;
    strcpy(target, b->proc_guest);
    return 0;
}

static int ordinary_link(void *opaque, char *path, const char *referrer)
{
    Bridge *b = opaque;
    if (binding_table_map(&b->table, GUEST, "/proc", b->proc_link_host) < 0)
        return 0;
    Comparison c = compare_paths(b->proc_link_host, referrer);
    if (c != PATH1_IS_PREFIX) return 0;
    return vfs_guest_link_target(b, path);
}

static bool union_same(Bridge *b, const char *named, const char *mapped)
{
    if (!b->union_on) return false;
    const char *rel;
    const struct union_view *u = b->map_view;
    if (!u || union_layer_of(u, mapped, &rel) < 0) return false;
    size_t n = u->length[0];
    return !strncmp(named, u->layer[0], n) && !strcmp(named + n, rel);
}

static int visible_guest_path(Bridge *b, const char *host, char *guest)
{
    char *mapped = b->mapped;
    if (vfs_glue_guest(host, guest)) return 0;
    const char *alias = NULL;
    if (b->union_on) {
        if (vfs_bridge_alias(b, host, b->union_named)) {
            alias = b->union_named;
        } else {
            for (int v = 0; v < b->view_count; v++) {
                if (union_alias(&b->views[v], host, b->union_named)) {
                    alias = b->union_named;
                    break;
                }
            }
        }
    }
    if (binding_table_map(&b->table, HOST, host, guest) >= 0 &&
        vfs_host_map(b, guest, mapped) >= 0 &&
        (!strcmp(host, mapped) || (alias && union_same(b, alias, mapped))))
        return 0;
    const char *named = alias ? alias : host;
    int rc = binding_table_map(&b->table, HOST, named, guest);
    if (rc < 0) return rc;
    rc = vfs_host_map(b, guest, mapped);
    if (rc < 0) return rc;
    return strcmp(host, mapped) && !union_same(b, named, mapped) ? -EXDEV : 0;
}

static int observed_guest_path_len(Bridge *b, const char *host, char *guest, size_t *matched_out)
{
    int rc;
    if (vfs_glue_guest(host, guest)) {
        if (matched_out) *matched_out = 0;
        return 0;
    }
    size_t id = b->anchor.mount_id, mapped_id;
    if (id > b->table.count) return -EXDEV;
    const char *host_prefix = id ? b->table.entries[id-1].host : b->table.root;
    const char *guest_prefix = id ? b->table.entries[id-1].guest : "/";
    const struct union_view *ov = b->union_on ? upper_view(b, host_prefix) : NULL;
    const char *named = host;
    bool aliased = false;
    Comparison prefix_match = compare_paths(host_prefix, named);
    if (prefix_match != PATHS_ARE_EQUAL && prefix_match != PATH1_IS_PREFIX) {
        if (b->union_on) {
            int ok = ov ? union_alias(ov, host, b->union_named)
                        : vfs_bridge_alias(b, host, b->union_named);
            if (ok) {
                named = b->union_named;
                aliased = true;
                prefix_match = compare_paths(host_prefix, named);
            }
        }
    }
    if (prefix_match != PATHS_ARE_EQUAL && prefix_match != PATH1_IS_PREFIX)
        return -EXDEV;
    strcpy(guest, named);
    rc = binding_replace_core(guest, host_prefix, guest_prefix);
    if (rc < 0) return rc;
    rc = binding_table_mount_id(&b->table, guest, &mapped_id);
    if (rc < 0) return rc;
    if (mapped_id != id) return -EXDEV;
    char *mapped = b->mapped;
    rc = vfs_host_map(b, guest, mapped);
    if (rc < 0) return rc;
    if (strcmp(host, mapped)) {
        const char *upper_form = aliased ? named : host;
        if (!aliased && b->union_on) {
            if (ov ? union_alias(ov, host, b->union_named)
                   : vfs_bridge_alias(b, host, b->union_named))
                upper_form = b->union_named;
        }
        if (!union_same(b, upper_form, mapped))
            return -EXDEV;
    }
    if (matched_out) {
        size_t plen = strlen(host_prefix);
        if (aliased) {
            const struct union_view *av = ov ? ov : (b->root_union ? &b->views[0] : NULL);
            if (av) {
                const char *rel = NULL;
                int layer = union_layer_of(av, host, &rel);
                if (layer > 0) {
                    size_t ulen = av->length[0];
                    size_t llen = av->length[layer];
                    plen = (plen >= ulen) ? (llen + (plen - ulen)) : llen;
                }
            }
        }
        *matched_out = plen;
    }
    return 0;
}

int vfs_observed_guest_path(Bridge *b, const char *host, char *guest)
{
    return observed_guest_path_len(b, host, guest, NULL);
}

int vfs_preferred_guest_path(Bridge *b, const char *host, char *guest)
{
    struct vfs_open_origin saved = b->anchor;
    size_t best = 0;
    int found = 0;
    for (size_t id = 0; id <= b->table.count; id++) {
        b->anchor = (struct vfs_open_origin){id, true};
        size_t matched = 0;
        if (observed_guest_path_len(b, host, b->proc_candidate, &matched)) continue;
        if (found && matched < best) continue;
        if (vfs_path_visibility(b, b->proc_candidate) == FS_HIDDEN) continue;
        strcpy(guest, b->proc_candidate);
        best = matched;
        found = 1;
    }
    b->anchor = saved;
    return found ? 0 : -EXDEV;
}

static void select_anchor(Bridge *b, int fd)
{
    if (!b->context) return;
    b->anchor_fd = fd;
    b->anchor = (struct vfs_open_origin){0, false};
    if (fd == AT_FDCWD) b->anchor = b->context->cwd;
    else for (size_t i = 0; i < 2; i++)
        if (b->context->fd[i] == fd) { b->anchor = b->context->directory[i]; break; }
}

int vfs_host_fd(void *opaque, int fd, char *guest)
{
    Bridge *b = opaque;
    select_anchor(b, fd);
    struct stat st;
    long ret = raw_syscall(__NR_fstat, fd, (long)&st, 0, 0, 0, 0);
    if (ret < 0)
        return (int)ret;
    if ((st.st_mode & S_IFMT) != S_IFDIR)
        return -ENOTDIR;

    char link[64] = "/proc/self/fd/", digits[16], *host = b->fd_host;
    unsigned int value = (unsigned int)fd;
    size_t count = 0, pos = strlen(link);
    do {
        digits[count++] = '0' + value % 10;
        value /= 10;
    } while (value);
    while (count)
        link[pos++] = digits[--count];
    link[pos] = 0;

    int rc = vfs_host_readlink(opaque, link, host, PATH_MAX);
    if (rc < 0)
        return rc;
    if (rc >= PATH_MAX)
        return -ENAMETOOLONG;
    host[rc] = 0;
    if (b->anchor.known && fd == b->anchor_fd)
        return vfs_observed_guest_path(b, host, guest);
    return visible_guest_path(b, host, guest);
}

long vfs_guest_cwd(Bridge *b)
{
    select_anchor(b, AT_FDCWD);
    long ret = raw_syscall(__NR_getcwd, (long)b->host, sizeof(b->host), 0, 0, 0, 0);
    if (ret < 0)
        return ret;
    if (b->anchor.known && b->anchor_fd == AT_FDCWD)
        return vfs_observed_guest_path(b, b->host, b->cwd);
    return visible_guest_path(b, b->host, b->cwd);
}

static int resolve_once(Bridge *b, int dirfd, const char *path, bool follow);

#define RACED 1
static long mount_root_fd[CONFIG_MOUNT_IDS];
static unsigned long mount_root_dev[CONFIG_MOUNT_IDS], mount_root_ino[CONFIG_MOUNT_IDS];
static uint64_t mount_root_tag[CONFIG_MOUNT_IDS];
static uint32_t g_mount_root_fd_count;

int vfs_walk_has_reserved_fds(void)
{
    return __atomic_load_n(&g_mount_root_fd_count, __ATOMIC_ACQUIRE) != 0;
}

int vfs_walk_fd_is_reserved(int fd)
{
    if (fd < 512 || __atomic_load_n(&g_mount_root_fd_count, __ATOMIC_ACQUIRE) == 0)
        return 0;
    long target = (long)fd + 1;
    for (size_t i = 0; i < CONFIG_MOUNT_IDS; i++) {
        if (__atomic_load_n(&mount_root_fd[i], __ATOMIC_ACQUIRE) == target)
            return 1;
    }
    return 0;
}

int vfs_walk_collect_reserved_fds(int *out, int cap)
{
    if (!out || cap <= 0 || __atomic_load_n(&g_mount_root_fd_count, __ATOMIC_ACQUIRE) == 0)
        return 0;
    int n = 0;
    for (size_t i = 0; i < CONFIG_MOUNT_IDS && n < cap; i++) {
        long v = __atomic_load_n(&mount_root_fd[i], __ATOMIC_ACQUIRE);
        if (v > 0)
            out[n++] = (int)(v - 1);
    }
    return n;
}

void vfs_walk_close_mount_roots(void)
{
    if (__atomic_load_n(&g_mount_root_fd_count, __ATOMIC_ACQUIRE) == 0)
        return;
    for (size_t i = 0; i < CONFIG_MOUNT_IDS; i++) {
        long old = __atomic_exchange_n(&mount_root_fd[i], 0, __ATOMIC_ACQ_REL);
        if (old > 0) {
            __atomic_store_n(&mount_root_tag[i], 0, __ATOMIC_RELEASE);
            raw_syscall(__NR_close, old - 1, 0, 0, 0, 0, 0);
            __atomic_sub_fetch(&g_mount_root_fd_count, 1u, __ATOMIC_ACQ_REL);
        }
    }
}

static long mount_root(Bridge *b, size_t mount, const char *prefix, size_t plen)
{
    if (mount >= CONFIG_MOUNT_IDS) return -EINVAL;
    size_t slot = mount - 1 - (size_t)g_payload_config.bind_count;
    uint32_t id = mount > (size_t)g_payload_config.bind_count && slot < (size_t)b->mount_count ?
        b->mounts[slot].id : 0u;
    uint64_t tag = (mounts_version() & ~0xffffffffULL) | (uint64_t)id;
    long fd = __atomic_load_n(&mount_root_fd[mount], __ATOMIC_ACQUIRE) - 1;
    struct stat st;
    if (fd >= 0 && __atomic_load_n(&mount_root_tag[mount], __ATOMIC_ACQUIRE) == tag &&
        !raw_syscall(__NR_newfstatat, fd, (long)"", (long)&st, AT_EMPTY_PATH, 0, 0) &&
        st.st_dev == __atomic_load_n(&mount_root_dev[mount], __ATOMIC_ACQUIRE) &&
        st.st_ino == __atomic_load_n(&mount_root_ino[mount], __ATOMIC_ACQUIRE) &&
        (st.st_mode & S_IFMT) == S_IFDIR)
        return fd;
    memcpy(b->mapped, plen ? prefix : "/", plen ? plen : 1);
    b->mapped[plen ? plen : 1] = 0;
    long opened = raw_syscall(__NR_openat, AT_FDCWD, (long)b->mapped,
                              O_PATH | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
    if (opened < 0) return opened;
    long high = raw_syscall(__NR_fcntl, opened, F_DUPFD_CLOEXEC, 512, 0, 0, 0);
    if (high >= 0) { raw_syscall(__NR_close, opened, 0, 0, 0, 0, 0); opened = high; }
    if (raw_syscall(__NR_newfstatat, opened, (long)"", (long)&st, AT_EMPTY_PATH, 0, 0) < 0) {
        /* Fallback for kernels that disallow AT_EMPTY_PATH on O_PATH: still record & hide it. */
        if (raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->mapped, (long)&st, 0, 0, 0) < 0) {
            raw_syscall(__NR_close, opened, 0, 0, 0, 0, 0);
            return -ENOENT;
        }
    }
    __atomic_store_n(&mount_root_tag[mount], tag, __ATOMIC_RELEASE);
    __atomic_store_n(&mount_root_dev[mount], st.st_dev, __ATOMIC_RELEASE);
    __atomic_store_n(&mount_root_ino[mount], st.st_ino, __ATOMIC_RELEASE);
    long prev = __atomic_exchange_n(&mount_root_fd[mount], opened + 1, __ATOMIC_ACQ_REL);
    if (prev == 0) {
        __atomic_add_fetch(&g_mount_root_fd_count, 1u, __ATOMIC_ACQ_REL);
    } else if (prev > 0 && prev != opened + 1) {
        raw_syscall(__NR_close, prev - 1, 0, 0, 0, 0, 0);
    }
    return opened;
}

static int secure_host(Bridge *b)
{
    if (!b->secure) return 0;
    if (b->walk_count >= 4) return -ENFILE;
    size_t mount;
    if (binding_table_mount_id(&b->table, b->guest, &mount) < 0) return 0;
    const char *prefix = mount ? b->table.entries[mount - 1].host : b->table.root;
    size_t plen = strlen(prefix);
    while (plen > 1 && prefix[plen - 1] == '/') plen--;
    if (!strncmp(prefix, "/proc", 5) && (plen == 5 || prefix[5] == '/')) return 0;
    if (!strncmp(prefix, "/dev", 4) && (plen == 4 || prefix[4] == '/')) return 0;
    if (plen == 1) plen = 0;
    if (strncmp(b->host, prefix, plen) || (b->host[plen] && b->host[plen] != '/'))
        return 0;
    const char *rest = b->host + plen;
    size_t end = strlen(rest);
    while (end && rest[end - 1] == '/') end--;
    if (!end) return 0;
    size_t base = end;
    while (base && rest[base - 1] != '/') base--;
    if (plen >= PATH_MAX) return -ENAMETOOLONG;
    long root = mount_root(b, mount, prefix, plen);
    if (root < 0) return (int)root;
    long dir = root;
    for (size_t at = 0; at < base;) {
        while (at < base && rest[at] == '/') at++;
        size_t next = at;
        while (next < base && rest[next] != '/') next++;
        if (next == at) break;
        memcpy(b->mapped, rest + at, next - at);
        b->mapped[next - at] = 0;
        long child = raw_syscall(__NR_openat, dir, (long)b->mapped,
                                 O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0, 0, 0);
        if (dir != root) raw_syscall(__NR_close, dir, 0, 0, 0, 0, 0);
        if (child < 0) return child == -ELOOP || child == -ENOTDIR ? RACED : (int)child;
        dir = child;
        at = next;
    }
    if (dir == root) {
        dir = raw_syscall(__NR_fcntl, root, F_DUPFD_CLOEXEC, 256, 0, 0, 0);
        if (dir < 0) return (int)dir;
    }
    bool open_create = (b->open_flags & O_CREAT) && !(b->open_flags & O_PATH);
    bool whole = b->follow_final && !b->defer_final;
    b->secure_nofollow = false;
    if (whole) {
        memcpy(b->mapped, rest + base, end - base);
        b->mapped[end - base] = 0;
        long node = raw_syscall(__NR_openat, dir, (long)b->mapped, O_PATH | O_NOFOLLOW | O_CLOEXEC,
                                0, 0, 0);
        if (node == -ENOENT && open_create) {
            /* Target does not exist yet for openat(O_CREAT): keep the walked
             * parent directory pinned and enforce O_NOFOLLOW on the create. */
            whole = false;
            b->secure_nofollow = true;
        } else {
            raw_syscall(__NR_close, dir, 0, 0, 0, 0, 0);
            if (node < 0) return (int)node;
            struct stat now;
            if (raw_syscall(__NR_newfstatat, node, (long)"", (long)&now, AT_EMPTY_PATH, 0, 0) < 0 ||
                (now.st_mode & S_IFMT) == S_IFLNK ||
                (b->final_valid && (now.st_dev != b->final_stat.st_dev ||
                                    now.st_ino != b->final_stat.st_ino))) {
                raw_syscall(__NR_close, node, 0, 0, 0, 0, 0);
                return RACED;
            }
            dir = node;
        }
    }
    long high = raw_syscall(__NR_fcntl, dir, F_DUPFD_CLOEXEC, 256, 0, 0, 0);
    if (high >= 0) {
        raw_syscall(__NR_close, dir, 0, 0, 0, 0, 0);
        dir = high;
    }
    char name[40] = "/proc/self/fd/";
    size_t n = strlen(name);
    char digits[12];
    int count = 0;
    unsigned long v = (unsigned long)dir;
    do { digits[count++] = '0' + v % 10; v /= 10; } while (v);
    while (count) name[n++] = digits[--count];
    if (whole) {
        name[n] = 0;
        strcpy(b->host, name);
        b->walk_fd[b->walk_count++] = (int)dir;
        return 0;
    }
    name[n++] = '/';
    size_t tail = strlen(rest + base);
    if (n + tail >= PATH_MAX) { raw_syscall(__NR_close, dir, 0, 0, 0, 0, 0); return -ENAMETOOLONG; }
    memmove(b->host + n, rest + base, tail + 1);
    memcpy(b->host, name, n);
    b->walk_fd[b->walk_count++] = (int)dir;
    return 0;
}

bool vfs_lexical_path(const char *path)
{
    for (const char *p = path; *p;) {
        while (*p == '/') p++;
        if (p[0] == '.' && p[1] == '.' && (!p[2] || p[2] == '/')) return false;
        while (*p && *p != '/') p++;
    }
    return true;
}

static int union_prepare(Bridge *b)
{
    const char *rel = "";
    b->uv = b->final_view;
    int layer = b->uv ? union_layer_of(b->uv, b->host, &rel) : -1;
    if (layer < 0) b->uv = NULL;
    b->union_layer = layer;
    if (layer < 0) return 0;
    if (strlen(rel) >= PATH_MAX) return -ENAMETOOLONG;
    strcpy(b->union_rel, rel);
    long rc = 0;
    switch (b->union_op) {
    case UOP_OPEN: {
        long f = b->open_flags;
        bool tmpfile = (f & O_TMPFILE) == O_TMPFILE;
        bool writes = (f & O_ACCMODE) != O_RDONLY || (f & O_TRUNC) || tmpfile;
        if (layer > 0) {
            if (!writes) return (int)union_lazy_fill(b->uv, b->host);
            if ((f & O_CREAT) && (f & O_EXCL)) return -EEXIST;
            rc = union_copy_up(b->uv, b->union_rel, !(f & O_TRUNC) || tmpfile);
            break;
        }
        struct stat st;
        if (!(f & O_CREAT) || tmpfile ||
            !raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->host, (long)&st, AT_SYMLINK_NOFOLLOW, 0, 0))
            return 0;
        bool opaque;
        rc = union_prepare_create(b->uv, b->union_rel, &opaque);
        if (rc == -EEXIST) rc = 0;
        break;
    }
    case UOP_COPY:
        if (layer == 0) return 0;
        rc = union_copy_up(b->uv, b->union_rel, true);
        break;
    case UOP_CREATE:
        if (layer > 0) return -EEXIST;
        rc = union_prepare_create(b->uv, b->union_rel, &b->union_opaque);
        if (rc == -EEXIST) rc = 0;
        break;
    default:
        return 0;
    }
    if (rc < 0) return (int)rc;
    b->umemo.valid = false;
    b->last_map_valid = false;
    if (layer > 0) {
        size_t n = b->uv->length[0];
        if (n + strlen(b->union_rel) >= PATH_MAX) return -ENAMETOOLONG;
        memcpy(b->host, b->uv->layer[0], n);
        strcpy(b->host + n, b->union_rel);
        b->union_layer = 0;
        b->final_valid = false;
    b->final_symlink_followed = false;
    }
    return 0;
}

int vfs_union_fd(Bridge *b, int fd)
{
    if (fd < 0) return -EBADF;
    char link[32] = "/proc/self/fd/", digits[12];
    size_t at = strlen(link);
    int count = 0;
    unsigned v = (unsigned)fd;
    do { digits[count++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (count) link[at++] = digits[--count];
    link[at] = 0;
    int n = vfs_host_readlink(b, link, b->fd_host, PATH_MAX - 1);
    if (n < 0) {
        /* On HongMeng Kernel, readlink(/proc/self/fd/<N>) can return -ENOENT for
         * anonymous/socket/pipe FDs. Distinguish a valid non-path FD (return 0:
         * not in a read-only union lower layer) from an invalid FD (-EBADF). */
        if (n == -ENOENT && raw_syscall(__NR_fcntl, fd, F_GETFD, 0, 0, 0, 0) >= 0)
            return 0;
        return n == -ENOENT ? -EBADF : n;
    }
    b->fd_host[n] = 0;
    const char *rel;
    int layer = 0;
    b->uv = bridge_view(b, b->fd_host, &layer, &rel);
    if (!b->uv) return 0;
    if (layer > 0) strcpy(b->union_rel, rel);
    return layer;
}

int vfs_resolve(Bridge *b, int dirfd, const char *path, bool follow)
{
    b->optimistic = b->optimistic_allowed && path && vfs_lexical_path(path);
    if (b->optimistic && !b->optimistic_used) {
        b->optimistic_used = true;
        broker_strict(1);
    }
    int rc = resolve_once(b, dirfd, path, follow);
    Comparison proc = rc >= 0 && b->optimistic ? compare_paths("/proc", b->guest) : PATHS_ARE_NOT_COMPARABLE;
    if (proc == PATHS_ARE_EQUAL || proc == PATH1_IS_PREFIX) {
        b->force_full = true;
        return -ELOOP;
    }
    if (rc < 0 && b->defer_final) {
        b->defer_final = false;
        rc = resolve_once(b, dirfd, path, follow);
    }
    b->final_match = rc >= 0 && b->final_valid && !strcmp(b->final_host, b->host);
    for (int attempt = 0; rc >= 0 && attempt < 2; attempt++) {
        int s = secure_host(b);
        if (s != RACED) return s < 0 ? s : rc;
        if (attempt) return -ELOOP;
        rc = resolve_once(b, dirfd, path, follow);
        b->final_match = rc >= 0 && b->final_valid && !strcmp(b->final_host, b->host);
    }
    return rc;
}

#define PARENT_DENTRY_SLOTS 128u
#define PARENT_DENTRY_GMAX  256u
#define PARENT_DENTRY_HMAX  384u

struct parent_dentry_slot {
    uint32_t seq;
    uint32_t gen;
    uint64_t hash;
    uint64_t mount_ver;
    uint32_t dir_mask;
    uint32_t child_mask;
    uint16_t glen;
    uint16_t clen;
    uint16_t hlen;
    uint8_t  is_union;
    uint8_t  _pad;
    char guest[PARENT_DENTRY_GMAX];
    char canon[PARENT_DENTRY_GMAX];
    char host[PARENT_DENTRY_HMAX];
};

static struct parent_dentry_slot g_parent_dentry[PARENT_DENTRY_SLOTS];
static uint32_t g_parent_dentry_gen = 1u;

void vfs_dentry_invalidate(void)
{
    __atomic_fetch_add(&g_parent_dentry_gen, 1u, __ATOMIC_RELEASE);
}

static inline bool dentry_bytes_eq(const char *a, const char *b, size_t n)
{
    return sv_bytes_eq(a, b, n) != 0;
}

static uint64_t dentry_hash(const char *s, size_t n)
{
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (unsigned char)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/* Split a clean canonical absolute path into parent [0..plen) and final basename [base..path_len).
 * Rejects any "//", "/.", "/..", trailing '/', or non-canonical form so symlink/dotdot semantics
 * always take the full resolver. */
static bool split_canonical_parent(const char *path, size_t *plen_out,
                                   const char **base_out, size_t *blen_out)
{
    if (!path || path[0] != '/')
        return false;
    size_t last_slash = 0;
    size_t i = 1;
    while (path[i]) {
        if (path[i] == '/') {
            if (path[i - 1] == '/')
                return false;
            last_slash = i;
        } else if (path[i] == '.' && path[i - 1] == '/') {
            char next = path[i + 1];
            if (next == '\0' || next == '/' ||
                (next == '.' && (path[i + 2] == '\0' || path[i + 2] == '/')))
                return false;
        }
        i++;
    }
    if (last_slash == 0 || last_slash + 1 >= i)
        return false;
    if (last_slash >= PARENT_DENTRY_GMAX)
        return false;
    *plen_out = last_slash;
    *base_out = path + last_slash + 1;
    *blen_out = i - last_slash - 1;
    return true;
}

static bool parent_dentry_lookup(const Bridge *b, const char *parent, size_t plen,
                                 char *canon_out, size_t *clen_out,
                                 char *host_out, size_t *hlen_out,
                                 uint8_t *is_union_out,
                                 uint32_t *dir_mask_out, uint32_t *child_mask_out)
{
    uint64_t h = dentry_hash(parent, plen);
    uint32_t gen = __atomic_load_n(&g_parent_dentry_gen, __ATOMIC_ACQUIRE);
    uint64_t mver = b->cached_mount_ver;
    struct parent_dentry_slot *slot = &g_parent_dentry[h & (PARENT_DENTRY_SLOTS - 1u)];
    uint32_t s1 = __atomic_load_n(&slot->seq, __ATOMIC_ACQUIRE);
    if ((s1 & 1u) != 0u || s1 == 0u)
        return false;
    if (slot->gen != gen || slot->mount_ver != mver || slot->hash != h || slot->glen != plen)
        return false;
    uint16_t clen = slot->clen;
    uint16_t hlen = slot->hlen;
    uint8_t is_union = slot->is_union;
    uint32_t dmask = slot->dir_mask;
    uint32_t cmask = slot->child_mask;
    if (clen == 0u || clen >= PARENT_DENTRY_GMAX || (!is_union && (hlen == 0u || hlen >= PARENT_DENTRY_HMAX)))
        return false;
    if (!dentry_bytes_eq(slot->guest, parent, plen))
        return false;
    memcpy(canon_out, slot->canon, clen);
    canon_out[clen] = '\0';
    if (!is_union) {
        memcpy(host_out, slot->host, hlen);
        host_out[hlen] = '\0';
    }
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__atomic_load_n(&slot->seq, __ATOMIC_RELAXED) != s1)
        return false;
    *clen_out = clen;
    *hlen_out = hlen;
    *is_union_out = is_union;
    *dir_mask_out = dmask;
    *child_mask_out = cmask;
    return true;
}

static bool parent_is_cacheable(const Bridge *b, const char *parent, size_t plen, bool allow_union)
{
    if (b->reads || b->secure || b->optimistic || b->mutation ||
        g_payload_config.guard > GUARD_PATHS)
        return false;
    if (!allow_union && b->final_view != NULL)
        return false;
    if (b->union_on && b->root_union) {
        char pcheck[PARENT_DENTRY_GMAX];
        memcpy(pcheck, parent, plen);
        pcheck[plen] = '\0';
        size_t pmid = 0;
        if (binding_table_mount_id(&b->table, pcheck, &pmid) == 0) {
            if (!allow_union && pmid == 0)
                return false;
            if (allow_union && pmid != 0)
                return false;
        }
    }
    if (allow_union && (!b->union_on || !b->root_union || b->final_view != &b->views[0]))
        return false;
    /* Never cache /proc or /dev subtrees. */
    if ((plen >= 5 && dentry_bytes_eq(parent, "/proc", 5) && (plen == 5 || parent[5] == '/')) ||
        (plen >= 4 && dentry_bytes_eq(parent, "/dev", 4) && (plen == 4 || parent[4] == '/')))
        return false;
    /* Reject if any child mount sits under parent, or an overlapping mount uses case-folding. */
    for (size_t i = 0; i < b->table.count; i++) {
        const char *g = b->table.entries[i].guest;
        if (!g || g == UNMOUNTED) continue;
        size_t gl = strlen(g);
        if (gl > plen && dentry_bytes_eq(g, parent, plen) && g[plen] == '/')
            return false;
        if (i < (size_t)g_payload_config.bind_count && g_payload_config.binds[i].fold) {
            if (gl <= plen && dentry_bytes_eq(parent, g, gl) && (gl == plen || parent[gl] == '/'))
                return false;
        }
    }
    char pbuf[PARENT_DENTRY_GMAX];
    memcpy(pbuf, parent, plen);
    pbuf[plen] = '\0';
    if (vfs_glue_ancestor(b, pbuf))
        return false;
    return true;
}

static void parent_dentry_store(const Bridge *b, const char *parent, size_t plen,
                                const char *canon_parent, size_t clen,
                                const char *host_parent, size_t hlen,
                                uint8_t is_union,
                                uint32_t dir_mask, uint32_t child_mask)
{
    if (plen == 0 || plen >= PARENT_DENTRY_GMAX ||
        clen == 0 || clen >= PARENT_DENTRY_GMAX ||
        (!is_union && (hlen == 0 || hlen >= PARENT_DENTRY_HMAX)))
        return;
    uint64_t h = dentry_hash(parent, plen);
    uint32_t gen = __atomic_load_n(&g_parent_dentry_gen, __ATOMIC_ACQUIRE);
    struct parent_dentry_slot *slot = &g_parent_dentry[h & (PARENT_DENTRY_SLOTS - 1u)];
    uint32_t s = __atomic_load_n(&slot->seq, __ATOMIC_RELAXED);
    if (s & 1u)
        return;
    if (!__atomic_compare_exchange_n(&slot->seq, &s, s + 1u, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return;
    slot->gen = gen;
    slot->hash = h;
    slot->mount_ver = b->cached_mount_ver;
    slot->dir_mask = is_union ? dir_mask : 0u;
    slot->child_mask = is_union ? child_mask : 0u;
    slot->glen = (uint16_t)plen;
    slot->clen = (uint16_t)clen;
    slot->hlen = is_union ? 0u : (uint16_t)hlen;
    slot->is_union = is_union;
    memcpy(slot->guest, parent, plen);
    slot->guest[plen] = '\0';
    memcpy(slot->canon, canon_parent, clen);
    slot->canon[clen] = '\0';
    if (!is_union) {
        memcpy(slot->host, host_parent, hlen);
        slot->host[hlen] = '\0';
    }
    __atomic_store_n(&slot->seq, s + 2u, __ATOMIC_RELEASE);
}

static bool simple_basename(const char *s, size_t n)
{
    if (n == 0 || n >= 256)
        return false;
    if ((n == 1 && s[0] == '.') || (n == 2 && s[0] == '.' && s[1] == '.'))
        return false;
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '/' || s[i] == '\0')
            return false;
    }
    return true;
}

static int resolve_once(Bridge *b, int dirfd, const char *path, bool follow)
{
    if (!path)
        return -EFAULT;
    b->umemo.valid = false;
    b->last_map_valid = false;
    b->dentry_hit = false;
    b->union_layer = -1;
    b->follow_final = follow;
    b->final_valid = false;
    b->final_symlink_followed = false;
    b->secure_nofollow = false;
    b->map_view = NULL;
    b->final_view = NULL;

    /* Fast path: verified bind-mount & root-union parent directory dentry cache.
     * Eliminates O(depth) ancestor newfstatat + union_map + mount-table scans on
     * read-only openat/stat/access/readlink under GUARD_NONE and GUARD_PATHS. */
    size_t plen = 0, blen = 0;
    const char *base = NULL;
    bool can_cache_parent = !b->reads && !b->secure && !b->optimistic && !b->mutation &&
                            g_payload_config.guard <= GUARD_PATHS &&
                            split_canonical_parent(path, &plen, &base, &blen);
    if (can_cache_parent) {
        size_t clen = 0, hlen = 0;
        uint8_t is_union = 0;
        uint32_t dmask = 0, cmask = 0;
        if (parent_dentry_lookup(b, path, plen, b->guest, &clen, b->host, &hlen,
                                 &is_union, &dmask, &cmask) &&
            clen + 1 + blen < PATH_MAX) {
            b->guest[clen] = '/';
            memcpy(b->guest + clen + 1, base, blen + 1);
            if (!is_union && hlen + 1 + blen < PATH_MAX) {
                b->host[hlen] = '/';
                memcpy(b->host + hlen + 1, base, blen + 1);
                if (!follow || b->defer_final) {
                    b->dentry_hit = true;
                    return 0;
                }
                struct stat st;
                long sret = raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->host, (long)&st,
                                        AT_SYMLINK_NOFOLLOW, 0, 0);
                if (sret == 0) {
                    unsigned int ft = st.st_mode & S_IFMT;
                    if (ft != S_IFLNK && !(ft == S_IFREG && owners_is_symlink(&st))) {
                        b->final_stat = st;
                        strcpy(b->final_host, b->host);
                        b->final_valid = true;
                        b->dentry_hit = true;
                        return 0;
                    }
                    /* Final component is a symlink: fall through to full resolver. */
                } else if (sret == -ENOENT) {
                    b->dentry_hit = true;
                    return 0;
                }
            } else if (is_union && b->union_on && b->root_union && b->view_count > 0) {
                const struct union_view *uv = &b->views[0];
                size_t ulen = uv->length[0];
                size_t total_glen = clen + 1 + blen;
                if (ulen + total_glen < PATH_MAX) {
                    memcpy(b->host, uv->layer[0], ulen);
                    memcpy(b->host + ulen, b->guest, total_glen + 1);
                    if (uv->ro_upper && dmask != 0u) {
                        b->umemo.view = uv;
                        memcpy(b->umemo.rel, b->guest, clen);
                        b->umemo.rel[clen] = '\0';
                        b->umemo.length = clen;
                        b->umemo.mask = dmask;
                        b->umemo.child_mask = cmask;
                        b->umemo.upper_dir_valid = false;
                        b->umemo.valid = true;
                    }
                    struct union_hit hit;
                    hit.layer = -1;
                    hit.has_stat = false;
                    hit.dirs = 0;
                    int u = union_map(uv, b->host, &hit, &b->umemo);
                    if (u >= 0) {
                        /* Fast 1-hop same-directory relative symlink resolution
                         * (e.g. /usr/lib/aarch64-linux-gnu/libgtk-3.so.0 -> libgtk-3.so.0.x.y). */
                        if (hit.has_stat && follow &&
                            ((hit.st.st_mode & S_IFMT) == S_IFLNK)) {
                            char lbuf[256];
                            int ln = vfs_host_readlink(b, b->host, lbuf, sizeof(lbuf) - 1);
                            if (ln > 0 && simple_basename(lbuf, (size_t)ln) &&
                                clen + 1 + (size_t)ln < PATH_MAX &&
                                ulen + clen + 1 + (size_t)ln < PATH_MAX) {
                                lbuf[ln] = '\0';
                                memcpy(b->guest + clen + 1, lbuf, (size_t)ln + 1);
                                memcpy(b->host, uv->layer[0], ulen);
                                memcpy(b->host + ulen, b->guest, clen + 1 + (size_t)ln + 1);
                                if (uv->ro_upper && dmask != 0u) {
                                    b->umemo.view = uv;
                                    memcpy(b->umemo.rel, b->guest, clen);
                                    b->umemo.rel[clen] = '\0';
                                    b->umemo.length = clen;
                                    b->umemo.mask = dmask;
                                    b->umemo.child_mask = cmask;
                                    b->umemo.upper_dir_valid = false;
                                    b->umemo.valid = true;
                                }
                                hit.layer = -1;
                                hit.has_stat = false;
                                hit.dirs = 0;
                                u = union_map(uv, b->host, &hit, &b->umemo);
                            }
                        }
                        if (u >= 0 && hit.has_stat) {
                            unsigned int ft = hit.st.st_mode & S_IFMT;
                            if (!follow || (ft != S_IFLNK && !(ft == S_IFREG && owners_is_symlink(&hit.st)))) {
                                b->final_stat = hit.st;
                                strcpy(b->final_host, b->host);
                                b->final_valid = true;
                                b->final_view = uv;
                                b->map_view = uv;
                                b->dentry_hit = true;
                                int prc = union_prepare(b);
                                if (prc == 0)
                                    return 0;
                            }
                            /* Multi-hop symlink or prepare fallback: fall through to full resolver. */
                        } else if (u >= 0 && hit.layer == -1 && hit.dirs == 0 && !vfs_glue_ancestor(b, b->guest)) {
                            /* Cached negative lookup across upper + all --lower layers:
                             * pure read-only queries short-circuit -ENOENT with 0 syscalls. */
                            return -ENOENT;
                        }
                    }
                    b->umemo.valid = false;
                }
            }
        }
    }

    strcpy(b->cwd, "/");
    if (path[0] != '/' && dirfd == AT_FDCWD) {
        long ret = vfs_guest_cwd(b);
        if (ret < 0)
            return (int)ret;
    }
    PathOps ops;
    ops.lookup = host_lookup;
    ops.readlink = vfs_host_readlink;
    ops.detranslate = ordinary_link;
    ops.proc_link = vfs_proc_link;
    ops.respell = respell;
    PathResolver resolver = {{b, &ops, b->path_frames, BRIDGE_FRAMES, deep_frames}, b->cwd,
                             vfs_host_fd, vfs_host_map, b->resolve_scratch};
    int rc = resolve_path_core(&resolver, dirfd, path, follow, b->guest, b->host);
    b->final_view = b->map_view;
    if (rc >= 0) {
        int glue = vfs_glue_host(b);
        if (glue < 0) return glue;
        if (glue && b->mutation) {
            struct stat st;
            if (b->attributes) return -EPERM;
            if (!b->creates || raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->host, (long)&st,
                                           AT_SYMLINK_NOFOLLOW, 0, 0) < 0)
                return -EACCES;
        }
    }
    if (rc >= 0 && b->reads) {
        int visibility = vfs_path_visibility(b, b->guest);
        if (visibility < 0) return visibility;
        if (visibility == FS_HIDDEN || (visibility == FS_TRAVERSE && !b->traverse))
            return -EACCES;
    }
    if (rc >= 0 && b->mutation && g_payload_config.guard >= GUARD_PATHS &&
        !(mounts_enabled() && vfs_loop_device(b->guest) != -1) &&
        !ns_domain_match_proc_file(b->guest, NULL)) {
        size_t mount;
        rc = binding_table_mount_id(&b->table, b->guest, &mount);
        if (rc < 0) return rc;
        rc = fd_runtime_check_path_mutation(mount, path[0] == '/' || b->anchor.known);
        struct stat st;
        if (rc == -EROFS && b->creates &&
            !raw_syscall(__NR_newfstatat, AT_FDCWD, (long)b->host, (long)&st,
                         AT_SYMLINK_NOFOLLOW, 0, 0))
            rc = -EEXIST;
    }
    if (rc >= 0 && b->union_on) {
        int u = union_prepare(b);
        if (u < 0) return u;
    }
    /* Populate parent dentry cache when full resolution proved parent is cacheable
     * (either non-symlink final basename, or same-directory symlink inside a root-union dir). */
    if (rc == 0 && can_cache_parent) {
        size_t total_glen = strlen(b->guest);
        size_t total_hlen = strlen(b->host);
        bool same_base = (total_glen > blen + 1 && total_hlen > blen + 1 &&
                          b->guest[total_glen - blen - 1] == '/' &&
                          b->host[total_hlen - blen - 1] == '/' &&
                          dentry_bytes_eq(b->guest + total_glen - blen, base, blen) &&
                          dentry_bytes_eq(b->host + total_hlen - blen, base, blen));
        bool is_union = (b->final_view == &b->views[0] && b->union_on && b->root_union);
        size_t canon_plen = 0;
        size_t host_plen = 0;
        bool ok_pop = false;
        if (same_base && !b->final_symlink_followed) {
            canon_plen = total_glen - blen - 1;
            host_plen = total_hlen - blen - 1;
            ok_pop = (b->union_layer < 0 && !is_union) || is_union;
        } else if (is_union && total_glen > plen + 1 &&
                   b->guest[plen] == '/' &&
                   dentry_bytes_eq(b->guest, path, plen)) {
            /* Final component was a same-directory symlink (e.g. libfoo.so.0 -> libfoo.so.0.1);
             * verify there is no further '/' after plen. */
            const char *tail = b->guest + plen + 1;
            bool plain = true;
            for (size_t k = 0; tail[k]; k++) {
                if (tail[k] == '/') { plain = false; break; }
            }
            if (plain) {
                canon_plen = plen;
                ok_pop = true;
            }
        }
        if (ok_pop && canon_plen > 0 && canon_plen < PARENT_DENTRY_GMAX &&
            parent_is_cacheable(b, path, plen, is_union) &&
            (canon_plen == plen && dentry_bytes_eq(b->guest, path, plen)
                 ? true
                 : parent_is_cacheable(b, b->guest, canon_plen, is_union))) {
            uint32_t dmask = 0u, cmask = 0u;
            if (is_union && b->views[0].ro_upper && b->umemo.valid &&
                b->umemo.view == &b->views[0] && b->umemo.length == canon_plen &&
                dentry_bytes_eq(b->umemo.rel, b->guest, canon_plen)) {
                dmask = b->umemo.mask;
                cmask = b->umemo.child_mask;
            }
            parent_dentry_store(b, path, plen, b->guest, canon_plen,
                                b->host, host_plen, is_union ? 1u : 0u,
                                dmask, cmask);
        }
    }
    return rc;
}
