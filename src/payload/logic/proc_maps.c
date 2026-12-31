/* SPDX-License-Identifier: MIT */
/* Virtualizer for /proc/<pid>/maps and /proc/<pid>/smaps. */
#include "vfs_procfs_internal.h"

static size_t format_maps_line(char *dst, size_t cap,
                               uint64_t start, uint64_t end, const char perms[4],
                               uint64_t off, uint64_t dev, uint64_t ino,
                               const char *path)
{
    size_t p = 0;
    p = vfs_proc_append_hex_u64(dst, cap, p, start, 8);
    if (p < cap) dst[p++] = '-';
    p = vfs_proc_append_hex_u64(dst, cap, p, end, 8);
    if (p < cap) dst[p++] = ' ';
    for (int i = 0; i < 4 && p < cap; i++) dst[p++] = perms[i];
    if (p < cap) dst[p++] = ' ';
    p = vfs_proc_append_hex_u64(dst, cap, p, off, 8);
    if (p < cap) dst[p++] = ' ';
    uint32_t maj = (uint32_t)(((dev >> 8) & 0xfffu) | ((dev >> 32) & ~0xfffu));
    uint32_t min = (uint32_t)((dev & 0xffu) | ((dev >> 12) & ~0xffu));
    p = vfs_proc_append_hex_u64(dst, cap, p, maj, 2);
    if (p < cap) dst[p++] = ':';
    p = vfs_proc_append_hex_u64(dst, cap, p, min, 2);
    if (p < cap) dst[p++] = ' ';
    p = vfs_proc_append_u64(dst, cap, p, ino);
    if (path && path[0]) {
        if (p < cap) dst[p++] = ' ';
        while (p < 73 && p < cap) dst[p++] = ' ';
        for (size_t i = 0; path[i] && p < cap; i++) dst[p++] = path[i];
    }
    if (p < cap) dst[p++] = '\n';
    return p;
}

int path_is_internal_runtime(const char *path, size_t len)
{
    if (!path || !len) return 0;
    if (g_payload_config.loader_path[0]) {
        size_t lp = strlen(g_payload_config.loader_path);
        if (len >= lp && !strncmp(path, g_payload_config.loader_path, lp) &&
            (len == lp || path[lp] == ' '))
            return 1;
    }
    if (g_payload_config.hybrid_bridge[0]) {
        size_t bp = strlen(g_payload_config.hybrid_bridge);
        if (len >= bp && !strncmp(path, g_payload_config.hybrid_bridge, bp) &&
            (len == bp || path[bp] == ' '))
            return 1;
    }
    static const char *const suffixes[] = {
        "/.svbox_svc_cache", "/owner.db", "/proctab.bin", "/ksu_state.bin", "/.svbox_ptytab",
        "/memfd:mounts", "/memfd:mounts-ns", "/memfd:elf-mounts", "/memfd:svbox_net_state",
        "/memfd:svbox-handoff", "/memfd:svbox-proctab", "/memfd:svbox-arena",
        "/memfd:svbox-vfs-cache", "/memfd:elf-fd-state", "/memfd:broker-channel", "/memfd:guest-auxv"
    };
    for (size_t s = 0; s < sizeof(suffixes) / sizeof(suffixes[0]); s++) {
        size_t sl = strlen(suffixes[s]);
        if (len >= sl) {
            size_t cmp_len = len;
            if (cmp_len > 10 && !strncmp(path + cmp_len - 10, " (deleted)", 10))
                cmp_len -= 10;
            if (cmp_len >= sl && !strncmp(path + cmp_len - sl, suffixes[s], sl))
                return 1;
        }
    }
    return 0;
}

struct maps_writer {
    int fd;
    long rc;
    size_t used;
    char buf[4096];
};

static void maps_flush(struct maps_writer *w)
{
    if (w->rc < 0 || !w->used) return;
    w->rc = sv_write_all_fd(w->fd, w->buf, w->used);
    w->used = 0;
}

static void maps_emit(struct maps_writer *w, const char *data, size_t len)
{
    if (w->rc < 0 || !len) return;
    if (len >= sizeof(w->buf)) {
        maps_flush(w);
        if (w->rc >= 0) w->rc = sv_write_all_fd(w->fd, data, len);
        return;
    }
    if (w->used + len > sizeof(w->buf))
        maps_flush(w);
    if (w->rc < 0) return;
    memcpy(w->buf + w->used, data, len);
    w->used += len;
}

/* Virtualize /proc/<pid>/maps and /proc/<pid>/smaps:
 * - Omit internal runtime mappings (payload, stub islands, shared state).
 * - Restore guest paths/offsets/dev/ino for copied executable file segments.
 * - Translate any remaining host-side mapped file paths into guest paths. */
long vfs_proc_maps(Bridge *b, int flags)
{
    if (compare_paths("/proc", b->guest) != PATH1_IS_PREFIX)
        return -ENOENT;
    const char *cursor = b->guest + strlen("/proc/");
    long self_pid = raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    long pid = 0;
    if (!strncmp(cursor, "self/", 5) || !strncmp(cursor, "thread-self/", 12)) {
        pid = self_pid;
        cursor = strchr(cursor, '/');
    } else {
        if (*cursor < '1' || *cursor > '9') return -ENOENT;
        while (*cursor >= '0' && *cursor <= '9') pid = pid * 10 + (*cursor++ - '0');
    }
    if (!strncmp(cursor, "/task/", 6)) {
        cursor += 6;
        if (*cursor < '1' || *cursor > '9') return -ENOENT;
        while (*cursor >= '0' && *cursor <= '9') cursor++;
    }
    int is_smaps = 0;
    if (!strcmp(cursor, "/maps")) is_smaps = 0;
    else if (!strcmp(cursor, "/smaps")) is_smaps = 1;
    else if (!strcmp(cursor, "/smaps_rollup")) is_smaps = 2;
    else return -ENOENT;

    int is_self = (pid == self_pid);
    int is_hm = platform_has_cap(PLAT_CAP_HARMONYOS);
    struct vdev_compat32_mm cmm;
    int has_cmm = is_self && vdev_compat32_get_mm(&cmm);
    if (!has_cmm && is_self && g_payload_config.userspace_exec && g_payload_config.main_start_stack) {
        memset(&cmm, 0, sizeof(cmm));
        cmm.start_stack = g_payload_config.main_start_stack;
        has_cmm = 1;
    }
    long kfd = raw_syscall(__NR_openat, AT_FDCWD, (long)b->host, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (kfd < 0) return kfd;

    long mfd = raw_syscall(__NR_memfd_create,
                           (long)(is_smaps == 2 ? "smaps_rollup" : (is_smaps ? "smaps" : "maps")),
                           (flags & O_CLOEXEC) ? 1 : 0, 0, 0, 0, 0);
    if (mfd < 0) {
        raw_syscall(__NR_close, kfd, 0, 0, 0, 0, 0);
        return mfd;
    }

    struct maps_writer w;
    w.fd = (int)mfd;
    w.rc = 0;
    w.used = 0;

    char rbuf[4096];
    char line[1024];
    size_t line_len = 0;
    int skip_smaps_body = 0;
    int exec_copy_smaps = 0;
    uint64_t smaps_rss_kb = 0;
    int eof = 0;

    while (!eof && w.rc >= 0) {
        long nr = raw_syscall(__NR_read, kfd, (long)rbuf, sizeof(rbuf), 0, 0, 0);
        if (nr <= 0) {
            eof = 1;
            if (!line_len) break;
        }
        size_t ri = 0;
        while (w.rc >= 0 && (ri < (size_t)(nr > 0 ? nr : 0) || (eof && line_len > 0))) {
            int got_line = 0;
            if (!eof) {
                while (ri < (size_t)nr) {
                    char ch = rbuf[ri++];
                    if (line_len + 1 < sizeof(line))
                        line[line_len++] = ch;
                    if (ch == '\n') {
                        got_line = 1;
                        break;
                    }
                }
            } else {
                got_line = 1;
            }
            if (!got_line) break;

            if (is_smaps && line_len > 0 && line[0] >= 'A' && line[0] <= 'Z') {
                if (!skip_smaps_body) {
                    if (is_hm && ((line_len >= 8 && !strncmp(line, "Pss_HHP:", 8)) ||
                                  (line_len >= 4 && !strncmp(line, "Purg", 4)))) {
                        /* Omit host-only non-Linux smaps/smaps_rollup metrics. */
                    } else if (exec_copy_smaps) {
                        char sl[96];
                        if (line_len >= 4 && !strncmp(line, "Rss:", 4)) {
                            smaps_rss_kb = parse_kb_value(line, line_len);
                            maps_emit(&w, line, line_len);
                        } else if (line_len >= 14 && !strncmp(line, "Private_Clean:", 14)) {
                            size_t n = format_meminfo_line(sl, sizeof(sl), "Private_Clean:", smaps_rss_kb);
                            maps_emit(&w, sl, n);
                        } else if (line_len >= 14 && !strncmp(line, "Private_Dirty:", 14)) {
                            size_t n = format_meminfo_line(sl, sizeof(sl), "Private_Dirty:", 0);
                            maps_emit(&w, sl, n);
                        } else if (line_len >= 10 && !strncmp(line, "Anonymous:", 10)) {
                            size_t n = format_meminfo_line(sl, sizeof(sl), "Anonymous:", 0);
                            maps_emit(&w, sl, n);
                        } else if (line_len >= 14 && !strncmp(line, "AnonHugePages:", 14)) {
                            size_t n = format_meminfo_line(sl, sizeof(sl), "AnonHugePages:", 0);
                            maps_emit(&w, sl, n);
                        } else if (line_len >= 8 && !strncmp(line, "VmFlags:", 8)) {
                            static const char vf[] = "VmFlags: pr \n";
                            maps_emit(&w, vf, sizeof(vf) - 1);
                        } else {
                            maps_emit(&w, line, line_len);
                        }
                    } else {
                        maps_emit(&w, line, line_len);
                    }
                }
                line_len = 0;
                if (eof) break;
                continue;
            }

            const char *p = line;
            const char *lend = line + line_len;
            uint64_t start = 0, end = 0;
            int header_ok = sv_parse_hex_u64_span(&p, lend, &start) &&
                            p < lend && *p == '-' && (++p, sv_parse_hex_u64_span(&p, lend, &end)) &&
                            p + 6 <= lend && *p == ' ';
            if (!header_ok) {
                skip_smaps_body = 0;
                exec_copy_smaps = 0;
                maps_emit(&w, line, line_len);
                line_len = 0;
                if (eof) break;
                continue;
            }

            const char *perms = p + 1;
            const char *q = perms + 4;
            int fields = 0;
            while (q < lend && fields < 3) {
                while (q < lend && (*q == ' ' || *q == '\t')) q++;
                while (q < lend && *q != ' ' && *q != '\t' && *q != '\n') q++;
                fields++;
            }
            const char *ino_end = q;
            while (q < lend && (*q == ' ' || *q == '\t')) q++;
            const char *path_start = q;
            const char *path_end = lend;
            while (path_end > path_start && (path_end[-1] == '\n' || path_end[-1] == '\r'))
                path_end--;
            size_t path_len = (size_t)(path_end - path_start);

            int is_arena_line = (is_self && is_smaps != 2 && end > start &&
                                 path_len >= 18 && !strncmp(path_start, "/memfd:svbox-arena", 18) &&
                                 hybrid_arena_contains((uintptr_t)start, (size_t)(end - start)));
            int omit = (is_smaps != 2) &&
                       ((end > start &&
                         (is_self ? hook_protected_overlap((uintptr_t)start, (size_t)(end - start))
                                  : hook_fixed_runtime_overlap((uintptr_t)start, (size_t)(end - start)))) ||
                        (!is_arena_line && path_is_internal_runtime(path_start, path_len)) ||
                        (is_arena_line && perms[0] == '-' && perms[1] == '-' && perms[2] == '-' &&
                         !hybrid_arena_has_allocated((uintptr_t)start, (size_t)(end - start))));
            if (omit) {
                skip_smaps_body = 1;
                exec_copy_smaps = 0;
                line_len = 0;
                if (eof) break;
                continue;
            }
            skip_smaps_body = 0;
            exec_copy_smaps = 0;
            smaps_rss_kb = 0;

            int is_anon_or_memfd = (path_len == 0 ||
                                    (path_len >= 7 && !strncmp(path_start, "/memfd:", 7)));
            struct vma_info vma;
            if (is_self && is_smaps == 0 && end > start && is_anon_or_memfd &&
                (is_arena_line || vma_track_next_entry((uintptr_t)start, (uintptr_t)end, &vma))) {
                /* Split kernel-merged shared-memfd or anonymous VMAs back along
                 * tracked file-segment and unsigned-exec boundaries so readers
                 * observe authentic per-segment perms, offsets, and guest paths. */
                uint64_t cur = start;
                while (cur < end) {
                    int has_vma = vma_track_next_entry((uintptr_t)cur, (uintptr_t)end, &vma);
                    uint64_t seg_end = end;
                    int is_file = 0;
                    if (has_vma && (uint64_t)vma.start > cur) {
                        seg_end = (uint64_t)vma.start;
                    } else if (has_vma) {
                        seg_end = ((uint64_t)vma.end < end) ? (uint64_t)vma.end : end;
                        is_file = 1;
                    }
                    uint64_t sub_end = seg_end;
                    int is_exec = (perms[2] == 'x');
                    if (perms[2] == '-') {
                        uintptr_t ex_lo = 0, ex_hi = 0;
                        if (hybrid_exec_next_overlap((uintptr_t)cur, (uintptr_t)seg_end,
                                                     &ex_lo, &ex_hi)) {
                            if ((uint64_t)ex_lo > cur) {
                                sub_end = (uint64_t)ex_lo;
                            } else {
                                sub_end = ((uint64_t)ex_hi < seg_end) ? (uint64_t)ex_hi : seg_end;
                                is_exec = 1;
                            }
                        }
                    }
                    char p4[4] = { perms[0], perms[1], is_exec ? 'x' : perms[2], perms[3] };
                    if (p4[3] == 's' &&
                        (is_arena_line || hybrid_arena_contains((uintptr_t)cur, (size_t)(sub_end - cur))))
                        p4[3] = 'p';
                    char out_line[512];
                    size_t olen = 0;
                    if (is_file) {
                        const char *gpath = vma.path;
                        if (!vma.is_guest_path) {
                            size_t pl = strlen(vma.path);
                            if (pl < sizeof(b->cwd)) {
                                memcpy(b->cwd, vma.path, pl + 1);
                                if (vfs_guest_link_target(b, b->cwd) >= 0)
                                    gpath = b->cwd;
                            }
                        }
                        olen = format_maps_line(out_line, sizeof(out_line),
                                                cur, sub_end, p4,
                                                vma.file_off + (cur - (uint64_t)vma.start),
                                                vma.dev, vma.ino, gpath);
                    } else {
                        olen = format_maps_line(out_line, sizeof(out_line),
                                                cur, sub_end, p4, 0, 0, 0, "");
                    }
                    maps_emit(&w, out_line, olen);
                    if (sub_end <= cur) break;
                    cur = sub_end;
                }
            } else if (is_self && is_smaps == 1 && end > start && is_anon_or_memfd &&
                       (vma_track_lookup((uintptr_t)start, (uintptr_t)end, &vma) ||
                        vma_track_next_entry((uintptr_t)start, (uintptr_t)end, &vma))) {
                if (perms[2] == '-' && hybrid_exec_overlaps((uintptr_t)start, (size_t)(end - start)))
                    ((char *)perms)[2] = 'x';
                if (vma.is_exec_copy && perms[1] != 'w')
                    exec_copy_smaps = 1;
                if (perms[3] == 's' && hybrid_arena_contains((uintptr_t)start, (size_t)(end - start)))
                    ((char *)perms)[3] = 'p';
                const char *gpath = vma.path;
                if (!vma.is_guest_path) {
                    size_t pl = strlen(vma.path);
                    if (pl < sizeof(b->cwd)) {
                        memcpy(b->cwd, vma.path, pl + 1);
                        if (vfs_guest_link_target(b, b->cwd) >= 0)
                            gpath = b->cwd;
                    }
                }
                char out_line[512];
                size_t olen = format_maps_line(out_line, sizeof(out_line),
                                               start, end, perms,
                                               vma.file_off + (start - (uint64_t)vma.start),
                                               vma.dev, vma.ino, gpath);
                maps_emit(&w, out_line, olen);
            } else if (is_arena_line) {
                /* Report managed anonymous arena slices (smaps) as private anon VMAs. */
                if (perms[2] == '-' && hybrid_exec_overlaps((uintptr_t)start, (size_t)(end - start)))
                    ((char *)perms)[2] = 'x';
                if (perms[3] == 's')
                    ((char *)perms)[3] = 'p';
                char out_line[160];
                size_t olen = format_maps_line(out_line, sizeof(out_line),
                                               start, end, perms, 0, 0, 0, "");
                maps_emit(&w, out_line, olen);
            } else if (path_len >= 8 && !strncmp(path_start, "/memfd:", 7) &&
                       vfs_proc_translate_vdev_or_loop_memfd(path_start, path_len, b->cwd, sizeof(b->cwd))) {
                size_t prefix_len = (size_t)(ino_end - line);
                maps_emit(&w, line, prefix_len);
                size_t col = prefix_len;
                maps_emit(&w, " ", 1);
                col++;
                if (col < 73) {
                    static const char spaces[74] =
                        "                                                                         ";
                    maps_emit(&w, spaces, 73 - col);
                }
                maps_emit(&w, b->cwd, strlen(b->cwd));
                maps_emit(&w, "\n", 1);
            } else if (path_len > 0 && path_start[0] == '/' && path_len < sizeof(b->cwd) - 16) {
                int deleted = (path_len > 10 && !strncmp(path_end - 10, " (deleted)", 10));
                size_t core_len = deleted ? (path_len - 10) : path_len;
                memcpy(b->cwd, path_start, core_len);
                b->cwd[core_len] = '\0';
                if (vfs_guest_link_target(b, b->cwd) >= 0 &&
                    (strlen(b->cwd) != core_len || strncmp(b->cwd, path_start, core_len) != 0)) {
                    size_t prefix_len = (size_t)(ino_end - line);
                    maps_emit(&w, line, prefix_len);
                    size_t col = prefix_len;
                    maps_emit(&w, " ", 1);
                    col++;
                    if (col < 73) {
                        static const char spaces[74] =
                            "                                                                         ";
                        maps_emit(&w, spaces, 73 - col);
                    }
                    maps_emit(&w, b->cwd, strlen(b->cwd));
                    if (deleted)
                        maps_emit(&w, " (deleted)", 10);
                    maps_emit(&w, "\n", 1);
                } else {
                    maps_emit(&w, line, line_len);
                }
            } else if (platform_has_cap(PLAT_CAP_HARMONYOS) && path_len > 0 && path_start[0] == '[' &&
                       ((path_len == 8 && !strncmp(path_start, "[kshare]", 8)) ||
                        (path_len == 6 && !strncmp(path_start, "[shmm]", 6)))) {
                const char *vname = (path_len == 8) ? "[vvar]" : "[vdso]";
                size_t prefix_len = (size_t)(path_start - line);
                maps_emit(&w, line, prefix_len);
                maps_emit(&w, vname, 6);
                maps_emit(&w, "\n", 1);
            } else if (has_cmm && is_smaps != 2 && path_len == 0 &&
                       ((cmm.start_stack && start <= cmm.start_stack && cmm.start_stack <= end) ||
                        (cmm.start_brk && cmm.brk > cmm.start_brk && start <= cmm.start_brk && cmm.brk <= end))) {
                const char *tag = (cmm.start_stack && start <= cmm.start_stack && cmm.start_stack <= end)
                    ? "[stack]" : "[heap]";
                size_t prefix_len = (size_t)(ino_end - line);
                maps_emit(&w, line, prefix_len);
                size_t col = prefix_len;
                maps_emit(&w, " ", 1);
                col++;
                if (col < 73) {
                    static const char spaces[74] =
                        "                                                                         ";
                    maps_emit(&w, spaces, 73 - col);
                }
                maps_emit(&w, tag, strlen(tag));
                maps_emit(&w, "\n", 1);
            } else {
                maps_emit(&w, line, line_len);
            }
            line_len = 0;
            if (eof) break;
        }
    }

    maps_flush(&w);
    raw_syscall(__NR_close, kfd, 0, 0, 0, 0, 0);
    if (w.rc >= 0) w.rc = raw_syscall(__NR_lseek, mfd, 0, 0, 0, 0, 0);
    if (w.rc < 0) {
        raw_syscall(__NR_close, mfd, 0, 0, 0, 0, 0);
        return w.rc;
    }
    return mfd;
}

