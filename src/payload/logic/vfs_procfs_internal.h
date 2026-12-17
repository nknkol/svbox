/* SPDX-License-Identifier: MIT */
/* Shared internal helpers across vfs_procfs.c, proctab.c, vfd_table.c, and
 * proc_maps.c. */
#ifndef SVBOX_VFS_PROCFS_INTERNAL_H
#define SVBOX_VFS_PROCFS_INTERNAL_H

#include "vfs_bridge_internal.h"
#include "fake_ids.h"
#include "hook_runtime.h"
#include "hybrid_exec.h"
#include "integrity.h"
#include "payload_util.h"
#include "platform.h"
#include "sigsafe_lock.h"
#include "vdev.h"

/* Formatting and shared helpers (vfs_procfs.c / proc_maps.c). */
int vfs_proc_format_path(char *out, long pid, long tid);
size_t vfs_proc_append_u64(char *dst, size_t cap, size_t pos, uint64_t v);
size_t vfs_proc_append_hex_u64(char *dst, size_t cap, size_t pos, uint64_t v, int min_digits);
int vfs_proc_translate_vdev_or_loop_memfd(const char *path, size_t len, char *out, size_t cap);
uint64_t parse_kb_value(const char *line, size_t len);
size_t format_meminfo_line(char *dst, size_t cap, const char *key, uint64_t kb);
int path_is_internal_runtime(const char *path, size_t len);

/* Shared container process table (proctab.c). */
int proctab_read_entry(long pid, struct svbox_proc_entry *out);
size_t proctab_read_and_sync_self(long self_pid, char *dst, size_t cap);

#endif /* SVBOX_VFS_PROCFS_INTERNAL_H */
