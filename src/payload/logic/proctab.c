/* SPDX-License-Identifier: MIT */
/* Shared container process table (CONFIG_PROCTAB_FD) for userspace-exec mode. */
#include "vfs_procfs_internal.h"

static long current_id(long number)
{
    return raw_syscall(number, 0, 0, 0, 0, 0, 0);
}

/* Shared process table for userspace-exec mode: kernel /proc/<pid>/cmdline
 * is not updated without kernel execve(2), so each loader instance and
 * prctl(PR_SET_NAME) caller publishes its guest exe + cmdline here. */
static int proctab_state;
static void *proctab_slot;

static struct svbox_proc_entry *proctab_map(void)
{
    int s = __atomic_load_n(&proctab_state, __ATOMIC_ACQUIRE);
    if (s == 2)
        return (struct svbox_proc_entry *)__atomic_load_n(&proctab_slot, __ATOMIC_ACQUIRE);
    if (s == 3 || g_payload_config.proctab_fd < 0)
        return NULL;
    long p = svbox_internal_mmap(CONFIG_PROCTAB_BYTES, 3 /* PROT_READ|PROT_WRITE */,
                                 1 /* MAP_SHARED */, g_payload_config.proctab_fd, 0);
    if (p < 0 && p > -4096) {
        __atomic_store_n(&proctab_state, 3, __ATOMIC_RELEASE);
        return NULL;
    }
    void *expected = NULL;
    if (!__atomic_compare_exchange_n(&proctab_slot, &expected, (void *)p, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        svbox_internal_munmap((void *)p, CONFIG_PROCTAB_BYTES);
        p = (long)expected;
    } else {
        hook_note_internal((uintptr_t)p, CONFIG_PROCTAB_BYTES);
    }
    __atomic_store_n(&proctab_state, 2, __ATOMIC_RELEASE);
    return (struct svbox_proc_entry *)p;
}

static int proctab_find_direct(struct svbox_proc_entry *tab, long pid, struct svbox_proc_entry *out)
{
    if (!tab || pid <= 0)
        return 0;
    for (int i = 0; i < CONFIG_PROCTAB_SLOTS; i++) {
        if (__atomic_load_n(&tab[i].pid, __ATOMIC_RELAXED) != (int32_t)pid)
            continue;
        for (int tries = 0; tries < 8; tries++) {
            uint32_t s1 = __atomic_load_n(&tab[i].seq, __ATOMIC_ACQUIRE);
            if (s1 & 1u) continue;
            struct svbox_proc_entry tmp;
            memcpy(&tmp, &tab[i], sizeof(tmp));
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            uint32_t s2 = __atomic_load_n(&tab[i].seq, __ATOMIC_ACQUIRE);
            if (s1 == s2 && tmp.pid == (int32_t)pid) {
                if (out) *out = tmp;
                return 1;
            }
        }
    }
    return 0;
}

static long read_host_ppid(long pid)
{
    char path[48];
    vfs_proc_format_path(path, pid, 0);
    strcat(path, "/stat");
    long fd = raw_syscall(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return 0;
    char buf[256];
    long n = raw_syscall(__NR_read, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    if (n <= 0) return 0;
    buf[n] = '\0';
    /* Skip past the last ')' of (comm), then state char, then ppid. */
    const char *rp = NULL;
    for (long i = 0; i < n; i++)
        if (buf[i] == ')') rp = buf + i;
    if (!rp) return 0;
    const char *p = rp + 1;
    while (*p == ' ') p++;
    if (!*p) return 0;
    p++; /* skip state */
    while (*p == ' ') p++;
    long ppid = 0;
    while (*p >= '0' && *p <= '9') ppid = ppid * 10 + (*p++ - '0');
    return ppid;
}

int proctab_read_entry(long pid, struct svbox_proc_entry *out)
{
    struct svbox_proc_entry *tab = proctab_map();
    if (!tab || pid <= 0)
        return 0;
    if (proctab_find_direct(tab, pid, out))
        return 1;
    /* Freshly forked container child (before execve or prctl(PR_SET_NAME)):
     * inherit its parent's container entry if ppid is registered. */
    long ppid = read_host_ppid(pid);
    if (ppid > 1 && ppid != pid && proctab_find_direct(tab, ppid, out))
        return 1;
    return 0;
}

volatile int g_proctab_sync_ticks;
static int32_t g_proctab_pub_pid;
static uint32_t g_proctab_pub_hash;
static uint32_t g_proctab_seen_av_hash;

static inline int proctab_bytes_eq(const char *a, const char *b, size_t n)
{
    return sv_bytes_eq(a, b, n);
}

static uint32_t proctab_hash_bytes(const char *buf, size_t len)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        h ^= (unsigned char)buf[i];
        h *= 16777619u;
    }
    return h ? h : 1u;
}

static size_t read_live_guest_cmdline(char *out, size_t cap)
{
    if (!g_payload_config.guest_argv0_addr || g_payload_config.guest_argv_len == 0 || cap < 2)
        return 0;
    const char *av0 = (const char *)(uintptr_t)g_payload_config.guest_argv0_addr;
    size_t len = (size_t)g_payload_config.guest_argv_len;
    if (len > cap - 1)
        len = cap - 1;
    while (len > 1 && av0[len - 1] == '\0' && av0[len - 2] == '\0')
        len--;
    if (len == 0 || av0[0] == '\0')
        return 0;
    memcpy(out, av0, len);
    if (out[len - 1] != '\0')
        out[len++] = '\0';
    return len;
}

static void proctab_write_self(int32_t my_pid, const char *cmd_buf, size_t cl)
{
    struct svbox_proc_entry *tab = proctab_map();
    if (!tab || !cmd_buf || cl == 0)
        return;
    int slot = -1;
    for (int i = 0; i < CONFIG_PROCTAB_SLOTS; i++) {
        if (__atomic_load_n(&tab[i].pid, __ATOMIC_ACQUIRE) == my_pid) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        int start = (my_pid >= 0 ? my_pid : -my_pid) % CONFIG_PROCTAB_SLOTS;
        for (int k = 0; k < CONFIG_PROCTAB_SLOTS; k++) {
            int i = (start + k) % CONFIG_PROCTAB_SLOTS;
            int32_t p = __atomic_load_n(&tab[i].pid, __ATOMIC_RELAXED);
            if (p == 0 || raw_syscall(__NR_kill, p, 0, 0, 0, 0, 0) == -ESRCH) {
                if (__atomic_compare_exchange_n(&tab[i].pid, &p, my_pid, 0,
                                                __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                    slot = i;
                    break;
                }
            }
        }
    }
    if (slot < 0)
        return;

    struct svbox_proc_entry *e = &tab[slot];
    if (cl > sizeof(e->cmd)) {
        cl = sizeof(e->cmd);
    }
    uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
    if (s & 1u) s++;
    __atomic_store_n(&e->seq, s + 1u, __ATOMIC_RELEASE);
    e->pid = my_pid;
    size_t el = strlen(g_payload_config.exec_exe);
    if (el >= sizeof(e->exe)) el = sizeof(e->exe) - 1;
    memcpy(e->exe, g_payload_config.exec_exe, el);
    e->exe[el] = '\0';
    e->exe_len = (uint16_t)el;
    memcpy(e->cmd, cmd_buf, cl);
    e->cmd[cl - 1] = '\0';
    e->cmd_len = (uint16_t)cl;
    __atomic_store_n(&e->seq, s + 2u, __ATOMIC_RELEASE);
}

void proctab_maybe_sync_live_argv(void)
{
    if (!g_payload_config.guest_argv0_addr || g_payload_config.proctab_fd < 0) {
        g_proctab_sync_ticks = 0;
        return;
    }
    long my_pid_l = current_id(__NR_getpid);
    long my_tid_l = current_id(__NR_gettid);
    if (my_tid_l != my_pid_l)
        return;
    if (g_proctab_sync_ticks > 0)
        g_proctab_sync_ticks--;

    char live_buf[256];
    size_t live_len = read_live_guest_cmdline(live_buf, sizeof(live_buf));
    if (live_len == 0)
        return;
    uint32_t h = proctab_hash_bytes(live_buf, live_len);
    if (h != g_proctab_seen_av_hash) {
        proctab_write_self((int32_t)my_pid_l, live_buf, live_len);
        g_proctab_pub_pid = (int32_t)my_pid_l;
        g_proctab_pub_hash = h;
        g_proctab_seen_av_hash = h;
        g_proctab_sync_ticks = 0;
    }
}

void proctab_update_self_from_argv(const char *prctl_name)
{
    if (!proctab_map())
        return;
    long my_pid_l = current_id(__NR_getpid);
    long my_tid_l = current_id(__NR_gettid);
    /* Only the thread-group leader's PR_SET_NAME updates process cmdline;
     * worker thread renames must not clobber /proc/<pid>/cmdline. */
    if (my_tid_l != my_pid_l)
        return;
    int32_t my_pid = (int32_t)my_pid_l;

    char live_buf[256];
    size_t live_len = read_live_guest_cmdline(live_buf, sizeof(live_buf));
    uint32_t live_hash = live_len ? proctab_hash_bytes(live_buf, live_len) : 0;

    /* Detect whether argv[0] has already been overwritten relative to the
     * previous/inherited proctab entry; callers that invoke prctl(PR_SET_NAME)
     * BEFORE overwriting argv[0] still carry the parent's argv here. */
    int live_unchanged = 0;
    if (live_len > 0) {
        struct svbox_proc_entry cur_ent;
        if (proctab_read_entry(my_pid_l, &cur_ent) && cur_ent.cmd_len == live_len &&
            proctab_bytes_eq(cur_ent.cmd, live_buf, live_len))
            live_unchanged = 1;
        else if (g_payload_config.exec_exe[0] &&
                 strlen(g_payload_config.exec_exe) + 1 == live_len &&
                 proctab_bytes_eq(g_payload_config.exec_exe, live_buf, live_len))
            live_unchanged = 1;
    }

    if (live_len > 0 && (!live_unchanged || !prctl_name || !prctl_name[0])) {
        proctab_write_self(my_pid, live_buf, live_len);
        g_proctab_pub_pid = my_pid;
        g_proctab_pub_hash = live_hash;
        g_proctab_seen_av_hash = live_hash;
        g_proctab_sync_ticks = 0;
        return;
    }

    if (prctl_name && prctl_name[0]) {
        char cmd_buf[256];
        size_t l = strlen(prctl_name);
        if (l >= sizeof(cmd_buf)) l = sizeof(cmd_buf) - 1;
        memcpy(cmd_buf, prctl_name, l);
        cmd_buf[l] = '\0';
        size_t cl = l + 1;
        proctab_write_self(my_pid, cmd_buf, cl);
        g_proctab_pub_pid = my_pid;
        g_proctab_pub_hash = proctab_hash_bytes(cmd_buf, cl);
        if (live_len > 0) {
            g_proctab_seen_av_hash = live_hash;
            g_proctab_sync_ticks = 64;
        }
    }
}


size_t proctab_read_and_sync_self(long self_pid, char *dst, size_t cap)
{
    size_t cl = read_live_guest_cmdline(dst, cap);
    if (cl > 0) {
        uint32_t h = proctab_hash_bytes(dst, cl);
        if ((int32_t)self_pid != g_proctab_pub_pid || h != g_proctab_pub_hash) {
            proctab_write_self((int32_t)self_pid, dst, cl);
            g_proctab_pub_pid = (int32_t)self_pid;
            g_proctab_pub_hash = h;
            g_proctab_seen_av_hash = h;
        }
    }
    return cl;
}
