/* SPDX-License-Identifier: MIT */
/* Lightweight svc runtime hotspot profiler (Stage 0). */
#define PAYLOAD_BUILD 1
#include <asm/unistd.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "config.h"
#include "hook_runtime.h"
#include "prof.h"

extern long raw_syscall(long number, long a1, long a2, long a3, long a4, long a5, long a6);

_Static_assert(offsetof(struct svbox_prof_state, mem_fast_hits) == 16 &&
               offsetof(struct svbox_prof_state, fast_count) == 48,
               "entry.S accesses mem_fast_hits@16 and fast_count@48");

struct svbox_prof_state *g_prof_state = NULL;

static size_t pf_str(char *buf, size_t cap, size_t pos, const char *s)
{
    while (s && *s && pos + 1 < cap)
        buf[pos++] = *s++;
    return pos;
}

static size_t pf_u64(char *buf, size_t cap, size_t pos, uint64_t v)
{
    char tmp[24];
    int n = 0;
    do {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v && n < 22);
    while (n > 0 && pos + 1 < cap)
        buf[pos++] = tmp[--n];
    return pos;
}

static uint64_t ticks_to_ns(uint64_t ticks, uint64_t freq_hz)
{
    if (!freq_hz || !ticks)
        return 0;
    uint64_t sec = ticks / freq_hz;
    uint64_t rem = ticks % freq_hz;
    if (freq_hz > 1000000000ULL) {
        return sec * 1000000000ULL + (rem / (freq_hz / 1000000000ULL));
    }
    return sec * 1000000000ULL + (rem * 1000000000ULL) / freq_hz;
}

static void format_prof_path(char *out, size_t cap, const char *tmpl, int32_t pid)
{
    size_t pos = 0;
    int replaced = 0;
    for (size_t i = 0; tmpl[i] && pos + 1 < cap; i++) {
        if (tmpl[i] == '%' && tmpl[i + 1] == 'd' && !replaced) {
            pos = pf_u64(out, cap, pos, (uint64_t)(pid > 0 ? pid : 0));
            i++;
            replaced = 1;
        } else {
            out[pos++] = tmpl[i];
        }
    }
    if (!replaced) {
        pos = pf_str(out, cap, pos, ".");
        pos = pf_u64(out, cap, pos, (uint64_t)(pid > 0 ? pid : 0));
    }
    out[pos] = '\0';
}

uint64_t prof_init(void)
{
    if (!g_payload_config.prof_enabled || !g_payload_config.prof_path[0])
        return 0;
    struct svbox_prof_state *p = __atomic_load_n(&g_prof_state, __ATOMIC_ACQUIRE);
    if (p)
        return (uint64_t)(uintptr_t)p;
    size_t sz = (sizeof(struct svbox_prof_state) + 4095u) & ~(size_t)4095u;
    long mem = svbox_internal_mmap(sz, 3 /* PROT_RW */, 0x22 /* MAP_PRIV|ANON */, -1, 0);
    if ((unsigned long)mem >= (unsigned long)-4095)
        return 0;
    hook_note_internal((uintptr_t)mem, sz);
    p = (struct svbox_prof_state *)(uintptr_t)mem;
    p->magic = SVBOX_PROF_MAGIC;
    p->pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    p->freq_hz = prof_cntfrq();
    p->start_ticks = prof_cntvct();
    p->flushed = 0;
    __atomic_store_n(&g_prof_state, p, __ATOMIC_RELEASE);
    g_payload_config.prof_state_addr = (uint64_t)(uintptr_t)p;
    return (uint64_t)(uintptr_t)p;
}

void prof_post_fork(void)
{
    struct svbox_prof_state *p = __atomic_load_n(&g_prof_state, __ATOMIC_ACQUIRE);
    if (!p)
        return;
    uint64_t freq = p->freq_hz;
    memset(p, 0, sizeof(*p));
    p->magic = SVBOX_PROF_MAGIC;
    p->pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    p->freq_hz = freq ? freq : prof_cntfrq();
    p->start_ticks = prof_cntvct();
    p->flushed = 0;
}

void prof_reset_flushed(void)
{
    struct svbox_prof_state *p = __atomic_load_n(&g_prof_state, __ATOMIC_ACQUIRE);
    if (p)
        __atomic_store_n(&p->flushed, 0, __ATOMIC_RELEASE);
}

struct top_row {
    uint32_t nr;
    uint64_t calls;
    uint64_t slow;
    uint64_t fast;
    uint64_t sigsys;
    uint64_t brk;
    uint64_t ns;
};

static void insert_top(struct top_row top[20], int *cnt, const struct top_row *cand, int by_ns)
{
    int n = *cnt;
    uint64_t ckey = by_ns ? cand->ns : cand->calls;
    if (ckey == 0)
        return;
    int pos = n;
    while (pos > 0) {
        uint64_t pkey = by_ns ? top[pos - 1].ns : top[pos - 1].calls;
        if (pkey >= ckey)
            break;
        if (pos < 20)
            top[pos] = top[pos - 1];
        pos--;
    }
    if (pos < 20) {
        top[pos] = *cand;
        if (n < 20)
            *cnt = n + 1;
    }
}

static char g_prof_out[4096];
static struct top_row g_prof_top_ns[20];
static struct top_row g_prof_top_cnt[20];

void prof_flush(const char *reason)
{
    struct svbox_prof_state *p = __atomic_load_n(&g_prof_state, __ATOMIC_ACQUIRE);
    if (!p || !g_payload_config.prof_path[0])
        return;
    if (__atomic_exchange_n(&p->flushed, 1, __ATOMIC_ACQ_REL) != 0)
        return;

    int32_t pid = (int32_t)raw_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
    uint64_t freq = p->freq_hz ? p->freq_hz : prof_cntfrq();
    uint64_t elapsed_ns = ticks_to_ns(prof_cntvct() - p->start_ticks, freq);

    uint64_t tot_fast = 0, tot_slow = 0, tot_sigsys = 0, tot_brk = 0;
    uint64_t tot_slow_ns = 0, tot_sigsys_ns = 0, tot_brk_ns = 0;

    struct top_row *top_ns = g_prof_top_ns;
    struct top_row *top_cnt = g_prof_top_cnt;
    int n_ns = 0, n_cnt = 0;

    for (uint32_t i = 0; i <= SVBOX_PROF_MAX_NR; i++) {
        uint64_t fc = __atomic_load_n(&p->fast_count[i], __ATOMIC_RELAXED);
        uint64_t sc = __atomic_load_n(&p->slow_count[i], __ATOMIC_RELAXED);
        uint64_t st = __atomic_load_n(&p->slow_ticks[i], __ATOMIC_RELAXED);
        uint64_t yc = __atomic_load_n(&p->sigsys_count[i], __ATOMIC_RELAXED);
        uint64_t yt = __atomic_load_n(&p->sigsys_ticks[i], __ATOMIC_RELAXED);
        uint64_t bc = __atomic_load_n(&p->brk_count[i], __ATOMIC_RELAXED);
        uint64_t bt = __atomic_load_n(&p->brk_ticks[i], __ATOMIC_RELAXED);
        if (!fc && !sc && !yc && !bc)
            continue;
        tot_fast += fc;
        tot_slow += sc;
        tot_sigsys += yc;
        tot_brk += bc;
        uint64_t s_ns = ticks_to_ns(st, freq);
        uint64_t y_ns = ticks_to_ns(yt, freq);
        uint64_t b_ns = ticks_to_ns(bt, freq);
        tot_slow_ns += s_ns;
        tot_sigsys_ns += y_ns;
        tot_brk_ns += b_ns;

        struct top_row r;
        r.nr = i;
        r.calls = fc + sc + yc + bc;
        r.slow = sc;
        r.fast = fc;
        r.sigsys = yc;
        r.brk = bc;
        r.ns = s_ns + y_ns + b_ns;
        insert_top(top_ns, &n_ns, &r, 1);
        insert_top(top_cnt, &n_cnt, &r, 0);
    }

    char *out = g_prof_out;
    size_t pos = 0;
    const size_t cap = sizeof(g_prof_out);
    uint64_t grand = tot_fast + tot_slow + tot_sigsys + tot_brk;
    uint64_t sigsys_pm = grand ? (tot_sigsys * 1000ULL) / grand : 0;

    pos = pf_str(out, cap, pos, "# svbox_prof pid=");
    pos = pf_u64(out, cap, pos, (uint64_t)(pid > 0 ? pid : 0));
    pos = pf_str(out, cap, pos, " reason=");
    pos = pf_str(out, cap, pos, reason ? reason : "exit");
    pos = pf_str(out, cap, pos, " exe=");
    pos = pf_str(out, cap, pos, g_payload_config.exec_exe[0] ? g_payload_config.exec_exe : "?");
    pos = pf_str(out, cap, pos, " elapsed_us=");
    pos = pf_u64(out, cap, pos, elapsed_ns / 1000ULL);
    pos = pf_str(out, cap, pos, "\n");

    pos = pf_str(out, cap, pos, "SUMMARY fast=");
    pos = pf_u64(out, cap, pos, tot_fast);
    pos = pf_str(out, cap, pos, " slow=");
    pos = pf_u64(out, cap, pos, tot_slow);
    pos = pf_str(out, cap, pos, " slow_us=");
    pos = pf_u64(out, cap, pos, tot_slow_ns / 1000ULL);
    pos = pf_str(out, cap, pos, " sigsys=");
    pos = pf_u64(out, cap, pos, tot_sigsys);
    pos = pf_str(out, cap, pos, " sigsys_us=");
    pos = pf_u64(out, cap, pos, tot_sigsys_ns / 1000ULL);
    pos = pf_str(out, cap, pos, " sigsys_permille=");
    pos = pf_u64(out, cap, pos, sigsys_pm);
    pos = pf_str(out, cap, pos, " brk=");
    pos = pf_u64(out, cap, pos, tot_brk);
    pos = pf_str(out, cap, pos, " brk_us=");
    pos = pf_u64(out, cap, pos, tot_brk_ns / 1000ULL);
    pos = pf_str(out, cap, pos, "\n");

    pos = pf_str(out, cap, pos, "MEM_FAST mmap=");
    pos = pf_u64(out, cap, pos, __atomic_load_n(&p->mem_fast_hits[0], __ATOMIC_RELAXED));
    pos = pf_str(out, cap, pos, " mprotect=");
    pos = pf_u64(out, cap, pos, __atomic_load_n(&p->mem_fast_hits[1], __ATOMIC_RELAXED));
    pos = pf_str(out, cap, pos, " madvise=");
    pos = pf_u64(out, cap, pos, __atomic_load_n(&p->mem_fast_hits[2], __ATOMIC_RELAXED));
    pos = pf_str(out, cap, pos, " munmap=");
    pos = pf_u64(out, cap, pos, __atomic_load_n(&p->mem_fast_hits[3], __ATOMIC_RELAXED));
    pos = pf_str(out, cap, pos, "\n");

    uint64_t lchunks = __atomic_load_n(&p->lazy_fault_chunks, __ATOMIC_RELAXED);
    uint64_t lbytes = __atomic_load_n(&p->lazy_fault_bytes, __ATOMIC_RELAXED);
    uint64_t lns = ticks_to_ns(__atomic_load_n(&p->lazy_fault_ticks, __ATOMIC_RELAXED), freq);
    pos = pf_str(out, cap, pos, "LAZY_EXEC chunks=");
    pos = pf_u64(out, cap, pos, lchunks);
    pos = pf_str(out, cap, pos, " bytes=");
    pos = pf_u64(out, cap, pos, lbytes);
    pos = pf_str(out, cap, pos, " fault_us=");
    pos = pf_u64(out, cap, pos, lns / 1000ULL);
    pos = pf_str(out, cap, pos, "\n");

    pos = pf_str(out, cap, pos, "VFS_CACHE ro_hit=");
    pos = pf_u64(out, cap, pos, __atomic_load_n(&p->vfs_ro_hit, __ATOMIC_RELAXED));
    pos = pf_str(out, cap, pos, " ro_miss=");
    pos = pf_u64(out, cap, pos, __atomic_load_n(&p->vfs_ro_miss, __ATOMIC_RELAXED));
    pos = pf_str(out, cap, pos, " neg_hit=");
    pos = pf_u64(out, cap, pos, __atomic_load_n(&p->vfs_neg_hit, __ATOMIC_RELAXED));
    pos = pf_str(out, cap, pos, " link_hit=");
    pos = pf_u64(out, cap, pos, __atomic_load_n(&p->vfs_link_hit, __ATOMIC_RELAXED));
    pos = pf_str(out, cap, pos, " link_miss=");
    pos = pf_u64(out, cap, pos, __atomic_load_n(&p->vfs_link_miss, __ATOMIC_RELAXED));
    pos = pf_str(out, cap, pos, "\n");

    pos = pf_str(out, cap, pos, "TOP_BY_NS nr\ttotal\tslow\tfast\tsigsys\tbrk\tus\n");
    for (int i = 0; i < n_ns; i++) {
        pos = pf_str(out, cap, pos, "  ");
        pos = pf_u64(out, cap, pos, top_ns[i].nr);
        pos = pf_str(out, cap, pos, "\t");
        pos = pf_u64(out, cap, pos, top_ns[i].calls);
        pos = pf_str(out, cap, pos, "\t");
        pos = pf_u64(out, cap, pos, top_ns[i].slow);
        pos = pf_str(out, cap, pos, "\t");
        pos = pf_u64(out, cap, pos, top_ns[i].fast);
        pos = pf_str(out, cap, pos, "\t");
        pos = pf_u64(out, cap, pos, top_ns[i].sigsys);
        pos = pf_str(out, cap, pos, "\t");
        pos = pf_u64(out, cap, pos, top_ns[i].brk);
        pos = pf_str(out, cap, pos, "\t");
        pos = pf_u64(out, cap, pos, top_ns[i].ns / 1000ULL);
        pos = pf_str(out, cap, pos, "\n");
    }

    pos = pf_str(out, cap, pos, "TOP_BY_CALLS nr\ttotal\tslow\tfast\tsigsys\tbrk\tus\n");
    for (int i = 0; i < n_cnt; i++) {
        pos = pf_str(out, cap, pos, "  ");
        pos = pf_u64(out, cap, pos, top_cnt[i].nr);
        pos = pf_str(out, cap, pos, "\t");
        pos = pf_u64(out, cap, pos, top_cnt[i].calls);
        pos = pf_str(out, cap, pos, "\t");
        pos = pf_u64(out, cap, pos, top_cnt[i].slow);
        pos = pf_str(out, cap, pos, "\t");
        pos = pf_u64(out, cap, pos, top_cnt[i].fast);
        pos = pf_str(out, cap, pos, "\t");
        pos = pf_u64(out, cap, pos, top_cnt[i].sigsys);
        pos = pf_str(out, cap, pos, "\t");
        pos = pf_u64(out, cap, pos, top_cnt[i].brk);
        pos = pf_str(out, cap, pos, "\t");
        pos = pf_u64(out, cap, pos, top_cnt[i].ns / 1000ULL);
        pos = pf_str(out, cap, pos, "\n");
    }

    char fpath[CONFIG_MAX_PATH + 32];
    format_prof_path(fpath, sizeof(fpath), g_payload_config.prof_path, pid);
    long fd = raw_syscall(__NR_openat, -100 /* AT_FDCWD */, (long)fpath,
                          0x80441 /* O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC */, 0666, 0, 0);
    if (fd >= 0) {
        size_t off = 0;
        while (off < pos) {
            long w = raw_syscall(__NR_write, fd, (long)(out + off), (long)(pos - off), 0, 0, 0);
            if (w <= 0)
                break;
            off += (size_t)w;
        }
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    }
}

void prof_flush_exit(void)
{
    prof_flush("exit_group");
}
