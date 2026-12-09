/* SPDX-License-Identifier: MIT */
/* Generic read-only file overlay map (--ro-file-map FILE):
 * Loads a host TSV manifest ("<guest_path>\t<host_path>\n") once into an
 * anonymous mmap'd open-addressed hash table for O(1) forward (guest -> host)
 * and reverse (host -> guest) lookups. Zero libc dependencies. */
#include "vfs_bridge_internal.h"
#include "sigsafe_lock.h"

struct ro_map_entry {
    const char *guest;
    size_t guest_len;
    const char *host;
    size_t host_len;
};

struct ro_slice_entry {
    const char *guest;
    size_t guest_len;
    const char *host;
    size_t host_len;
    uint64_t start;
    uint64_t len;
};

struct ro_alt_entry {
    const char *key;
    size_t key_len;
    const char *host;
    size_t host_len;
};

struct ro_map_state {
    int loaded; /* 0 = unloaded, 1 = active, -1 = empty/disabled */
    char *raw;
    size_t raw_size;
    struct ro_map_entry *entries;
    size_t count;
    struct ro_slice_entry *slices;
    size_t slice_count;
    struct ro_alt_entry *hashes;
    size_t hash_count;
    struct ro_alt_entry *sonames;
    size_t soname_count;
    uint32_t *fwd_tbl;
    uint32_t *rev_tbl;
    size_t tbl_cap; /* power of 2 */
};

static struct ro_map_state g_ro_map;
static struct svbox_sigsafe_lock g_ro_map_lock;

struct sha_cache_rec {
    uint64_t dev;
    uint64_t ino;
    uint64_t size;
    char hex16[17];
};
static struct sha_cache_rec g_sha_cache[64];
static uint32_t g_sha_cache_next;
static struct svbox_sigsafe_lock g_sha_cache_lock;

static inline void ro_map_lock(void)
{
    svbox_sigsafe_lock(&g_ro_map_lock);
}

static inline void ro_map_unlock(void)
{
    svbox_sigsafe_unlock(&g_ro_map_lock);
}

static int bytes_eq(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

static uint64_t fnv1a_bytes(const char *s, size_t n)
{
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint8_t)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int parse_hex_u64(const char *s, size_t n, uint64_t *out)
{
    if (!s || n == 0)
        return 0;
    size_t i = 0;
    if (n >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
        i = 2;
    if (i >= n)
        return 0;
    uint64_t v = 0;
    for (; i < n; i++) {
        char c = s[i];
        uint64_t d;
        if (c >= '0' && c <= '9') d = (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint64_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint64_t)(c - 'A' + 10);
        else return 0;
        v = (v << 4) | d;
    }
    *out = v;
    return 1;
}

static int ro_map_ensure_loaded(void)
{
    int st = __atomic_load_n(&g_ro_map.loaded, __ATOMIC_ACQUIRE);
    if (st != 0)
        return st > 0;
    ro_map_lock();
    st = __atomic_load_n(&g_ro_map.loaded, __ATOMIC_ACQUIRE);
    if (st != 0) {
        ro_map_unlock();
        return st > 0;
    }
    const char *path = g_payload_config.ro_file_map;
    if (!path[0]) {
        __atomic_store_n(&g_ro_map.loaded, -1, __ATOMIC_RELEASE);
        ro_map_unlock();
        return 0;
    }
    long fd = raw_syscall(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) {
        __atomic_store_n(&g_ro_map.loaded, -1, __ATOMIC_RELEASE);
        ro_map_unlock();
        return 0;
    }
    struct stat sb;
    if (raw_syscall(__NR_fstat, fd, (long)&sb, 0, 0, 0, 0) < 0 || sb.st_size <= 0 ||
        sb.st_size > 16 * 1024 * 1024) {
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        __atomic_store_n(&g_ro_map.loaded, -1, __ATOMIC_RELEASE);
        ro_map_unlock();
        return 0;
    }
    size_t fsz = (size_t)sb.st_size;
    size_t raw_map_sz = (fsz + 1 + 4095) & ~(size_t)4095;
    long raw_addr = svbox_internal_mmap(raw_map_sz, 3 /* PROT_READ|PROT_WRITE */,
                                        0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
    if ((unsigned long)raw_addr >= (unsigned long)-4095) {
        raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
        __atomic_store_n(&g_ro_map.loaded, -1, __ATOMIC_RELEASE);
        ro_map_unlock();
        return 0;
    }
    char *buf = (char *)(uintptr_t)raw_addr;
    size_t got = 0;
    while (got < fsz) {
        long r = raw_syscall(__NR_read, fd, (long)(buf + got), (long)(fsz - got), 0, 0, 0);
        if (r <= 0)
            break;
        got += (size_t)r;
    }
    raw_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
    buf[got] = '\0';

    /* First pass: count valid whole-file, byte-range slice, #sha256:, and #soname: lines. */
    size_t nlines = 0;
    size_t nslices = 0;
    size_t nhashes = 0;
    size_t nsonames = 0;
    for (size_t i = 0; i < got; ) {
        size_t start = i;
        while (i < got && buf[i] != '\n') i++;
        size_t end = i;
        if (i < got && buf[i] == '\n') i++;
        while (end > start && (buf[end - 1] == '\r' || buf[end - 1] == ' ')) end--;
        if (end > start && buf[start] == '/') {
            size_t t1 = start;
            while (t1 < end && buf[t1] != '\t') t1++;
            if (t1 > start && t1 + 1 < end && buf[t1 + 1] == '/') {
                size_t t2 = t1 + 1;
                while (t2 < end && buf[t2] != '\t') t2++;
                if (t2 < end) {
                    size_t t3 = t2 + 1;
                    while (t3 < end && buf[t3] != '\t') t3++;
                    uint64_t s_off = 0, s_len = 0;
                    if (t3 < end &&
                        parse_hex_u64(buf + t2 + 1, t3 - (t2 + 1), &s_off) &&
                        parse_hex_u64(buf + t3 + 1, end - (t3 + 1), &s_len) &&
                        s_len > 0)
                        nslices++;
                } else {
                    nlines++;
                }
            }
        } else if (end > start + 8 && bytes_eq(buf + start, "#sha256:", 8)) {
            size_t t1 = start + 8;
            while (t1 < end && buf[t1] != '\t') t1++;
            if (t1 > start + 8 && t1 + 1 < end && buf[t1 + 1] == '/')
                nhashes++;
        } else if (end > start + 8 && bytes_eq(buf + start, "#soname:", 8)) {
            size_t t1 = start + 8;
            while (t1 < end && buf[t1] != '\t') t1++;
            if (t1 > start + 8 && t1 + 1 < end && buf[t1 + 1] == '/')
                nsonames++;
        }
    }
    if (nlines == 0 && nslices == 0 && nhashes == 0 && nsonames == 0) {
        raw_syscall(__NR_munmap, raw_addr, (long)raw_map_sz, 0, 0, 0, 0);
        __atomic_store_n(&g_ro_map.loaded, -1, __ATOMIC_RELEASE);
        ro_map_unlock();
        return 0;
    }

    size_t cap = 64;
    while (cap < nlines * 2 + 16)
        cap <<= 1;
    size_t entries_bytes = nlines * sizeof(struct ro_map_entry);
    size_t slices_bytes = nslices * sizeof(struct ro_slice_entry);
    size_t hashes_bytes = nhashes * sizeof(struct ro_alt_entry);
    size_t sonames_bytes = nsonames * sizeof(struct ro_alt_entry);
    size_t tbl_bytes = cap * sizeof(uint32_t);
    size_t meta_sz = (entries_bytes + slices_bytes + hashes_bytes + sonames_bytes + tbl_bytes * 2 + 4095) & ~(size_t)4095;
    long meta_addr = svbox_internal_mmap(meta_sz, 3 /* PROT_READ|PROT_WRITE */,
                                         0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
    if ((unsigned long)meta_addr >= (unsigned long)-4095) {
        raw_syscall(__NR_munmap, raw_addr, (long)raw_map_sz, 0, 0, 0, 0);
        __atomic_store_n(&g_ro_map.loaded, -1, __ATOMIC_RELEASE);
        ro_map_unlock();
        return 0;
    }
    struct ro_map_entry *entries = (struct ro_map_entry *)(uintptr_t)meta_addr;
    struct ro_slice_entry *slices = (struct ro_slice_entry *)((char *)entries + entries_bytes);
    struct ro_alt_entry *hashes = (struct ro_alt_entry *)((char *)slices + slices_bytes);
    struct ro_alt_entry *sonames = (struct ro_alt_entry *)((char *)hashes + hashes_bytes);
    uint32_t *fwd = (uint32_t *)((char *)sonames + sonames_bytes);
    uint32_t *rev = (uint32_t *)((char *)fwd + tbl_bytes);
    /* Slots store (index + 1); 0 means empty. Anonymous mmap is zero-filled. */
    size_t mask = cap - 1;
    size_t count = 0;
    size_t scount = 0;
    size_t hcount = 0;
    size_t ncount = 0;

    for (size_t i = 0; i < got; ) {
        size_t start = i;
        while (i < got && buf[i] != '\n') i++;
        size_t end = i;
        if (i < got && buf[i] == '\n') i++;
        while (end > start && (buf[end - 1] == '\r' || buf[end - 1] == ' ')) end--;
        if (end <= start)
            continue;
        if (end > start + 8 && bytes_eq(buf + start, "#sha256:", 8)) {
            if (hcount >= nhashes) continue;
            size_t t1 = start + 8;
            while (t1 < end && buf[t1] != '\t') t1++;
            if (t1 <= start + 8 || t1 + 1 >= end || buf[t1 + 1] != '/') continue;
            buf[t1] = '\0';
            buf[end] = '\0';
            hashes[hcount].key = buf + start + 8;
            hashes[hcount].key_len = t1 - (start + 8);
            hashes[hcount].host = buf + t1 + 1;
            hashes[hcount].host_len = end - (t1 + 1);
            hcount++;
            continue;
        }
        if (end > start + 8 && bytes_eq(buf + start, "#soname:", 8)) {
            if (ncount >= nsonames) continue;
            size_t t1 = start + 8;
            while (t1 < end && buf[t1] != '\t') t1++;
            if (t1 <= start + 8 || t1 + 1 >= end || buf[t1 + 1] != '/') continue;
            buf[t1] = '\0';
            buf[end] = '\0';
            sonames[ncount].key = buf + start + 8;
            sonames[ncount].key_len = t1 - (start + 8);
            sonames[ncount].host = buf + t1 + 1;
            sonames[ncount].host_len = end - (t1 + 1);
            ncount++;
            continue;
        }
        if (buf[start] != '/')
            continue;
        size_t t1 = start;
        while (t1 < end && buf[t1] != '\t') t1++;
        if (t1 <= start || t1 + 1 >= end || buf[t1 + 1] != '/')
            continue;
        size_t t2 = t1 + 1;
        while (t2 < end && buf[t2] != '\t') t2++;
        if (t2 < end) {
            if (scount >= nslices)
                continue;
            size_t t3 = t2 + 1;
            while (t3 < end && buf[t3] != '\t') t3++;
            uint64_t s_off = 0, s_len = 0;
            if (t3 >= end ||
                !parse_hex_u64(buf + t2 + 1, t3 - (t2 + 1), &s_off) ||
                !parse_hex_u64(buf + t3 + 1, end - (t3 + 1), &s_len) ||
                s_len == 0)
                continue;
            buf[t1] = '\0';
            buf[t2] = '\0';
            slices[scount].guest = buf + start;
            slices[scount].guest_len = t1 - start;
            slices[scount].host = buf + t1 + 1;
            slices[scount].host_len = t2 - (t1 + 1);
            slices[scount].start = s_off;
            slices[scount].len = s_len;
            scount++;
            continue;
        }
        if (count >= nlines)
            continue;
        buf[t1] = '\0';
        buf[end] = '\0';
        const char *g = buf + start;
        size_t gl = t1 - start;
        const char *h = buf + t1 + 1;
        size_t hl = end - (t1 + 1);

        entries[count].guest = g;
        entries[count].guest_len = gl;
        entries[count].host = h;
        entries[count].host_len = hl;
        uint32_t slot_val = (uint32_t)(count + 1);

        /* Insert into forward table (first entry wins on duplicate guest). */
        size_t fi = (size_t)(fnv1a_bytes(g, gl) & mask);
        while (fwd[fi] != 0) {
            const struct ro_map_entry *e = &entries[fwd[fi] - 1];
            if (e->guest_len == gl && bytes_eq(e->guest, g, gl))
                break;
            fi = (fi + 1) & mask;
        }
        if (fwd[fi] == 0)
            fwd[fi] = slot_val;

        /* Insert into reverse table (first canonical guest wins if deduplicated). */
        size_t ri = (size_t)(fnv1a_bytes(h, hl) & mask);
        while (rev[ri] != 0) {
            const struct ro_map_entry *e = &entries[rev[ri] - 1];
            if (e->host_len == hl && bytes_eq(e->host, h, hl))
                break;
            ri = (ri + 1) & mask;
        }
        if (rev[ri] == 0)
            rev[ri] = slot_val;

        count++;
    }

    g_ro_map.raw = buf;
    g_ro_map.raw_size = raw_map_sz;
    g_ro_map.entries = entries;
    g_ro_map.count = count;
    g_ro_map.slices = slices;
    g_ro_map.slice_count = scount;
    g_ro_map.hashes = hashes;
    g_ro_map.hash_count = hcount;
    g_ro_map.sonames = sonames;
    g_ro_map.soname_count = ncount;
    g_ro_map.fwd_tbl = fwd;
    g_ro_map.rev_tbl = rev;
    g_ro_map.tbl_cap = cap;
    __atomic_store_n(&g_ro_map.loaded, 1, __ATOMIC_RELEASE);
    ro_map_unlock();
    return 1;
}

int ro_file_map_lookup(const char *guest, char *host_out, size_t cap)
{
    if (!guest || guest[0] != '/' || !g_payload_config.ro_file_map[0])
        return 0;
    if (!ro_map_ensure_loaded())
        return 0;
    size_t gl = strlen(guest);
    size_t mask = g_ro_map.tbl_cap - 1;
    size_t idx = (size_t)(fnv1a_bytes(guest, gl) & mask);
    while (g_ro_map.fwd_tbl[idx] != 0) {
        const struct ro_map_entry *e = &g_ro_map.entries[g_ro_map.fwd_tbl[idx] - 1];
        if (e->guest_len == gl && bytes_eq(e->guest, guest, gl)) {
            if (e->host_len + 1 > cap)
                return 0;
            memcpy(host_out, e->host, e->host_len + 1);
            return 1;
        }
        idx = (idx + 1) & mask;
    }
    return 0;
}

int ro_file_map_reverse(const char *host, char *guest_out, size_t cap)
{
    if (!host || host[0] != '/' || !g_payload_config.ro_file_map[0])
        return 0;
    if (!ro_map_ensure_loaded())
        return 0;
    size_t hl = strlen(host);
    size_t mask = g_ro_map.tbl_cap - 1;
    size_t idx = (size_t)(fnv1a_bytes(host, hl) & mask);
    while (g_ro_map.rev_tbl[idx] != 0) {
        const struct ro_map_entry *e = &g_ro_map.entries[g_ro_map.rev_tbl[idx] - 1];
        if (e->host_len == hl && bytes_eq(e->host, host, hl)) {
            if (e->guest_len + 1 > cap)
                return 0;
            memcpy(guest_out, e->guest, e->guest_len + 1);
            return 1;
        }
        idx = (idx + 1) & mask;
    }
    return 0;
}

int ro_file_map_lookup_slice(const char *guest, uint64_t file_off, uint64_t map_len,
                             char *host_out, size_t cap, uint64_t *slice_off_out)
{
    if (!guest || guest[0] != '/' || !g_payload_config.ro_file_map[0] || map_len == 0)
        return 0;
    if (!ro_map_ensure_loaded() || g_ro_map.slice_count == 0)
        return 0;
    size_t gl = strlen(guest);
    for (size_t i = 0; i < g_ro_map.slice_count; i++) {
        const struct ro_slice_entry *s = &g_ro_map.slices[i];
        if (s->guest_len != gl || !bytes_eq(s->guest, guest, gl))
            continue;
        uint64_t end = s->start + ((s->len + 4095ull) & ~4095ull);
        if (file_off >= s->start && file_off + map_len >= file_off && file_off + map_len <= end) {
            if (s->host_len + 1 > cap)
                return 0;
            memcpy(host_out, s->host, s->host_len + 1);
            if (slice_off_out)
                *slice_off_out = file_off - s->start;
            return 1;
        }
    }
    return 0;
}

/* Minimal freestanding SHA-256 for content-addressed ro_file_map lookups. */
struct ro_sha256 {
    uint32_t h[8];
    uint64_t total;
    uint8_t buf[64];
    size_t used;
};

static inline uint32_t sha_rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

static void ro_sha256_block(struct ro_sha256 *s, const uint8_t blk[64])
{
    static const uint32_t k[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i * 4] << 24) | ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) | (uint32_t)blk[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = sha_rotr(w[i - 15], 7) ^ sha_rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = sha_rotr(w[i - 2], 17) ^ sha_rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3];
    uint32_t e = s->h[4], f = s->h[5], g = s->h[6], h = s->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = sha_rotr(e, 6) ^ sha_rotr(e, 11) ^ sha_rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = sha_rotr(a, 2) ^ sha_rotr(a, 13) ^ sha_rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
    s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

static void ro_sha256_init(struct ro_sha256 *s)
{
    s->h[0] = 0x6a09e667u; s->h[1] = 0xbb67ae85u; s->h[2] = 0x3c6ef372u; s->h[3] = 0xa54ff53au;
    s->h[4] = 0x510e527fu; s->h[5] = 0x9b05688cu; s->h[6] = 0x1f83d9abu; s->h[7] = 0x5be0cd19u;
    s->total = 0;
    s->used = 0;
}

static void ro_sha256_update(struct ro_sha256 *s, const uint8_t *p, size_t n)
{
    s->total += (uint64_t)n;
    while (n > 0) {
        if (s->used == 0 && n >= 64) {
            ro_sha256_block(s, p);
            p += 64;
            n -= 64;
        } else {
            size_t take = 64 - s->used;
            if (take > n) take = n;
            memcpy(s->buf + s->used, p, take);
            s->used += take;
            p += take;
            n -= take;
            if (s->used == 64) {
                ro_sha256_block(s, s->buf);
                s->used = 0;
            }
        }
    }
}

static void ro_sha256_final_hex16(struct ro_sha256 *s, char out[17])
{
    uint64_t bits = s->total * 8ull;
    uint8_t pad = 0x80u;
    ro_sha256_update(s, &pad, 1);
    uint8_t zero[64];
    memset(zero, 0, sizeof(zero));
    if (s->used > 56) {
        ro_sha256_update(s, zero, 64 - s->used);
    }
    if (s->used < 56) {
        ro_sha256_update(s, zero, 56 - s->used);
    }
    uint8_t len_be[8];
    for (int i = 0; i < 8; i++)
        len_be[i] = (uint8_t)(bits >> (56 - i * 8));
    ro_sha256_update(s, len_be, 8);
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 2; i++) {
        uint32_t v = s->h[i];
        for (int j = 0; j < 8; j++)
            out[i * 8 + j] = hx[(v >> (28 - j * 4)) & 0xfu];
    }
    out[16] = '\0';
}

static int compute_fd_sha256_hex16(int fd, char out[17])
{
    struct stat sb;
    if (raw_syscall(__NR_fstat, fd, (long)&sb, 0, 0, 0, 0) < 0 ||
        sb.st_size < 64 || sb.st_size > 64 * 1024 * 1024)
        return 0;

    svbox_sigsafe_lock(&g_sha_cache_lock);
    for (int i = 0; i < 64; i++) {
        if (g_sha_cache[i].ino == (uint64_t)sb.st_ino &&
            g_sha_cache[i].dev == (uint64_t)sb.st_dev &&
            g_sha_cache[i].size == (uint64_t)sb.st_size &&
            g_sha_cache[i].hex16[0]) {
            memcpy(out, g_sha_cache[i].hex16, 17);
            svbox_sigsafe_unlock(&g_sha_cache_lock);
            return 1;
        }
    }
    svbox_sigsafe_unlock(&g_sha_cache_lock);

    struct ro_sha256 ctx;
    ro_sha256_init(&ctx);
    uint8_t rbuf[4096];
    uint64_t off = 0;
    uint64_t fsz = (uint64_t)sb.st_size;
    while (off < fsz) {
        size_t want = sizeof(rbuf);
        if (fsz - off < want) want = (size_t)(fsz - off);
        long nr = raw_syscall(__NR_pread64, fd, (long)rbuf, (long)want, (long)off, 0, 0);
        if (nr <= 0)
            return 0;
        ro_sha256_update(&ctx, rbuf, (size_t)nr);
        off += (uint64_t)nr;
    }
    ro_sha256_final_hex16(&ctx, out);

    svbox_sigsafe_lock(&g_sha_cache_lock);
    uint32_t slot = g_sha_cache_next++ & 63u;
    g_sha_cache[slot].dev = (uint64_t)sb.st_dev;
    g_sha_cache[slot].ino = (uint64_t)sb.st_ino;
    g_sha_cache[slot].size = (uint64_t)sb.st_size;
    memcpy(g_sha_cache[slot].hex16, out, 17);
    svbox_sigsafe_unlock(&g_sha_cache_lock);
    return 1;
}

int ro_file_map_lookup_by_fd(int fd, const char *guest_path, char *host_out, size_t cap,
                             int *match_kind_out)
{
    if (match_kind_out) *match_kind_out = 0;
    if (fd < 0 || !g_payload_config.ro_file_map[0])
        return 0;
    if (!ro_map_ensure_loaded())
        return 0;
    /* Priority 1: Exact content SHA-256 match (#sha256:<16hex>). */
    if (g_ro_map.hash_count > 0) {
        char hex16[17];
        if (compute_fd_sha256_hex16(fd, hex16)) {
            for (size_t i = 0; i < g_ro_map.hash_count; i++) {
                const struct ro_alt_entry *e = &g_ro_map.hashes[i];
                if (e->key_len == 16 && bytes_eq(e->key, hex16, 16)) {
                    if (e->host_len + 1 > cap)
                        return 0;
                    memcpy(host_out, e->host, e->host_len + 1);
                    if (match_kind_out) *match_kind_out = 1;
                    return 1;
                }
            }
        }
    }
    /* Priority 2: ABI-compatible basename match (#soname:<basename>). */
    if (g_ro_map.soname_count > 0 && guest_path && guest_path[0]) {
        const char *base = guest_path;
        for (const char *p = guest_path; *p; p++)
            if (*p == '/' && p[1])
                base = p + 1;
        size_t bl = strlen(base);
        for (size_t i = 0; i < g_ro_map.soname_count; i++) {
            const struct ro_alt_entry *e = &g_ro_map.sonames[i];
            if (e->key_len == bl && bytes_eq(e->key, base, bl)) {
                if (e->host_len + 1 > cap)
                    return 0;
                memcpy(host_out, e->host, e->host_len + 1);
                if (match_kind_out) *match_kind_out = 2;
                return 1;
            }
        }
    }
    return 0;
}
