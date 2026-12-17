/* SPDX-License-Identifier: MIT */
/* Shared freestanding micro-utilities and syscall flag constants for payload
 * logic modules (zero libc dependencies). */
#ifndef SVBOX_PAYLOAD_UTIL_H
#define SVBOX_PAYLOAD_UTIL_H

#include <asm/unistd.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>

extern long raw_syscall(long number, long a1, long a2, long a3, long a4, long a5, long a6);

/* Memory protection and mapping flags (Linux UAPI). */
#define SV_PROT_NONE           0x0
#define SV_PROT_READ           0x1
#define SV_PROT_WRITE          0x2
#define SV_PROT_EXEC           0x4
#define SV_MAP_SHARED          0x01
#define SV_MAP_PRIVATE         0x02
#define SV_MAP_FIXED           0x10
#define SV_MAP_ANONYMOUS       0x20
#define SV_MAP_FIXED_NOREPLACE 0x100000
#define SV_MFD_CLOEXEC         0x0001u

/* AF_UNIX / socket constants (Linux UAPI). */
#define SV_AF_UNIX             1
#define SV_SOCK_STREAM         1
#define SV_SOCK_DGRAM          2
#define SV_SOCK_CLOEXEC        02000000
#define SV_SOL_SOCKET          1
#define SV_SCM_RIGHTS          1
#define SV_MSG_DONTWAIT        0x40
#define SV_MSG_NOSIGNAL        0x4000
#define SV_MSG_CMSG_CLOEXEC    0x40000000

static inline int sv_bytes_eq(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

static inline int sv_parse_hex_u64_span(const char **pp, const char *end, uint64_t *out)
{
    const char *p = *pp;
    uint64_t v = 0;
    int digits = 0;
    while (p < end) {
        char c = *p;
        unsigned d;
        if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A' + 10);
        else break;
        v = (v << 4) | d;
        digits++;
        p++;
    }
    if (!digits)
        return 0;
    *pp = p;
    *out = v;
    return 1;
}

static inline int sv_parse_hex_u64_exact(const char *s, size_t n, uint64_t *out)
{
    if (!s || n == 0)
        return 0;
    size_t i = 0;
    if (n >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
        i = 2;
    if (i >= n)
        return 0;
    const char *p = s + i;
    const char *end = s + n;
    uint64_t v = 0;
    if (!sv_parse_hex_u64_span(&p, end, &v) || p != end)
        return 0;
    *out = v;
    return 1;
}

static inline int sv_parse_dec_u64_span(const char **pp, const char *end, uint64_t *out)
{
    const char *p = *pp;
    uint64_t v = 0;
    int digits = 0;
    while (p < end && *p >= '0' && *p <= '9') {
        v = v * 10 + (uint64_t)(*p - '0');
        digits++;
        p++;
    }
    if (!digits)
        return 0;
    *pp = p;
    *out = v;
    return 1;
}

static inline long sv_write_all_fd(int fd, const char *buf, size_t len)
{
    size_t done = 0;
    while (done < len) {
        long w = raw_syscall(__NR_write, fd, (long)(buf + done), (long)(len - done), 0, 0, 0);
        if (w <= 0)
            return w ? w : -EIO;
        done += (size_t)w;
    }
    return 0;
}

#endif /* SVBOX_PAYLOAD_UTIL_H */
