/* SPDX-License-Identifier: MIT */
/* svbox-pty: Generic userspace virtual Unix98 PTY multiplexer daemon for svbox.
 *
 * Provides unprivileged containers (including sandboxes where host /dev/ptmx
 * or /dev/pts is blocked by LSM/SELinux) with full Unix98 PTY semantics:
 *  - Real kernel AF_UNIX SOCK_STREAM master & slave FDs delivered via SCM_RIGHTS
 *    (native poll/epoll/select/read/write/O_NONBLOCK/fork/exec/SCM_RIGHTS)
 *  - Shared MAP_SHARED memfd state table (termios/termios2, winsize, sid, fg_pgrp,
 *    TIOCOUTQ queue depth, TIOCPKT events, canonical empty-line VEOF offsets)
 *  - Full n_tty line discipline: raw & canonical (ICANON/ECHO/ECHOE/ECHOKE/ECHOCTL/
 *    IUTF8/VERASE/VKILL/VWERASE/VEOF/VLNEXT/VREPRINT), input CR/NL translation
 *    (ICRNL/IGNCR/INLCR), software flow control (IXON/IXANY VSTOP/VSTART), output
 *    post-processing (OPOST/ONLCR/OCRNL/ONOCR/ONLRET/XTABS), signal delivery
 *    (ISIG: VINTR/VQUIT/VSUSP -> kill(-fg_pgrp, ...)), and clean HUP/drain lifecycle. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include "pty_proto.h"

#define VPTY_Q_CAP       32768u
#define VPTY_CANON_CAP   4096u
#define VPTY_MAX_EVENTS  64
#define VPTY_TAG_LISTEN  0ull
#define VPTY_TAG_MASTER  1ull
#define VPTY_TAG_SLAVE   2ull

struct pty_queue {
    uint8_t  buf[VPTY_Q_CAP];
    uint32_t len;
};

struct pty_peer {
    int active;
    int master_fd;
    int master_closed;
    int slave_ever_opened;
    int slave_all_closed;
    int lnext_pending;
    uint32_t out_col;
    uint64_t slave_tx_sent;   /* bytes already written into kernel slave socket */
    int slave_fds[VPTY_MAX_SLAVE_INOS];
    uint32_t slave_count;
    struct pty_queue to_master;
    struct pty_queue to_slave;
    uint8_t  canon[VPTY_CANON_CAP];
    uint32_t canon_len;
};

static volatile sig_atomic_t g_pty_stop = 0;

static void on_pty_signal(int sig)
{
    (void)sig;
    g_pty_stop = 1;
}

static inline uint64_t make_ep_tag(uint64_t kind, uint32_t ptn, uint32_t sub)
{
    return (kind << 32) | ((uint64_t)ptn << 8) | (uint64_t)(sub & 0xffu);
}

static void q_append(struct pty_queue *q, const uint8_t *data, uint32_t n)
{
    if (n == 0 || q->len >= VPTY_Q_CAP)
        return;
    uint32_t avail = VPTY_Q_CAP - q->len;
    if (n > avail)
        n = avail;
    memcpy(q->buf + q->len, data, n);
    q->len += n;
}

static void q_push(struct pty_queue *q, uint8_t b)
{
    if (q->len < VPTY_Q_CAP)
        q->buf[q->len++] = b;
}

static void q_consume(struct pty_queue *q, uint32_t n)
{
    if (n >= q->len) {
        q->len = 0;
        return;
    }
    memmove(q->buf, q->buf + n, q->len - n);
    q->len -= n;
}

static void init_std_termios(struct vpty_termios2 *t)
{
    memset(t, 0, sizeof(*t));
    t->c_iflag = VPTY_ICRNL | VPTY_IXON;
    t->c_oflag = VPTY_OPOST | VPTY_ONLCR;
    t->c_cflag = VPTY_B38400 | VPTY_CS8 | VPTY_CREAD;
    t->c_lflag = VPTY_ISIG | VPTY_ICANON | VPTY_ECHO | VPTY_ECHOE |
                 VPTY_ECHOK | VPTY_ECHOCTL | VPTY_ECHOKE | VPTY_IEXTEN;
    t->c_line = 0;
    t->c_cc[VPTY_VINTR]    = 0x03; /* ^C */
    t->c_cc[VPTY_VQUIT]    = 0x1c; /* ^\ */
    t->c_cc[VPTY_VERASE]   = 0x7f; /* DEL */
    t->c_cc[VPTY_VKILL]    = 0x15; /* ^U */
    t->c_cc[VPTY_VEOF]     = 0x04; /* ^D */
    t->c_cc[VPTY_VTIME]    = 0;
    t->c_cc[VPTY_VMIN]     = 1;
    t->c_cc[VPTY_VSTART]   = 0x11; /* ^Q */
    t->c_cc[VPTY_VSTOP]    = 0x13; /* ^S */
    t->c_cc[VPTY_VSUSP]    = 0x1a; /* ^Z */
    t->c_cc[VPTY_VREPRINT] = 0x12; /* ^R */
    t->c_cc[VPTY_VDISCARD] = 0x0f; /* ^O */
    t->c_cc[VPTY_VWERASE]  = 0x17; /* ^W */
    t->c_cc[VPTY_VLNEXT]   = 0x16; /* ^V */
    t->c_ispeed = 38400u;
    t->c_ospeed = 38400u;
}

static void shm_lock(struct vpty_shm *s)
{
    int spins = 0;
    while (__atomic_exchange_n(&s->lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        if (++spins > 1000) {
            sched_yield();
            spins = 0;
        }
    }
}

static void shm_unlock(struct vpty_shm *s)
{
    __atomic_store_n(&s->lock, 0u, __ATOMIC_RELEASE);
}

static inline void sync_outq(struct vpty_shm *shm, uint32_t ptn, const struct pty_peer *p)
{
    __atomic_store_n(&shm->slots[ptn].outq_bytes, p->to_master.len, __ATOMIC_RELEASE);
}

static inline void maybe_post_pkt(struct vpty_shm *shm, uint32_t ptn, uint32_t bits)
{
    if (!bits)
        return;
    if (__atomic_load_n(&shm->slots[ptn].flags, __ATOMIC_ACQUIRE) & VPTY_SF_PACKET)
        __atomic_fetch_or(&shm->slots[ptn].pkt_events, bits, __ATOMIC_RELEASE);
}

static void set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0)
        (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static int send_msg_fd(int cfd, const struct vpty_msg *msg, int send_fd)
{
    struct iovec iov = { (void *)msg, sizeof(*msg) };
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } cbuf;
    if (send_fd >= 0) {
        memset(&cbuf, 0, sizeof(cbuf));
        mh.msg_control = cbuf.buf;
        mh.msg_controllen = sizeof(cbuf.buf);
        struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &send_fd, sizeof(int));
    }
    ssize_t n;
    do {
        n = sendmsg(cfd, &mh, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    return (n == (ssize_t)sizeof(*msg)) ? 0 : -1;
}

static int recv_msg_exact(int cfd, struct vpty_msg *msg)
{
    uint8_t *p = (uint8_t *)msg;
    size_t got = 0;
    while (got < sizeof(*msg)) {
        ssize_t n = recv(cfd, p + got, sizeof(*msg) - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0)
            return -1;
        got += (size_t)n;
    }
    return 0;
}

static void ep_update_master(int ep, struct vpty_shm *shm, uint32_t ptn, struct pty_peer *p)
{
    if (p->master_fd < 0)
        return;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    uint32_t mask = EPOLLRDHUP;
    if (p->to_slave.len < VPTY_Q_CAP - 4096u && p->to_master.len < VPTY_Q_CAP - 4096u)
        mask |= EPOLLIN;
    int stopped = (int)__atomic_load_n(&shm->slots[ptn].stopped, __ATOMIC_ACQUIRE);
    if (p->to_master.len > 0 && (!stopped || p->slave_all_closed))
        mask |= EPOLLOUT;
    ev.events = mask;
    ev.data.u64 = make_ep_tag(VPTY_TAG_MASTER, ptn, 0);
    (void)epoll_ctl(ep, EPOLL_CTL_MOD, p->master_fd, &ev);
}

static void ep_update_slaves(int ep, uint32_t ptn, struct pty_peer *p)
{
    for (uint32_t i = 0; i < p->slave_count; i++) {
        int sfd = p->slave_fds[i];
        if (sfd < 0) continue;
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        uint32_t mask = EPOLLRDHUP;
        if (p->to_master.len < VPTY_Q_CAP - 4096u)
            mask |= EPOLLIN;
        /* Deliver master input to the most recently attached slave socket. */
        if (p->to_slave.len > 0 && i == p->slave_count - 1u)
            mask |= EPOLLOUT;
        ev.events = mask;
        ev.data.u64 = make_ep_tag(VPTY_TAG_SLAVE, ptn, i);
        (void)epoll_ctl(ep, EPOLL_CTL_MOD, sfd, &ev);
    }
}

static void destroy_pty(int ep, struct vpty_shm *shm, struct pty_peer *peers, uint32_t ptn)
{
    struct pty_peer *p = &peers[ptn];
    if (!p->active)
        return;
    if (p->master_fd >= 0) {
        (void)epoll_ctl(ep, EPOLL_CTL_DEL, p->master_fd, NULL);
        close(p->master_fd);
        p->master_fd = -1;
    }
    for (uint32_t i = 0; i < p->slave_count; i++) {
        if (p->slave_fds[i] >= 0) {
            (void)epoll_ctl(ep, EPOLL_CTL_DEL, p->slave_fds[i], NULL);
            close(p->slave_fds[i]);
            p->slave_fds[i] = -1;
        }
    }
    p->slave_count = 0;
    p->active = 0;
    p->to_master.len = 0;
    p->to_slave.len = 0;
    p->canon_len = 0;
    p->lnext_pending = 0;
    p->out_col = 0;
    p->slave_tx_sent = 0;

    shm_lock(shm);
    if (shm->slots[ptn].active) {
        shm->slots[ptn].active = 0;
        shm->slots[ptn].sid = 0;
        shm->slots[ptn].fg_pgrp = 0;
        shm->slots[ptn].outq_bytes = 0;
        shm->slots[ptn].pkt_events = 0;
        shm->slots[ptn].stopped = 0;
        shm->slots[ptn].slave_ino_count = 0;
        shm->slots[ptn].eof_head = 0;
        shm->slots[ptn].eof_tail = 0;
        if (shm->active_count > 0)
            __atomic_fetch_sub(&shm->active_count, 1u, __ATOMIC_RELEASE);
    }
    shm_unlock(shm);
}

static void remove_slave_idx(int ep, struct vpty_shm *shm, struct pty_peer *p,
                             uint32_t ptn, uint32_t idx)
{
    if (idx >= p->slave_count)
        return;
    int sfd = p->slave_fds[idx];
    if (sfd >= 0) {
        (void)epoll_ctl(ep, EPOLL_CTL_DEL, sfd, NULL);
        close(sfd);
    }
    for (uint32_t i = idx + 1u; i < p->slave_count; i++) {
        p->slave_fds[i - 1u] = p->slave_fds[i];
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN | EPOLLRDHUP;
        ev.data.u64 = make_ep_tag(VPTY_TAG_SLAVE, ptn, i - 1u);
        (void)epoll_ctl(ep, EPOLL_CTL_MOD, p->slave_fds[i - 1u], &ev);
    }
    p->slave_count--;
    p->slave_fds[p->slave_count] = -1;

    shm_lock(shm);
    struct vpty_slot *s = &shm->slots[ptn];
    if (idx < s->slave_ino_count) {
        for (uint32_t i = idx + 1u; i < s->slave_ino_count; i++) {
            s->slave_dev[i - 1u] = s->slave_dev[i];
            s->slave_ino[i - 1u] = s->slave_ino[i];
        }
        s->slave_ino_count--;
    }
    shm_unlock(shm);

    if (p->slave_count == 0 && p->slave_ever_opened) {
        p->slave_all_closed = 1;
        __atomic_store_n(&shm->slots[ptn].stopped, 0u, __ATOMIC_RELEASE);
        if (p->to_master.len == 0)
            destroy_pty(ep, shm, p - ptn, ptn);
        else
            ep_update_master(ep, shm, ptn, p);
    } else {
        ep_update_slaves(ep, ptn, p);
    }
}

/* Output processing (slave -> master): OPOST / ONLCR / OCRNL / ONOCR / ONLRET / XTABS. */
static void emit_opost(struct pty_peer *p, uint32_t oflag, const uint8_t *data, size_t n)
{
    struct pty_queue *q = &p->to_master;
    if (!(oflag & VPTY_OPOST)) {
        q_append(q, data, (uint32_t)n);
        return;
    }
    for (size_t i = 0; i < n; i++) {
        uint8_t c = data[i];
        if (c == '\n') {
            if (oflag & VPTY_ONLCR) {
                q_push(q, '\r');
                q_push(q, '\n');
                p->out_col = 0;
            } else {
                q_push(q, '\n');
                if (oflag & VPTY_ONLRET)
                    p->out_col = 0;
            }
        } else if (c == '\r') {
            if (oflag & VPTY_OCRNL) {
                q_push(q, '\n');
                if (oflag & VPTY_ONLRET)
                    p->out_col = 0;
            } else if ((oflag & VPTY_ONOCR) && p->out_col == 0) {
                continue;
            } else {
                q_push(q, '\r');
                p->out_col = 0;
            }
        } else if (c == '\t') {
            uint32_t spaces = 8u - (p->out_col & 7u);
            if ((oflag & VPTY_TABDLY) == VPTY_XTABS) {
                for (uint32_t k = 0; k < spaces; k++)
                    q_push(q, ' ');
            } else {
                q_push(q, '\t');
            }
            p->out_col += spaces;
        } else if (c == '\b') {
            q_push(q, '\b');
            if (p->out_col > 0)
                p->out_col--;
        } else {
            q_push(q, c);
            if (c >= 0x20u && c != 0x7fu)
                p->out_col++;
        }
    }
}

static void echo_erase_one(struct pty_peer *p, uint32_t lflag)
{
    if ((lflag & VPTY_ECHO) && (lflag & VPTY_ECHOE)) {
        static const uint8_t bs[3] = { '\b', ' ', '\b' };
        q_append(&p->to_master, bs, 3u);
        if (p->out_col > 0)
            p->out_col--;
    }
}

static void echo_byte(struct pty_peer *p, const struct vpty_termios2 *t, uint8_t c)
{
    if (!(t->c_lflag & VPTY_ECHO)) {
        if ((t->c_lflag & VPTY_ECHONL) && (t->c_lflag & VPTY_ICANON) && c == '\n')
            emit_opost(p, t->c_oflag, &c, 1u);
        return;
    }
    if (c == '\n') {
        emit_opost(p, t->c_oflag, &c, 1u);
    } else if ((t->c_lflag & VPTY_ECHOCTL) && c < 0x20u && c != '\t' && c != '\r') {
        uint8_t ctl[2] = { '^', (uint8_t)(c + '@') };
        q_append(&p->to_master, ctl, 2u);
        p->out_col += 2u;
    } else {
        emit_opost(p, t->c_oflag, &c, 1u);
    }
}

static void canon_pop_char(struct pty_peer *p, const struct vpty_termios2 *t)
{
    if (p->canon_len == 0)
        return;
    if (t->c_iflag & VPTY_IUTF8) {
        while (p->canon_len > 0 && (p->canon[p->canon_len - 1u] & 0xc0u) == 0x80u)
            p->canon_len--;
    }
    if (p->canon_len > 0)
        p->canon_len--;
    echo_erase_one(p, t->c_lflag);
}

static void enqueue_empty_veof(struct vpty_shm *shm, struct pty_peer *p, uint32_t ptn)
{
    /* Record exact stream offset of the 1-byte wake sentinel so slave read()
     * stops right before it, discards the wake byte, and returns POSIX 0 (EOF). */
    shm_lock(shm);
    struct vpty_slot *s = &shm->slots[ptn];
    uint32_t head = s->eof_head;
    uint32_t tail = s->eof_tail;
    if ((uint32_t)(head - tail) < VPTY_EOF_RING && p->to_slave.len < VPTY_Q_CAP) {
        uint64_t pos = p->slave_tx_sent + (uint64_t)p->to_slave.len;
        s->eof_offsets[head & (VPTY_EOF_RING - 1u)] = pos;
        __atomic_store_n(&s->eof_head, head + 1u, __ATOMIC_RELEASE);
        q_push(&p->to_slave, s->tios.c_cc[VPTY_VEOF] ? s->tios.c_cc[VPTY_VEOF] : 0x04u);
    }
    shm_unlock(shm);
}

static void process_master_input(struct vpty_shm *shm, struct pty_peer *p, uint32_t ptn,
                                 const uint8_t *buf, size_t n)
{
    struct vpty_termios2 t;
    int32_t fg = 0;
    shm_lock(shm);
    t = shm->slots[ptn].tios;
    fg = shm->slots[ptn].fg_pgrp;
    shm_unlock(shm);

    for (size_t i = 0; i < n; i++) {
        uint8_t c = buf[i];
        if (t.c_iflag & VPTY_ISTRIP)
            c &= 0x7fu;

        /* Literal-next (VLNEXT / Ctrl-V): deliver next character verbatim. */
        if (p->lnext_pending) {
            p->lnext_pending = 0;
            if (t.c_lflag & VPTY_ICANON) {
                if (p->canon_len < VPTY_CANON_CAP)
                    p->canon[p->canon_len++] = c;
            } else {
                q_push(&p->to_slave, c);
            }
            echo_byte(p, &t, c);
            continue;
        }

        /* Software flow control (IXON / IXANY: Ctrl-S pauses output, Ctrl-Q resumes). */
        if (t.c_iflag & VPTY_IXON) {
            uint32_t was_stopped = __atomic_load_n(&shm->slots[ptn].stopped, __ATOMIC_ACQUIRE);
            if (t.c_cc[VPTY_VSTOP] && c == t.c_cc[VPTY_VSTOP]) {
                if (!was_stopped) {
                    __atomic_store_n(&shm->slots[ptn].stopped, 1u, __ATOMIC_RELEASE);
                    maybe_post_pkt(shm, ptn, VPTY_PKT_STOP);
                }
                continue;
            }
            if (t.c_cc[VPTY_VSTART] && c == t.c_cc[VPTY_VSTART]) {
                if (was_stopped) {
                    __atomic_store_n(&shm->slots[ptn].stopped, 0u, __ATOMIC_RELEASE);
                    maybe_post_pkt(shm, ptn, VPTY_PKT_START);
                }
                continue;
            }
            if (was_stopped && (t.c_iflag & VPTY_IXANY)) {
                __atomic_store_n(&shm->slots[ptn].stopped, 0u, __ATOMIC_RELEASE);
                maybe_post_pkt(shm, ptn, VPTY_PKT_START);
            }
        }

        if (c == '\r') {
            if (t.c_iflag & VPTY_IGNCR)
                continue;
            if (t.c_iflag & VPTY_ICRNL)
                c = '\n';
        } else if (c == '\n' && (t.c_iflag & VPTY_INLCR)) {
            c = '\r';
        }

        if (t.c_lflag & VPTY_ISIG) {
            int sig = 0;
            if (t.c_cc[VPTY_VINTR] && c == t.c_cc[VPTY_VINTR]) sig = SIGINT;
            else if (t.c_cc[VPTY_VQUIT] && c == t.c_cc[VPTY_VQUIT]) sig = SIGQUIT;
            else if (t.c_cc[VPTY_VSUSP] && c == t.c_cc[VPTY_VSUSP]) sig = SIGTSTP;
            if (sig) {
                if (fg > 0)
                    (void)kill(-(pid_t)fg, sig);
                if (!(t.c_lflag & VPTY_NOFLSH)) {
                    p->canon_len = 0;
                    p->to_slave.len = 0;
                    shm_lock(shm);
                    shm->slots[ptn].eof_head = shm->slots[ptn].eof_tail;
                    shm_unlock(shm);
                    maybe_post_pkt(shm, ptn, VPTY_PKT_FLUSHREAD);
                }
                if (t.c_lflag & VPTY_ECHO) {
                    echo_byte(p, &t, c);
                    uint8_t nl = '\n';
                    emit_opost(p, t.c_oflag, &nl, 1u);
                }
                continue;
            }
        }

        if (!(t.c_lflag & VPTY_ICANON)) {
            echo_byte(p, &t, c);
            q_push(&p->to_slave, c);
            continue;
        }

        /* Canonical mode line editing (IEXTEN: VLNEXT, VREPRINT, VWERASE). */
        if ((t.c_lflag & VPTY_IEXTEN) && t.c_cc[VPTY_VLNEXT] && c == t.c_cc[VPTY_VLNEXT]) {
            p->lnext_pending = 1;
            if ((t.c_lflag & VPTY_ECHO) && (t.c_lflag & VPTY_ECHOCTL)) {
                static const uint8_t ln[2] = { '^', '\b' };
                q_append(&p->to_master, ln, 2u);
            }
            continue;
        }
        if ((t.c_lflag & VPTY_IEXTEN) && t.c_cc[VPTY_VREPRINT] && c == t.c_cc[VPTY_VREPRINT]) {
            echo_byte(p, &t, c);
            uint8_t nl = '\n';
            emit_opost(p, t.c_oflag, &nl, 1u);
            for (uint32_t k = 0; k < p->canon_len; k++)
                echo_byte(p, &t, p->canon[k]);
            continue;
        }
        if (t.c_cc[VPTY_VERASE] && c == t.c_cc[VPTY_VERASE]) {
            canon_pop_char(p, &t);
            continue;
        }
        if (t.c_cc[VPTY_VKILL] && c == t.c_cc[VPTY_VKILL]) {
            while (p->canon_len > 0)
                canon_pop_char(p, &t);
            continue;
        }
        if ((t.c_lflag & VPTY_IEXTEN) && t.c_cc[VPTY_VWERASE] && c == t.c_cc[VPTY_VWERASE]) {
            while (p->canon_len > 0 &&
                   (p->canon[p->canon_len - 1u] == ' ' || p->canon[p->canon_len - 1u] == '\t'))
                canon_pop_char(p, &t);
            while (p->canon_len > 0 &&
                   p->canon[p->canon_len - 1u] != ' ' && p->canon[p->canon_len - 1u] != '\t')
                canon_pop_char(p, &t);
            continue;
        }
        if (t.c_cc[VPTY_VEOF] && c == t.c_cc[VPTY_VEOF]) {
            if (p->canon_len > 0) {
                q_append(&p->to_slave, p->canon, p->canon_len);
                p->canon_len = 0;
            } else {
                enqueue_empty_veof(shm, p, ptn);
            }
            continue;
        }

        if (p->canon_len < VPTY_CANON_CAP)
            p->canon[p->canon_len++] = c;
        echo_byte(p, &t, c);
        if (c == '\n' ||
            (t.c_cc[VPTY_VEOL] && c == t.c_cc[VPTY_VEOL]) ||
            (t.c_cc[VPTY_VEOL2] && c == t.c_cc[VPTY_VEOL2])) {
            q_append(&p->to_slave, p->canon, p->canon_len);
            p->canon_len = 0;
        }
    }
    sync_outq(shm, ptn, p);
}

static void flush_to_master(int ep, struct vpty_shm *shm, struct pty_peer *peers, uint32_t ptn)
{
    struct pty_peer *p = &peers[ptn];
    int stopped = (int)__atomic_load_n(&shm->slots[ptn].stopped, __ATOMIC_ACQUIRE);
    while (p->master_fd >= 0 && p->to_master.len > 0 && (!stopped || p->slave_all_closed)) {
        ssize_t w = write(p->master_fd, p->to_master.buf, p->to_master.len);
        if (w > 0) {
            q_consume(&p->to_master, (uint32_t)w);
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            int32_t fg = shm->slots[ptn].fg_pgrp;
            if (fg > 0) {
                (void)kill(-(pid_t)fg, SIGHUP);
                (void)kill(-(pid_t)fg, SIGCONT);
            }
            destroy_pty(ep, shm, peers, ptn);
            return;
        }
    }
    sync_outq(shm, ptn, p);
    if (p->slave_all_closed && p->to_master.len == 0) {
        destroy_pty(ep, shm, peers, ptn);
        return;
    }
    ep_update_master(ep, shm, ptn, p);
    ep_update_slaves(ep, ptn, p);
}

static void flush_to_slave(int ep, struct vpty_shm *shm, struct pty_peer *peers, uint32_t ptn)
{
    struct pty_peer *p = &peers[ptn];
    while (p->slave_count > 0 && p->to_slave.len > 0) {
        uint32_t idx = p->slave_count - 1u;
        int sfd = p->slave_fds[idx];
        ssize_t w = write(sfd, p->to_slave.buf, p->to_slave.len);
        if (w > 0) {
            p->slave_tx_sent += (uint64_t)w;
            __atomic_store_n(&shm->slots[ptn].slave_tx_bytes, p->slave_tx_sent, __ATOMIC_RELEASE);
            q_consume(&p->to_slave, (uint32_t)w);
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            remove_slave_idx(ep, shm, p, ptn, idx);
            if (!p->active)
                return;
        }
    }
    ep_update_master(ep, shm, ptn, p);
    ep_update_slaves(ep, ptn, p);
}

static void handle_ctl_client(int ep, int shm_fd, struct vpty_shm *shm,
                              struct pty_peer *peers, int cfd)
{
    struct vpty_msg req, rep;
    memset(&req, 0, sizeof(req));
    memset(&rep, 0, sizeof(rep));
    rep.magic = VPTY_PROTO_MAGIC;
    rep.ptn = -1;

    if (recv_msg_exact(cfd, &req) != 0 || req.magic != VPTY_PROTO_MAGIC)
        return;
    rep.op = req.op;

    if (req.op == VPTY_OP_GET_SHM) {
        rep.status = 0;
        (void)send_msg_fd(cfd, &rep, shm_fd);
        return;
    }

    if (req.op == VPTY_OP_OPEN_MASTER) {
        int free_ptn = -1;
        for (uint32_t i = 0; i < VPTY_MAX_SLOTS; i++) {
            if (!peers[i].active) {
                free_ptn = (int)i;
                break;
            }
        }
        if (free_ptn < 0) {
            rep.status = -ENOSPC;
            (void)send_msg_fd(cfd, &rep, -1);
            return;
        }
        int sv[2] = { -1, -1 };
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            rep.status = -errno;
            (void)send_msg_fd(cfd, &rep, -1);
            return;
        }
        struct stat st;
        if (fstat(sv[1], &st) != 0) {
            int e = errno;
            close(sv[0]);
            close(sv[1]);
            rep.status = -e;
            (void)send_msg_fd(cfd, &rep, -1);
            return;
        }
        set_nonblock(sv[0]);

        struct pty_peer *p = &peers[free_ptn];
        memset(p, 0, sizeof(*p));
        p->active = 1;
        p->master_fd = sv[0];
        for (uint32_t i = 0; i < VPTY_MAX_SLAVE_INOS; i++)
            p->slave_fds[i] = -1;

        shm_lock(shm);
        struct vpty_slot *s = &shm->slots[free_ptn];
        uint32_t gen = s->generation + 1u;
        memset(s, 0, sizeof(*s));
        s->generation = gen ? gen : 1u;
        s->ptn = free_ptn;
        s->locked = 1;
        s->uid = req.uid;
        s->gid = req.gid;
        s->mode = 0620u;
        s->master_dev = (uint64_t)st.st_dev;
        s->master_ino = (uint64_t)st.st_ino;
        s->winsz.ws_row = 24u;
        s->winsz.ws_col = 80u;
        init_std_termios(&s->tios);
        __atomic_store_n(&s->active, 1u, __ATOMIC_RELEASE);
        __atomic_fetch_add(&shm->active_count, 1u, __ATOMIC_RELEASE);
        shm_unlock(shm);

        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN | EPOLLRDHUP;
        ev.data.u64 = make_ep_tag(VPTY_TAG_MASTER, (uint32_t)free_ptn, 0);
        (void)epoll_ctl(ep, EPOLL_CTL_ADD, sv[0], &ev);

        rep.status = 0;
        rep.ptn = free_ptn;
        int ok = send_msg_fd(cfd, &rep, sv[1]);
        close(sv[1]);
        if (ok != 0)
            destroy_pty(ep, shm, peers, (uint32_t)free_ptn);
        return;
    }

    if (req.op == VPTY_OP_OPEN_SLAVE) {
        if (req.ptn < 0 || (uint32_t)req.ptn >= VPTY_MAX_SLOTS) {
            rep.status = -ENOENT;
            (void)send_msg_fd(cfd, &rep, -1);
            return;
        }
        uint32_t ptn = (uint32_t)req.ptn;
        struct pty_peer *p = &peers[ptn];
        if (!p->active || p->master_closed) {
            rep.status = -ENOENT;
            (void)send_msg_fd(cfd, &rep, -1);
            return;
        }
        if (__atomic_load_n(&shm->slots[ptn].locked, __ATOMIC_ACQUIRE)) {
            rep.status = -EIO;
            (void)send_msg_fd(cfd, &rep, -1);
            return;
        }
        if (p->slave_count >= VPTY_MAX_SLAVE_INOS) {
            rep.status = -EMFILE;
            (void)send_msg_fd(cfd, &rep, -1);
            return;
        }
        int sv[2] = { -1, -1 };
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            rep.status = -errno;
            (void)send_msg_fd(cfd, &rep, -1);
            return;
        }
        struct stat st;
        if (fstat(sv[1], &st) != 0) {
            int e = errno;
            close(sv[0]);
            close(sv[1]);
            rep.status = -e;
            (void)send_msg_fd(cfd, &rep, -1);
            return;
        }
        set_nonblock(sv[0]);

        uint32_t idx = p->slave_count++;
        p->slave_fds[idx] = sv[0];
        p->slave_ever_opened = 1;
        p->slave_all_closed = 0;

        shm_lock(shm);
        struct vpty_slot *s = &shm->slots[ptn];
        uint32_t sc = s->slave_ino_count;
        if (sc < VPTY_MAX_SLAVE_INOS) {
            s->slave_dev[sc] = (uint64_t)st.st_dev;
            s->slave_ino[sc] = (uint64_t)st.st_ino;
            __atomic_store_n(&s->slave_ino_count, sc + 1u, __ATOMIC_RELEASE);
        }
        s->flags |= VPTY_SF_SLAVE_OPENED;
        shm_unlock(shm);

        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN | EPOLLRDHUP | (p->to_slave.len > 0 ? EPOLLOUT : 0u);
        ev.data.u64 = make_ep_tag(VPTY_TAG_SLAVE, ptn, idx);
        (void)epoll_ctl(ep, EPOLL_CTL_ADD, sv[0], &ev);

        rep.status = 0;
        rep.ptn = (int32_t)ptn;
        int ok = send_msg_fd(cfd, &rep, sv[1]);
        close(sv[1]);
        if (ok != 0) {
            remove_slave_idx(ep, shm, p, ptn, idx);
        } else if (p->to_slave.len > 0) {
            flush_to_slave(ep, shm, peers, ptn);
        }
        return;
    }

    if (req.op == VPTY_OP_FLUSH) {
        if (req.ptn >= 0 && (uint32_t)req.ptn < VPTY_MAX_SLOTS && peers[req.ptn].active) {
            uint32_t ptn = (uint32_t)req.ptn;
            struct pty_peer *p = &peers[ptn];
            uint32_t pkt_bits = 0;
            if (req.arg == 0u || req.arg == 2u) { /* TCIFLUSH / TCIOFLUSH */
                p->canon_len = 0;
                p->to_slave.len = 0;
                p->lnext_pending = 0;
                shm_lock(shm);
                /* Drop any unsent VEOF markers beyond slave_tx_sent. */
                struct vpty_slot *s = &shm->slots[ptn];
                while (s->eof_head != s->eof_tail) {
                    uint32_t last = (s->eof_head - 1u) & (VPTY_EOF_RING - 1u);
                    if (s->eof_offsets[last] >= p->slave_tx_sent)
                        s->eof_head--;
                    else
                        break;
                }
                shm_unlock(shm);
                pkt_bits |= VPTY_PKT_FLUSHREAD;
            }
            if (req.arg == 1u || req.arg == 2u) { /* TCOFLUSH / TCIOFLUSH */
                p->to_master.len = 0;
                sync_outq(shm, ptn, p);
                pkt_bits |= VPTY_PKT_FLUSHWRITE;
            }
            maybe_post_pkt(shm, ptn, pkt_bits);
            ep_update_master(ep, shm, ptn, p);
            ep_update_slaves(ep, ptn, p);
        }
        rep.status = 0;
        (void)send_msg_fd(cfd, &rep, -1);
        return;
    }

    if (req.op == VPTY_OP_FLOW) {
        if (req.ptn >= 0 && (uint32_t)req.ptn < VPTY_MAX_SLOTS && peers[req.ptn].active) {
            uint32_t ptn = (uint32_t)req.ptn;
            if (req.arg == 0u) { /* TCOOFF */
                __atomic_store_n(&shm->slots[ptn].stopped, 1u, __ATOMIC_RELEASE);
                maybe_post_pkt(shm, ptn, VPTY_PKT_STOP);
                ep_update_master(ep, shm, ptn, &peers[ptn]);
            } else if (req.arg == 1u) { /* TCOON */
                __atomic_store_n(&shm->slots[ptn].stopped, 0u, __ATOMIC_RELEASE);
                maybe_post_pkt(shm, ptn, VPTY_PKT_START);
                flush_to_master(ep, shm, peers, ptn);
            }
        }
        rep.status = 0;
        (void)send_msg_fd(cfd, &rep, -1);
        return;
    }

    rep.status = -EINVAL;
    (void)send_msg_fd(cfd, &rep, -1);
}

int main(int argc, char **argv)
{
    g_pty_stop = 0;
    if (argc < 2 || !argv[1][0]) {
        fprintf(stderr, "usage: svbox-pty <unix-socket-path>\n");
        return 2;
    }
    const char *sock_path = argv[1];
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_pty_signal);
    signal(SIGINT, on_pty_signal);

    size_t shm_sz = (sizeof(struct vpty_shm) + 4095u) & ~4095u;
    int shm_fd = (int)syscall(__NR_memfd_create, "svbox_vpty_shm", 1u /* MFD_CLOEXEC */);
    if (shm_fd < 0) {
        perror("svbox-pty: memfd_create");
        return 1;
    }
    if (ftruncate(shm_fd, (off_t)shm_sz) != 0) {
        perror("svbox-pty: ftruncate");
        close(shm_fd);
        return 1;
    }
    struct vpty_shm *shm = (struct vpty_shm *)mmap(NULL, shm_sz, PROT_READ | PROT_WRITE,
                                                   MAP_SHARED, shm_fd, 0);
    if (shm == MAP_FAILED) {
        perror("svbox-pty: mmap");
        close(shm_fd);
        return 1;
    }
    memset(shm, 0, shm_sz);
    shm->magic = VPTY_PROTO_MAGIC;
    shm->version = VPTY_PROTO_VERSION;

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (lfd < 0) {
        perror("svbox-pty: socket");
        return 1;
    }
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(sa.sun_path)) {
        fprintf(stderr, "svbox-pty: socket path too long\n");
        close(lfd);
        return 1;
    }
    strcpy(sa.sun_path, sock_path);
    unlink(sock_path);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        perror("svbox-pty: bind");
        close(lfd);
        return 1;
    }
    chmod(sock_path, 0666);
    if (listen(lfd, 64) != 0) {
        perror("svbox-pty: listen");
        close(lfd);
        return 1;
    }

    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) {
        perror("svbox-pty: epoll_create1");
        close(lfd);
        return 1;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u64 = make_ep_tag(VPTY_TAG_LISTEN, 0, 0);
    (void)epoll_ctl(ep, EPOLL_CTL_ADD, lfd, &ev);

    struct pty_peer *peers = (struct pty_peer *)calloc(VPTY_MAX_SLOTS, sizeof(*peers));
    if (!peers) {
        close(ep);
        close(lfd);
        return 1;
    }

    struct epoll_event events[VPTY_MAX_EVENTS];
    uint8_t io_buf[4096];

    while (!g_pty_stop) {
        int n = epoll_wait(ep, events, VPTY_MAX_EVENTS, 500);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < n; i++) {
            uint64_t tag = events[i].data.u64;
            uint32_t kind = (uint32_t)(tag >> 32);
            uint32_t ptn = (uint32_t)((tag >> 8) & 0xffffffu);
            uint32_t sub = (uint32_t)(tag & 0xffu);
            uint32_t mask = events[i].events;

            if (kind == VPTY_TAG_LISTEN) {
                for (;;) {
                    int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
                    if (cfd < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                            break;
                        break;
                    }
                    {
                        int cfl = fcntl(cfd, F_GETFL, 0);
                        if (cfl >= 0 && (cfl & O_NONBLOCK))
                            (void)fcntl(cfd, F_SETFL, cfl & ~O_NONBLOCK);
                    }
                    struct timeval tv = { 0, 500000 };
                    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                    handle_ctl_client(ep, shm_fd, shm, peers, cfd);
                    close(cfd);
                }
                continue;
            }

            if (ptn >= VPTY_MAX_SLOTS || !peers[ptn].active)
                continue;
            struct pty_peer *p = &peers[ptn];

            if (kind == VPTY_TAG_MASTER) {
                if (mask & (EPOLLIN | EPOLLHUP | EPOLLRDHUP | EPOLLERR)) {
                    for (;;) {
                        if (p->to_slave.len >= VPTY_Q_CAP - 4096u ||
                            p->to_master.len >= VPTY_Q_CAP - 4096u)
                            break;
                        ssize_t r = read(p->master_fd, io_buf, sizeof(io_buf));
                        if (r > 0) {
                            process_master_input(shm, p, ptn, io_buf, (size_t)r);
                        } else if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                            break;
                        } else if (r < 0 && errno == EINTR) {
                            continue;
                        } else {
                            p->master_closed = 1;
                            int32_t fg = shm->slots[ptn].fg_pgrp;
                            if (fg > 0) {
                                (void)kill(-(pid_t)fg, SIGHUP);
                                (void)kill(-(pid_t)fg, SIGCONT);
                            }
                            destroy_pty(ep, shm, peers, ptn);
                            break;
                        }
                    }
                }
                if (!p->active)
                    continue;
                if (p->to_slave.len > 0)
                    flush_to_slave(ep, shm, peers, ptn);
                if (!p->active)
                    continue;
                if ((mask & EPOLLOUT) || p->to_master.len > 0)
                    flush_to_master(ep, shm, peers, ptn);
            } else if (kind == VPTY_TAG_SLAVE) {
                if (sub >= p->slave_count)
                    continue;
                int sfd = p->slave_fds[sub];
                if (mask & (EPOLLIN | EPOLLHUP | EPOLLRDHUP | EPOLLERR)) {
                    int eof = 0;
                    for (;;) {
                        if (p->to_master.len >= VPTY_Q_CAP - 4096u)
                            break;
                        ssize_t r = read(sfd, io_buf, sizeof(io_buf));
                        if (r > 0) {
                            uint32_t oflag = shm->slots[ptn].tios.c_oflag;
                            emit_opost(p, oflag, io_buf, (size_t)r);
                        } else if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                            break;
                        } else if (r < 0 && errno == EINTR) {
                            continue;
                        } else {
                            eof = 1;
                            break;
                        }
                    }
                    sync_outq(shm, ptn, p);
                    if (p->to_master.len > 0)
                        flush_to_master(ep, shm, peers, ptn);
                    if (!p->active)
                        continue;
                    if (eof) {
                        remove_slave_idx(ep, shm, p, ptn, sub);
                        continue;
                    }
                }
                if (!p->active)
                    continue;
                if ((mask & EPOLLOUT) && p->to_slave.len > 0)
                    flush_to_slave(ep, shm, peers, ptn);
            }
        }
    }

    for (uint32_t i = 0; i < VPTY_MAX_SLOTS; i++)
        destroy_pty(ep, shm, peers, i);
    free(peers);
    close(ep);
    close(lfd);
    unlink(sock_path);
    munmap(shm, shm_sz);
    close(shm_fd);
    return 0;
}
