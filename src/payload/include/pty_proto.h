/* SPDX-License-Identifier: MIT */
/* Generic userspace virtual Unix98 PTY wire protocol and shared memory ABI,
 * shared between the svbox payload (vpty.c) and the virtual PTY daemon
 * (tools/pty/svbox_pty.c). */
#ifndef SVBOX_PTY_PROTO_H
#define SVBOX_PTY_PROTO_H

#include <stdint.h>

#define VPTY_PROTO_MAGIC     0x56505459u /* "VPTY" */
#define VPTY_PROTO_VERSION   2u

#define VPTY_MAX_SLOTS       64u
#define VPTY_MAX_SLAVE_INOS  8u
#define VPTY_EOF_RING        16u

/* Synthetic st_dev minor numbers matching Linux tmpfs (/dev) & devpts (/dev/pts). */
#define VPTY_DEV_DEV         5u
#define VPTY_DEV_PTS         16u
#define VPTY_INO_PTMX        2ull
#define VPTY_INO_TTY         3ull
#define VPTY_INO_PTS_DIR     1ull
#define VPTY_INO_PTS_BASE    1000ull

#define VPTY_DEVPTS_MAGIC    0x1cd1ull
#define VPTY_TMPFS_MAGIC     0x01021994ull

/* Linux AArch64 / asm-generic TTY ioctl numbers. */
#define VPTY_TCGETS          0x5401u
#define VPTY_TCSETS          0x5402u
#define VPTY_TCSETSW         0x5403u
#define VPTY_TCSETSF         0x5404u
#define VPTY_TCSBRK          0x5409u
#define VPTY_TCXONC          0x540au
#define VPTY_TCFLSH          0x540bu
#define VPTY_TIOCEXCL        0x540cu
#define VPTY_TIOCNXCL        0x540du
#define VPTY_TIOCSCTTY       0x540eu
#define VPTY_TIOCGPGRP       0x540fu
#define VPTY_TIOCSPGRP       0x5410u
#define VPTY_TIOCOUTQ        0x5411u
#define VPTY_TIOCGWINSZ      0x5413u
#define VPTY_TIOCSWINSZ      0x5414u
#define VPTY_TIOCMGET        0x5415u
#define VPTY_TIOCMBIS        0x5416u
#define VPTY_TIOCMBIC        0x5417u
#define VPTY_TIOCMSET        0x5418u
#define VPTY_FIONREAD        0x541bu
#define VPTY_TIOCPKT         0x5420u
#define VPTY_FIONBIO         0x5421u
#define VPTY_TIOCNOTTY       0x5422u
#define VPTY_TCSBRKP         0x5425u
#define VPTY_TIOCGSID        0x5429u
#define VPTY_TCGETS2         0x802c542au
#define VPTY_TCSETS2         0x402c542bu
#define VPTY_TCSETSW2        0x402c542cu
#define VPTY_TCSETSF2        0x402c542du
#define VPTY_TIOCGPTN        0x80045430u
#define VPTY_TIOCSPTLCK      0x40045431u
#define VPTY_TIOCGPKT        0x80045438u
#define VPTY_TIOCGPTLCK      0x80045439u
#define VPTY_TIOCGEXCL       0x80045440u
#define VPTY_TIOCGPTPEER     0x5441u

/* TIOCPKT packet-mode status bits (Linux asm-generic/ioctls.h). */
#define VPTY_PKT_DATA        0x00u
#define VPTY_PKT_FLUSHREAD   0x01u
#define VPTY_PKT_FLUSHWRITE  0x02u
#define VPTY_PKT_STOP        0x04u
#define VPTY_PKT_START       0x08u
#define VPTY_PKT_NOSTOP      0x10u
#define VPTY_PKT_DOSTOP      0x20u
#define VPTY_PKT_IOCTL       0x40u

/* Linux asm-generic termios flags. */
#define VPTY_IGNBRK          0000001u
#define VPTY_BRKINT          0000002u
#define VPTY_IGNPAR          0000004u
#define VPTY_ISTRIP          0000040u
#define VPTY_INLCR           0000100u
#define VPTY_IGNCR           0000200u
#define VPTY_ICRNL           0000400u
#define VPTY_IXON            0002000u
#define VPTY_IXANY           0004000u
#define VPTY_IXOFF           0010000u
#define VPTY_IUTF8           0040000u

#define VPTY_OPOST           0000001u
#define VPTY_ONLCR           0000004u
#define VPTY_OCRNL           0000010u
#define VPTY_ONOCR           0000020u
#define VPTY_ONLRET          0000040u
#define VPTY_TABDLY          0014000u
#define VPTY_XTABS           0014000u

#define VPTY_B38400          0000017u
#define VPTY_CS8             0000060u
#define VPTY_CREAD           0000200u

#define VPTY_ISIG            0000001u
#define VPTY_ICANON          0000002u
#define VPTY_ECHO            0000010u
#define VPTY_ECHOE           0000020u
#define VPTY_ECHOK           0000040u
#define VPTY_ECHONL          0000100u
#define VPTY_NOFLSH          0000200u
#define VPTY_TOSTOP          0000400u
#define VPTY_ECHOCTL         0001000u
#define VPTY_ECHOKE          0004000u
#define VPTY_IEXTEN          0100000u

#define VPTY_NCCS            19u
#define VPTY_VINTR           0u
#define VPTY_VQUIT           1u
#define VPTY_VERASE          2u
#define VPTY_VKILL           3u
#define VPTY_VEOF            4u
#define VPTY_VTIME           5u
#define VPTY_VMIN            6u
#define VPTY_VSWTC           7u
#define VPTY_VSTART          8u
#define VPTY_VSTOP           9u
#define VPTY_VSUSP           10u
#define VPTY_VEOL            11u
#define VPTY_VREPRINT        12u
#define VPTY_VDISCARD        13u
#define VPTY_VWERASE         14u
#define VPTY_VLNEXT          15u
#define VPTY_VEOL2           16u

/* Kernel ABI struct termios2 on AArch64 / asm-generic (44 bytes; first 36 bytes
 * are identical to kernel struct termios used by TCGETS/TCSETS/TCSETSW/TCSETSF). */
struct vpty_termios2 {
    uint32_t c_iflag;
    uint32_t c_oflag;
    uint32_t c_cflag;
    uint32_t c_lflag;
    uint8_t  c_line;
    uint8_t  c_cc[VPTY_NCCS];
    uint32_t c_ispeed;
    uint32_t c_ospeed;
};

struct vpty_winsize {
    uint16_t ws_row;
    uint16_t ws_col;
    uint16_t ws_xpixel;
    uint16_t ws_ypixel;
};

#define VPTY_SF_SLAVE_OPENED 1u
#define VPTY_SF_PACKET       2u
#define VPTY_SF_EXCL         4u

struct vpty_slot {
    uint32_t active;
    uint32_t generation;
    int32_t  ptn;
    int32_t  locked;
    int32_t  sid;
    int32_t  fg_pgrp;
    uint32_t uid;
    uint32_t gid;
    uint32_t mode;
    uint32_t flags;
    uint32_t outq_bytes;      /* live byte count queued toward master (TIOCOUTQ / TCSETSW) */
    uint32_t pkt_events;      /* pending TIOCPKT_* control status bits */
    uint32_t stopped;         /* 1 = output paused via IXON VSTOP / TCXONC(TCOOFF) */
    uint32_t seq;
    uint64_t master_dev;
    uint64_t master_ino;
    uint64_t slave_dev[VPTY_MAX_SLAVE_INOS];
    uint64_t slave_ino[VPTY_MAX_SLAVE_INOS];
    uint32_t slave_ino_count;
    uint32_t _pad0;
    /* Canonical empty-line VEOF (Ctrl-D) stream-offset ring: daemon writes 1 wake
     * byte at exact offset slave_tx_bytes and records it in eof_offsets[]; slave
     * read() stops at eof_offsets[eof_tail], consumes the 1 wake byte, and returns 0. */
    uint64_t slave_tx_bytes;
    uint64_t slave_rx_bytes;
    uint32_t eof_head;
    uint32_t eof_tail;
    uint64_t eof_offsets[VPTY_EOF_RING];
    struct vpty_winsize  winsz;
    struct vpty_termios2 tios;
    uint32_t _pad1[2];
};

struct vpty_shm {
    uint32_t magic;
    uint32_t version;
    uint32_t active_count;
    uint32_t lock;
    struct vpty_slot slots[VPTY_MAX_SLOTS];
};

enum vpty_op {
    VPTY_OP_GET_SHM     = 1, /* -> returns shm memfd via SCM_RIGHTS */
    VPTY_OP_OPEN_MASTER = 2, /* -> allocates PTY slot, returns master socket FD */
    VPTY_OP_OPEN_SLAVE  = 3, /* -> opens slave socket FD for arg0=ptn */
    VPTY_OP_FLUSH       = 4, /* -> flushes input/output queues for ptn, arg=queue */
    VPTY_OP_FLOW        = 5, /* -> TCXONC flow control (arg: 0=TCOOFF, 1=TCOON) */
};

struct vpty_msg {
    uint32_t magic;
    uint32_t op;
    int32_t  status; /* 0 or -errno on reply */
    int32_t  ptn;
    uint32_t uid;
    uint32_t gid;
    uint32_t flags;
    uint32_t arg;
};

#endif /* SVBOX_PTY_PROTO_H */
