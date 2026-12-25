#include <stddef.h>
#include "stub.h"

_Static_assert(PAYLOAD_CLONE_ENTRY_OFFSET == 16 && STUB_CLONE_RESUME_OFFSET == 100 &&
               STUB_CLONE_CHILD_RESUME_OFFSET == 112 && CLONE_CHILD_KEEP == 64 &&
               STUB_RED_ZONE == 64 &&
               STUB_DATA_OFFSET == 160, "update clone stub instruction encoding");

static uint32_t make_branch(uintptr_t src, uintptr_t dest)
{
	int64_t offset = (int64_t)dest - (int64_t)src;
	if (offset < -134217728 || offset > 134217727)
		return 0;
	if (offset & 0x3)
		return 0;
	uint32_t imm26 = (uint32_t)((offset >> 2) & 0x03ffffff);
	return 0x14000000 | imm26;
}

static uint32_t make_beq(int delta_words)
{
	return 0x54000000u | (((uint32_t)delta_words & 0x7ffffu) << 5);
}

static uint32_t make_bne(int delta_words)
{
	return 0x54000001u | (((uint32_t)delta_words & 0x7ffffu) << 5);
}

static uint32_t make_tbz_w1_bit0(int delta_words)
{
	return 0x36000001u | (((uint32_t)delta_words & 0x3fffu) << 5);
}

/* Compact stub with BTI landing pad; data starts at STUB_DATA_OFFSET (0xa0). */
uintptr_t stub_emit(void *slot, uintptr_t payload_addr, uintptr_t return_addr)
{
	static const uint32_t tmpl[] = {
		0xd503245f, /* bti c */
		0x71022d1f, /* cmp w8, #0x8b (__NR_rt_sigreturn; the kernel's int) */
		0x540001c0, /* b.eq sigreturn */
		0x7103711f, /* cmp w8, #0xdc (__NR_clone) */
		0x54000180, /* b.eq passthrough */
		0xd10183ff, /* sub sp, sp, #0x60 (frame 0x20 below STUB_RED_ZONE) */
		0xa90047f0, /* stp x16, x17, [sp] */
		0xf9000bfe, /* str x30, [sp, #0x10] */
		0x10000410, /* adr x16, #0xa0 (data) */
		0xf9400211, /* ldr x17, [x16, #0] */
		0xd63f0220, /* blr x17 */
		0xd503249f, /* bti j (return target for BTI: ret is a jump) */
		0xf9400bfe, /* ldr x30, [sp, #0x10] */
		0xa94047f0, /* ldp x16, x17, [sp] */
		0x910183ff, /* add sp, sp, #0x60 */
		0x14000000, /* b <return_addr> (patched below) */
		0xd4000001, /* svc #0 (sigreturn path) */
		0x14000000, /* b <return_addr> (patched below) */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
		0xd503201f, /* nop */
	};

	uint32_t *code = (uint32_t *)slot;
	for (size_t i = 0; i < sizeof(tmpl) / sizeof(tmpl[0]); i++)
		code[i] = tmpl[i];

    /* Route stackless fast-passthrough syscalls (rt_sigreturn=139, exit=93,
     * and futex=98 waits where (op & 1)==0) through the free tail slots
     * (words 32..39) straight to word 16 (svc #0; b return_addr) without
     * touching guest SP. futex wakes (op & 1 != 0) enter entry.S so active
     * multi-waiter futex_waitv threads wake in 0us. */
    code[1]  = make_branch((uintptr_t)slot + 1 * 4, (uintptr_t)slot + 32 * 4);
    code[32] = 0x71022d1f; /* cmp w8, #0x8b (__NR_rt_sigreturn) */
    code[33] = make_beq(16 - 33);
    code[34] = 0x7101751f; /* cmp w8, #0x5d (__NR_exit) */
    code[35] = make_beq(16 - 35);
    code[36] = 0x7101891f; /* cmp w8, #0x62 (__NR_futex) */
    code[37] = make_bne(3 - 37);
    code[38] = make_tbz_w1_bit0(16 - 38); /* FUTEX_WAIT* -> stackless svc #0 */
    code[39] = make_branch((uintptr_t)slot + 39 * 4, (uintptr_t)slot + 3 * 4);

    /* Separate clone entry restores the original SP before SVC and returns
     * through a stack-independent continuation on either parent/child stack. */
    code[4] = 0x540001c0; /* b.eq clone path at word 18 */
    code[18] = 0xd10083ff; /* sub sp, sp, #32 */
    code[19] = 0xa90047f0; /* stp x16, x17, [sp] */
    code[20] = 0xf9000bfe; /* str x30, [sp, #16] */
    code[21] = 0x10000270; /* adr x16, data at word 40 */
    code[22] = 0xf9400211; /* ldr x17, [x16] */
    code[23] = 0x91004231; /* add x17, x17, #16 (payload clone entry) */
    code[24] = 0xd61f0220; /* br x17, preserving original LR */
    code[25] = 0xd503249f; /* bti j */
    code[26] = 0xa8c147f0; /* ldp x16, x17, [sp], #16 */
    code[27] = make_branch((uintptr_t)slot + 27 * 4, return_addr);
    /* The child's continuation (clone_entry.S): SP is CLONE_CHILD_KEEP
     * below its new stack, where x16/x17 are; back to the new SP itself. */
    code[28] = 0xd503249f; /* bti j */
    code[29] = 0xa8c147f0; /* ldp x16, x17, [sp], #16 */
    code[30] = 0x9100c3ff; /* add sp, sp, #(CLONE_CHILD_KEEP - 16) */
    code[31] = make_branch((uintptr_t)slot + 31 * 4, return_addr);

	uint32_t branch = make_branch((uintptr_t)slot + 15 * 4, return_addr);
	if (branch)
		code[15] = branch;
	branch = make_branch((uintptr_t)slot + 17 * 4, return_addr);
	if (branch)
		code[17] = branch;

	uint64_t *data = (uint64_t *)((uintptr_t)slot + STUB_DATA_OFFSET);
	data[0] = (uint64_t)payload_addr;
	data[1] = (uint64_t)return_addr;
	data[2] = 0;

	return (uintptr_t)slot;
}
