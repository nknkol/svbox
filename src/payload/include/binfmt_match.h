/* SPDX-License-Identifier: MIT */
/* Shared header-only binfmt_misc matcher for loader and payload (zero libc deps). */
#ifndef SVBOX_BINFMT_MATCH_H
#define SVBOX_BINFMT_MATCH_H

#include <stdint.h>
#include "config.h"

#ifndef SVBOX_ELFCLASS32
#define SVBOX_ELFCLASS32  1
#define SVBOX_ELFCLASS64  2
#define SVBOX_ELFDATA2LSB 1
#define SVBOX_ELFDATA2MSB 2
#define SVBOX_EV_CURRENT  1
#define SVBOX_ET_EXEC     2
#define SVBOX_ET_DYN      3
#define SVBOX_EM_386      3
#define SVBOX_EM_ARM      40
#define SVBOX_EM_X86_64   62
#define SVBOX_EM_AARCH64  183
#define SVBOX_EM_RISCV    243
#endif

static inline uint16_t binfmt_read_u16(const uint8_t *p, uint8_t elf_data)
{
    if (elf_data == SVBOX_ELFDATA2MSB)
        return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline int binfmt_is_native_aarch64_elf(const uint8_t *hdr, int n)
{
    if (!hdr || n < 64)
        return 0;
    if (hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F')
        return 0;
    if (hdr[4] != SVBOX_ELFCLASS64 || hdr[5] != SVBOX_ELFDATA2LSB ||
        hdr[6] != SVBOX_EV_CURRENT)
        return 0;
    uint16_t e_type = binfmt_read_u16(hdr + 16, SVBOX_ELFDATA2LSB);
    uint16_t e_machine = binfmt_read_u16(hdr + 18, SVBOX_ELFDATA2LSB);
    if ((e_type != SVBOX_ET_EXEC && e_type != SVBOX_ET_DYN) ||
        e_machine != SVBOX_EM_AARCH64)
        return 0;
    uint16_t e_ehsize = binfmt_read_u16(hdr + 52, SVBOX_ELFDATA2LSB);
    uint16_t e_phentsize = binfmt_read_u16(hdr + 54, SVBOX_ELFDATA2LSB);
    uint16_t e_phnum = binfmt_read_u16(hdr + 56, SVBOX_ELFDATA2LSB);
    return e_ehsize == 64 && e_phentsize == 56 && e_phnum > 0;
}

static inline int binfmt_match_entry(const struct binfmt_entry *e,
                                     const uint8_t *hdr, int n)
{
    if (!e || !hdr || n <= 0)
        return 0;
    if (e->kind == BINFMT_KIND_ELF) {
        if (n < 20)
            return 0;
        if (hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F')
            return 0;
        if (hdr[4] != e->elf_class || hdr[5] != e->elf_data ||
            hdr[6] != SVBOX_EV_CURRENT)
            return 0;
        uint16_t e_type = binfmt_read_u16(hdr + 16, e->elf_data);
        uint16_t e_machine = binfmt_read_u16(hdr + 18, e->elf_data);
        if (e_type != SVBOX_ET_EXEC && e_type != SVBOX_ET_DYN)
            return 0;
        return e_machine == e->elf_machine;
    }
    if (e->kind == BINFMT_KIND_MAGIC) {
        if (e->magic_len == 0 || e->magic_len > BINFMT_MAX_MAGIC)
            return 0;
        if ((int)e->magic_off + (int)e->magic_len > n)
            return 0;
        for (uint8_t i = 0; i < e->magic_len; i++) {
            uint8_t b = hdr[e->magic_off + i];
            uint8_t m = e->mask[i];
            if ((b & m) != (e->magic[i] & m))
                return 0;
        }
        return 1;
    }
    return 0;
}

static inline const struct binfmt_entry *binfmt_find_match(const payload_config_t *cfg,
                                                           const uint8_t *hdr, int n)
{
    if (!cfg || cfg->binfmt_count <= 0 || !hdr || n <= 0)
        return (const struct binfmt_entry *)0;
    int32_t cnt = cfg->binfmt_count;
    if (cnt > CONFIG_MAX_BINFMTS)
        cnt = CONFIG_MAX_BINFMTS;
    for (int32_t i = 0; i < cnt; i++) {
        if (binfmt_match_entry(&cfg->binfmts[i], hdr, n))
            return &cfg->binfmts[i];
    }
    return (const struct binfmt_entry *)0;
}

#endif /* SVBOX_BINFMT_MATCH_H */
