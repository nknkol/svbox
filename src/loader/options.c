/* SPDX-License-Identifier: MIT */
/* Command line parser and internal binary child-exec handoff reader.
 * Options end at "--" or at the first non-option, which is the program to run.
 * Every invalid option or malformed handoff is fatal. */
#include <asm/unistd.h>
#include "loader.h"
#include "vdev_proto.h"
#include "binfmt_match.h"

static int is(const char *arg, const char *name)
{
	size_t n = z_strlen(name);
	return z_strncmp(arg, name, n + 1) == 0;
}

static const char *value(int argc, char **argv, int *i)
{
	if (*i + 1 >= argc || !argv[*i + 1][0])
		z_errx(1, "missing value for %s", argv[*i]);
	return argv[++*i];
}

static unsigned long number(const char *s, unsigned long max, const char *what)
{
	unsigned long v = 0;
	if (!*s)
		z_errx(1, "invalid %s", what);
	for (; *s; s++) {
		if (*s < '0' || *s > '9' || v > (max - (unsigned long)(*s - '0')) / 10)
			z_errx(1, "invalid %s", what);
		v = v * 10 + (unsigned long)(*s - '0');
	}
	return v;
}

/* "u:u:...": unsigned 32-bit values separated by sep. */
static int numbers(const char *s, char sep, uint32_t *out, int max, int exact)
{
	int count = 0;
	for (;;) {
		unsigned long long v = 0;
		const char *start = s;
		while (*s >= '0' && *s <= '9' && v <= 0xffffffffull)
			v = v * 10 + (unsigned)(*s++ - '0');
		if (s == start || v > 0xffffffffull || count == max || (*s && *s != sep))
			return -1;
		out[count++] = (uint32_t)v;
		if (!*s)
			break;
		s++;
	}
	return exact && count != exact ? -1 : count;
}

static uint64_t parse_cpuset(const char *s)
{
	uint64_t mask = 0;
	if (!*s)
		z_errx(1, "invalid --cpuset value");
	for (;;) {
		unsigned long lo = 0, hi = 0;
		const char *start = s;
		while (*s >= '0' && *s <= '9') {
			lo = lo * 10 + (unsigned long)(*s++ - '0');
			if (lo >= 64)
				z_errx(1, "invalid --cpuset cpu index (expect 0..63)");
		}
		if (s == start)
			z_errx(1, "invalid --cpuset syntax");
		hi = lo;
		if (*s == '-') {
			s++;
			const char *hstart = s;
			hi = 0;
			while (*s >= '0' && *s <= '9') {
				hi = hi * 10 + (unsigned long)(*s++ - '0');
				if (hi >= 64)
					z_errx(1, "invalid --cpuset cpu index (expect 0..63)");
			}
			if (s == hstart || hi < lo)
				z_errx(1, "invalid --cpuset range");
		}
		for (unsigned long c = lo; c <= hi; c++)
			mask |= (1ull << c);
		if (!*s)
			break;
		if (*s != ',')
			z_errx(1, "invalid --cpuset syntax");
		s++;
	}
	if (!mask)
		z_errx(1, "empty --cpuset mask");
	return mask;
}

static int32_t parse_nice(const char *s)
{
	int neg = 0;
	if (*s == '-') {
		neg = 1;
		s++;
	} else if (*s == '+') {
		s++;
	}
	unsigned long v = number(s, 20ul, "--nice value");
	int32_t res = neg ? -(int32_t)v : (int32_t)v;
	if (res < -20 || res > 19)
		z_errx(1, "invalid --nice value (expect -20..19)");
	return res;
}

static char parse_access_mode(const char *s, const char *what)
{
	if (is(s, "rw"))
		return 'w';
	if (is(s, "ro"))
		return 'r';
	if (is(s, "deny"))
		return 'd';
	z_errx(1, "invalid %s %s (expect rw|ro|deny)", what, s);
	return 'w';
}

static int parse_guard_level(const char *s)
{
	if (is(s, "none"))
		return GUARD_NONE;
	if (is(s, "track"))
		return GUARD_TRACK;
	if (is(s, "observe"))
		return GUARD_OBSERVE;
	if (is(s, "paths"))
		return GUARD_PATHS;
	if (is(s, "files"))
		return GUARD_FILES;
	if (is(s, "access"))
		return GUARD_READS;
	z_errx(1, "invalid --guard level %s (expect none|track|observe|paths|files|access)", s);
	return GUARD_NONE;
}

static void add_bind(payload_config_t *cfg, char *bind_modes, const char *spec)
{
	const char *c1 = z_strchr(spec, ':');
	if (!c1 || c1 == spec || !c1[1])
		z_errx(1, "--bind needs HOST:GUEST[:rw|ro|deny]");
	if (cfg->bind_count >= CONFIG_MAX_BINDS)
		z_errx(1, "too many bind mounts (at most %d)", CONFIG_MAX_BINDS);

	char mode = 'w';
	uint32_t bflags = 0;
	const char *guest_start = c1 + 1;
	size_t guest_len;
	const char *c2 = z_strchr(guest_start, ':');
	if (c2) {
		if (c2 == guest_start || !c2[1] || z_strchr(c2 + 1, ':'))
			z_errx(1, "invalid --bind specification %s (expect HOST:GUEST[:rw|ro|deny][,nomnt])", spec);
		const char *optp = c2 + 1;
		int mode_set = 0;
		while (*optp) {
			const char *comma = z_strchr(optp, ',');
			size_t tok_len = comma ? (size_t)(comma - optp) : z_strlen(optp);
			if (tok_len == 5 && z_strncmp(optp, "nomnt", 5) == 0) {
				bflags |= BIND_FLAG_NOMNT;
			} else if (tok_len == 5 && z_strncmp(optp, "nodac", 5) == 0) {
				bflags |= BIND_FLAG_NODAC;
			} else if (!mode_set && tok_len < 16) {
				char tok[16];
				z_memcpy(tok, optp, tok_len);
				tok[tok_len] = '\0';
				mode = parse_access_mode(tok, "bind mode");
				mode_set = 1;
			} else {
				z_errx(1, "invalid bind option in %s", spec);
			}
			optp = comma ? comma + 1 : optp + tok_len;
		}
		guest_len = (size_t)(c2 - guest_start);
	} else {
		guest_len = z_strlen(guest_start);
	}

	int idx = cfg->bind_count++;
	struct bind_entry *b = &cfg->binds[idx];
	copy_substr(b->dst, CONFIG_MAX_PATH, spec, (size_t)(c1 - spec));
	copy_substr(b->src, CONFIG_MAX_PATH, guest_start, guest_len);
	b->flags = bflags;
	bind_modes[idx] = mode;
}

static void add_lower(payload_config_t *cfg, const char *spec)
{
	if (cfg->lower_count >= CONFIG_MAX_LOWERS)
		z_errx(1, "too many --lower layers (at most %d)", CONFIG_MAX_LOWERS);
	const char *colon = z_strchr(spec, ':');
	int idx = cfg->lower_count++;
	if (colon) {
		size_t dir_len = (size_t)(colon - spec);
		const char *img = colon + 1;
		if (!dir_len || spec[0] != '/' || dir_len >= CONFIG_MAX_PATH ||
		    !img[0] || img[0] != '/' || z_strlen(img) >= CONFIG_MAX_PATH ||
		    z_strchr(img, ':'))
			z_errx(1, "--lower needs DIR[:IMAGE] with absolute host paths");
		copy_substr(cfg->lower[idx], CONFIG_MAX_PATH, spec, dir_len);
		copy_cstr(cfg->lower_image[idx], CONFIG_MAX_PATH, img);
	} else {
		if (spec[0] != '/' || z_strlen(spec) >= CONFIG_MAX_PATH)
			z_errx(1, "--lower needs an absolute host directory");
		copy_cstr(cfg->lower[idx], CONFIG_MAX_PATH, spec);
	}
}

/* --pass-fd N: the object open at N now (refused when N is not open or a
 * number the runtime holds); repeats of a number count once. */
static void pass_fd(payload_config_t *cfg, const char *v)
{
	unsigned long n = number(v, 2147483647ul, "--pass-fd value (an open FD number)");
	if (n >= CONFIG_RESERVED_FD_MIN)
		z_errx(1, "--pass-fd %s: FDs from %d up are the runtime's own", v, CONFIG_RESERVED_FD_MIN);
	for (int k = 0; k < cfg->passed_count; k++)
		if (cfg->passed[k].fd == (int32_t)n)
			return;
	struct stat st;
	long flags = z_syscall(__NR_fcntl, (long)n, 3 /* F_GETFL */, 0, 0, 0, 0);
	if (flags < 0 || z_syscall(__NR_fstat, (long)n, (long)&st, 0, 0, 0, 0) < 0)
		z_errx(1, "--pass-fd %s: not an open FD", v);
	if (cfg->passed_count >= CONFIG_MAX_PASSED_FDS)
		z_errx(1, "too many --pass-fd (at most %d)", CONFIG_MAX_PASSED_FDS);
	struct passed_fd *p = &cfg->passed[cfg->passed_count++];
	p->fd = (int32_t)n;
	p->flags = (uint32_t)flags & (3u /* O_ACCMODE */ | 02000u /* O_APPEND */);
	p->dev = st.st_dev;
	p->ino = st.st_ino;
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static size_t parse_hex_bytes(const char *s, size_t len, uint8_t *out, size_t cap)
{
	if (len == 0 || (len & 1) != 0)
		z_errx(1, "--binfmt hex string must be non-empty and even length");
	size_t n = len / 2;
	if (n > cap)
		z_errx(1, "--binfmt magic exceeds %u bytes", (unsigned)cap);
	for (size_t i = 0; i < n; i++) {
		int hi = hex_nibble(s[i * 2]);
		int lo = hex_nibble(s[i * 2 + 1]);
		if (hi < 0 || lo < 0)
			z_errx(1, "--binfmt invalid hex byte");
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return n;
}

static void add_binfmt(payload_config_t *cfg, const char *spec)
{
	if (cfg->binfmt_count >= CONFIG_MAX_BINFMTS)
		z_errx(1, "too many --binfmt entries (max %d)", CONFIG_MAX_BINFMTS);
	const char *c1 = z_strchr(spec, ':');
	if (!c1 || c1 == spec || !c1[1])
		z_errx(1, "--binfmt needs MATCH:INTERP[:FLAGS]");
	const char *c2 = z_strchr(c1 + 1, ':');
	size_t mlen = (size_t)(c1 - spec);
	size_t ilen = c2 ? (size_t)(c2 - (c1 + 1)) : z_strlen(c1 + 1);
	if (c1[1] != '/' || ilen == 0 || ilen >= CONFIG_MAX_PATH)
		z_errx(1, "--binfmt interpreter must be an absolute path");

	struct binfmt_entry *be = &cfg->binfmts[cfg->binfmt_count];
	z_memset(be, 0, sizeof(*be));

	if (mlen > 6 && z_strncmp(spec, "magic@", 6) == 0) {
		be->kind = BINFMT_KIND_MAGIC;
		const char *p = spec + 6;
		const char *mend = spec + mlen;
		const char *eq = NULL;
		for (const char *q = p; q < mend; q++) {
			if (*q == '=') { eq = q; break; }
		}
		if (!eq || eq == p || eq + 1 >= mend)
			z_errx(1, "--binfmt magic syntax: magic@OFFSET=HEX[/MASK_HEX]");
		unsigned long off = 0;
		for (const char *q = p; q < eq; q++) {
			if (*q < '0' || *q > '9' || off > 254)
				z_errx(1, "--binfmt invalid magic offset");
			off = off * 10 + (unsigned long)(*q - '0');
		}
		if (off >= 255)
			z_errx(1, "--binfmt magic offset out of range (0..254)");
		be->magic_off = (uint16_t)off;
		const char *slash = NULL;
		for (const char *q = eq + 1; q < mend; q++) {
			if (*q == '/') { slash = q; break; }
		}
		size_t hex_len = slash ? (size_t)(slash - (eq + 1)) : (size_t)(mend - (eq + 1));
		size_t nbytes = parse_hex_bytes(eq + 1, hex_len, be->magic, BINFMT_MAX_MAGIC);
		if (off + nbytes > 255)
			z_errx(1, "--binfmt magic extends past 255-byte header");
		be->magic_len = (uint8_t)nbytes;
		if (slash) {
			size_t mask_len = (size_t)(mend - (slash + 1));
			size_t nm = parse_hex_bytes(slash + 1, mask_len, be->mask, BINFMT_MAX_MAGIC);
			if (nm != nbytes)
				z_errx(1, "--binfmt mask length must match magic length");
		} else {
			z_memset(be->mask, 0xff, nbytes);
		}
	} else {
		be->kind = BINFMT_KIND_ELF;
		if ((mlen == 3 && z_strncmp(spec, "arm", 3) == 0) ||
		    (mlen == 5 && z_strncmp(spec, "arm32", 5) == 0) ||
		    (mlen == 5 && z_strncmp(spec, "armel", 5) == 0) ||
		    (mlen == 5 && z_strncmp(spec, "armhf", 5) == 0)) {
			be->elf_class = SVBOX_ELFCLASS32;
			be->elf_data = SVBOX_ELFDATA2LSB;
			be->elf_machine = SVBOX_EM_ARM;
		} else if (mlen == 5 && z_strncmp(spec, "armeb", 5) == 0) {
			be->elf_class = SVBOX_ELFCLASS32;
			be->elf_data = SVBOX_ELFDATA2MSB;
			be->elf_machine = SVBOX_EM_ARM;
		} else if ((mlen == 6 && z_strncmp(spec, "x86_64", 6) == 0) ||
			   (mlen == 5 && z_strncmp(spec, "amd64", 5) == 0)) {
			be->elf_class = SVBOX_ELFCLASS64;
			be->elf_data = SVBOX_ELFDATA2LSB;
			be->elf_machine = SVBOX_EM_X86_64;
		} else if ((mlen == 4 && z_strncmp(spec, "i386", 4) == 0) ||
			   (mlen == 3 && z_strncmp(spec, "x86", 3) == 0)) {
			be->elf_class = SVBOX_ELFCLASS32;
			be->elf_data = SVBOX_ELFDATA2LSB;
			be->elf_machine = SVBOX_EM_386;
		} else if (mlen == 7 && z_strncmp(spec, "riscv64", 7) == 0) {
			be->elf_class = SVBOX_ELFCLASS64;
			be->elf_data = SVBOX_ELFDATA2LSB;
			be->elf_machine = SVBOX_EM_RISCV;
		} else if (mlen == 7 && z_strncmp(spec, "riscv32", 7) == 0) {
			be->elf_class = SVBOX_ELFCLASS32;
			be->elf_data = SVBOX_ELFDATA2LSB;
			be->elf_machine = SVBOX_EM_RISCV;
		} else {
			z_errx(1, "--binfmt unknown match arch (use arm|x86_64|i386|riscv64|riscv32|magic@...)");
		}
	}

	uint32_t flags = 0;
	if (c2) {
		for (const char *f = c2 + 1; *f; f++) {
			if (*f == 'H') flags |= BINFMT_FLAG_HOST;
			else if (*f == 'G') flags |= BINFMT_FLAG_GUEST;
			else if (*f == 'P') flags |= BINFMT_FLAG_PRESERVE;
			else if (*f == '0') flags |= BINFMT_FLAG_ARGV0;
			else if (*f == 'O') flags |= BINFMT_FLAG_OPEN;
			else z_errx(1, "--binfmt unknown flag '%c' (expect H|G|P|0|O)", *f);
		}
	}
	if ((flags & BINFMT_FLAG_HOST) && (flags & BINFMT_FLAG_GUEST))
		z_errx(1, "--binfmt flags H and G are mutually exclusive");
	if ((flags & BINFMT_FLAG_PRESERVE) && (flags & BINFMT_FLAG_ARGV0))
		z_errx(1, "--binfmt flags P and 0 are mutually exclusive");
	if (!(flags & (BINFMT_FLAG_HOST | BINFMT_FLAG_GUEST)))
		flags |= BINFMT_FLAG_HOST;
	be->flags = flags;
	z_memcpy(be->interp, c1 + 1, ilen);
	be->interp[ilen] = '\0';
	cfg->binfmt_count++;
}

static int has_nul(const char *s, size_t cap)
{
	for (size_t i = 0; i < cap; i++)
		if (!s[i])
			return 1;
	return 0;
}

/* Static storage for child handoff strings pointed to by loader_options. */
static svbox_handoff_t g_handoff;

static void read_handoff(int fd, payload_config_t *cfg, struct loader_options *opt)
{
	char *buf = (char *)&g_handoff;
	size_t total = 0;
	while (total < sizeof(g_handoff)) {
		ssize_t n = z_read(fd, buf + total, sizeof(g_handoff) - total);
		if (n <= 0) {
			z_close(fd);
			z_errx(1, "invalid child handoff payload");
		}
		total += (size_t)n;
	}
	char extra;
	ssize_t tail = z_read(fd, &extra, 1);
	z_close(fd);
	if (tail != 0)
		z_errx(1, "invalid child handoff size");

	if (g_handoff.magic != SVBOX_HANDOFF_MAGIC ||
	    g_handoff.version != SVBOX_HANDOFF_VERSION ||
	    g_handoff.size != sizeof(svbox_handoff_t))
		z_errx(1, "invalid child handoff header");

	const payload_config_t *hc = &g_handoff.cfg;
	if ((hc->mode != CONFIG_MODE_COMPAT && hc->mode != CONFIG_MODE_CONTAINER) ||
	    hc->guard < GUARD_NONE || hc->guard > GUARD_READS ||
	    hc->log_level < LOG_LEVEL_NONE || hc->log_level > LOG_LEVEL_DEBUG ||
	    hc->bind_count < 0 || hc->bind_count > CONFIG_MAX_BINDS ||
	    hc->lower_count < 0 || hc->lower_count > CONFIG_MAX_LOWERS ||
	    hc->owner_count < 0 || hc->owner_count > CONFIG_OWNERS ||
	    hc->passed_count < 0 || hc->passed_count > CONFIG_MAX_PASSED_FDS ||
	    hc->vdev_count < 0 || hc->vdev_count > CONFIG_MAX_VDEVS ||
	    hc->binfmt_count < 0 || hc->binfmt_count > CONFIG_MAX_BINFMTS ||
	    hc->fake_group_count < -1 || hc->fake_group_count > 32)
		z_errx(1, "invalid child handoff bounds");

	if (!has_nul(hc->root, sizeof(hc->root)) ||
	    !has_nul(hc->loader_path, sizeof(hc->loader_path)) ||
	    !has_nul(hc->exec_exe, sizeof(hc->exec_exe)) ||
	    !has_nul(hc->glue_dir, sizeof(hc->glue_dir)) ||
	    !has_nul(hc->kernel_release, sizeof(hc->kernel_release)) ||
	    !has_nul(hc->kernel_sysname, sizeof(hc->kernel_sysname)) ||
	    !has_nul(hc->hostname, sizeof(hc->hostname)) ||
	    !has_nul(hc->proc_cmdline, sizeof(hc->proc_cmdline)) ||
	    !has_nul(hc->mount_access_observe, sizeof(hc->mount_access_observe)) ||
	    !has_nul(hc->mount_scratch, sizeof(hc->mount_scratch)) ||
	    !has_nul(hc->net_peers, sizeof(hc->net_peers)) ||
	    !has_nul(hc->net_sock, sizeof(hc->net_sock)) ||
	    !has_nul(hc->pty_sock, sizeof(hc->pty_sock)) ||
	    !has_nul(hc->fault_log, sizeof(hc->fault_log)) ||
	    !has_nul(hc->ro_file_map, sizeof(hc->ro_file_map)) ||
	    !has_nul(hc->exec_deny_log, sizeof(hc->exec_deny_log)) ||
	    !has_nul(hc->hybrid_bridge, sizeof(hc->hybrid_bridge)) ||
	    !has_nul(hc->hybrid_rpc_sock, sizeof(hc->hybrid_rpc_sock)) ||
	    !has_nul(hc->abstract_ns, sizeof(hc->abstract_ns)) ||
	    !has_nul(hc->selinux_default_ctx, sizeof(hc->selinux_default_ctx)) ||
	    !has_nul(hc->selinux_proc_ctx, sizeof(hc->selinux_proc_ctx)) ||
	    !has_nul(hc->global_mount_table, sizeof(hc->global_mount_table)) ||
	    !has_nul(hc->ksu_shm_path, sizeof(hc->ksu_shm_path)) ||
	    !has_nul(hc->ksu_persist_path, sizeof(hc->ksu_persist_path)) ||
	    !has_nul(hc->ksu_su_bin, sizeof(hc->ksu_su_bin)) ||
	    !has_nul(hc->prof_path, sizeof(hc->prof_path)) ||
	    !has_nul(hc->ns.uts_hostname, sizeof(hc->ns.uts_hostname)) ||
	    !has_nul(hc->ns.uts_domainname, sizeof(hc->ns.uts_domainname)) ||
	    !has_nul(g_handoff.exec_target, sizeof(g_handoff.exec_target)) ||
	    !has_nul(g_handoff.exec_path, sizeof(g_handoff.exec_path)) ||
	    !has_nul(g_handoff.exec_exe, sizeof(g_handoff.exec_exe)) ||
	    !has_nul(g_handoff.exec_interp, sizeof(g_handoff.exec_interp)) ||
	    !has_nul(g_handoff.exec_name, sizeof(g_handoff.exec_name)))
		z_errx(1, "unterminated string in child handoff");

	for (int i = 0; i < hc->bind_count; i++) {
		if (!has_nul(hc->binds[i].src, sizeof(hc->binds[i].src)) ||
		    !has_nul(hc->binds[i].dst, sizeof(hc->binds[i].dst)))
			z_errx(1, "unterminated bind in child handoff");
	}
	if (hc->selinux_rule_count > CONFIG_MAX_SELINUX_RULES)
		z_errx(1, "invalid selinux rule count in child handoff");
	for (uint32_t i = 0; i < hc->selinux_rule_count; i++) {
		if (!has_nul(hc->selinux_rules[i].prefix, sizeof(hc->selinux_rules[i].prefix)) ||
		    !has_nul(hc->selinux_rules[i].ctx, sizeof(hc->selinux_rules[i].ctx)))
			z_errx(1, "unterminated selinux rule in child handoff");
	}
	for (int i = 0; i < hc->lower_count; i++) {
		if (!has_nul(hc->lower[i], sizeof(hc->lower[i])) ||
		    !has_nul(hc->lower_image[i], sizeof(hc->lower_image[i])))
			z_errx(1, "unterminated lower in child handoff");
	}
	for (int i = 0; i < hc->vdev_count; i++) {
		if (!has_nul(hc->vdevs[i].guest, sizeof(hc->vdevs[i].guest)) ||
		    !has_nul(hc->vdevs[i].sock, sizeof(hc->vdevs[i].sock)))
			z_errx(1, "unterminated vdev in child handoff");
	}
	for (int i = 0; i < hc->binfmt_count; i++) {
		if (!has_nul(hc->binfmts[i].interp, sizeof(hc->binfmts[i].interp)) ||
		    hc->binfmts[i].interp[0] != '/' ||
		    hc->binfmts[i].magic_len > BINFMT_MAX_MAGIC)
			z_errx(1, "invalid binfmt entry in child handoff");
	}
	if (hc->mount_access_observe[0]) {
		size_t n = z_strlen(hc->mount_access_observe);
		if (n != (size_t)hc->bind_count + 1)
			z_errx(1, "invalid mount access vector in child handoff");
		for (size_t j = 0; j < n; j++) {
			char c = hc->mount_access_observe[j];
			if (c != 'd' && c != 'r' && c != 'w')
				z_errx(1, "invalid mount access character in child handoff");
		}
	}
	if (g_handoff.exec_interp[0] && (g_handoff.exec_interp[0] != '/' || hc->guard != GUARD_READS))
		z_errx(1, "invalid exec interpreter in child handoff");
	if (g_handoff.exec_exe[0] && g_handoff.exec_exe[0] != '/')
		z_errx(1, "invalid exec exe in child handoff");

	z_memcpy(cfg, hc, sizeof(*cfg));
	cfg->guest_auxv_bytes = 0;
	cfg->protected_count = 0;
	cfg->init_lazy_seg_count = 0;
	cfg->init_brk_buf = 0;
	cfg->init_brk_count = 0;
	cfg->init_brk_bytes = 0;

	opt->child = 1;
	opt->exec_target = g_handoff.exec_target[0] ? g_handoff.exec_target : NULL;
	opt->exec_path = g_handoff.exec_path[0] ? g_handoff.exec_path : NULL;
	opt->exec_exe = g_handoff.exec_exe[0] ? g_handoff.exec_exe : NULL;
	opt->exec_interp = g_handoff.exec_interp[0] ? g_handoff.exec_interp : NULL;
	opt->exec_name = g_handoff.exec_name[0] ? g_handoff.exec_name : NULL;
	opt->exec_fd = g_handoff.exec_fd;
	opt->exec_interp_fd = g_handoff.exec_interp_fd;
	opt->exec_host_interp = g_handoff.exec_host_interp ? 1 : 0;
	opt->binfmt_exec_fd = g_handoff.binfmt_exec_fd;
}

void options_print_help(int fd)
{
	static const char help[] =
		"svbox " SVBOX_VERSION " - userspace syscall-rewriting sandbox and container runtime\n"
		"\n"
		"Usage: svbox [OPTIONS] [--] COMMAND [ARGS...]\n"
		"\n"
		"General:\n"
		"  -h, --help                     Show this help message and exit\n"
		"  -V, --version                  Show version information and exit\n"
		"  --mode compat|container        Execution mode (default: compat; container with --root)\n"
		"  --log-level 0..4               Diagnostic log verbosity (0=off .. 4=debug)\n"
		"\n"
		"Filesystem & Mounts:\n"
		"  --root DIR                     Container root directory (implies --mode container)\n"
		"  --root-mode rw|ro|deny         Rootfs access policy (default: rw)\n"
		"  -v, --bind HOST:GUEST[:MODE]   Bind mount HOST at GUEST; MODE is rw (default), ro, or deny\n"
		"  --lower DIR[:IMAGE]            Read-only lower layer under --root (optional EROFS image)\n"
		"  --link-copy                    Copy file when host storage refuses hard links\n"
		"  --emulate-mounts               Emulate mount(2)/umount2(2) via a private mount table\n"
		"  --emulate-bpf                  Emulate Linux bpf(2) maps & pinned objects in userspace\n"
		"  --deny-memfd-prefix PREFIX     Return ENOSYS for memfd_create() names starting with PREFIX\n"
		"  --mount-table PATH             Join/share an emulated mount table file\n"
		"  --mount-scratch DIR            Host directory backing emulated tmpfs mounts\n"
		"  --glue-dir DIR                 Host directory for synthetic bind-mount glue\n"
		"  --owner-db PATH                Virtual uid/gid/mode ownership database\n"
		"  --owner-default-user           Default unrecorded owner-db files to --user uid/gid instead of 0:0\n"
		"  --proctab PATH                 Shared process table file (userspace-exec mode)\n"
		"  --vdev GUEST:SOCK[:TYPE]       Userspace virtual char device proxy (TYPE: chr|binder|tun|compat32)\n"
		"\n"
		"Security & Policy:\n"
		"  --guard LEVEL                  Guard level: none (default), track, observe, paths, files, access\n"
		"  --sandbox                      Preset: --guard access + stdio/pipes/local-io/streams/revalidate\n"
		"  --isolate                      Enable seccomp filter + broker process isolation\n"
		"  --allow-device DEV             Allow direct guest open of whitelisted device under --isolate\n"
		"  --pass-fd N                    Grant inherited FD N to guest under file/access guard\n"
		"  --allow-stdio                  Allow validated stdout/stderr output under file/access guard\n"
		"  --allow-pipes                  Allow writes to newly created pipe write ends\n"
		"  --allow-local-io               Allow writes to locally created sockets/eventfd/memfd\n"
		"  --allow-streams                Allow inherited pipe/socket/TTY reads under access guard\n"
		"  --revalidate-fds               Re-derive regular-file FD origins instead of trusting snapshots\n"
		"  --fd-capacity N                Cap tracked FD records (default: hard RLIMIT_NOFILE)\n"
		"  --seccomp-backstop             Trap unhooked syscalls via seccomp SIGSYS backstop\n"
		"  --trap-sigsys                  Convert host seccomp SIGSYS traps into -ENOSYS\n"
		"  --userspace-exec               Re-exec loader in userspace when kernel execve(2) is unavailable\n"
		"  --no-inline-patch              Keep all mapped code unmodified (uses seccomp backstop)\n"
		"  --no-inline-patch-prefix DIR   Skip inline svc patching for guest paths under DIR (repeatable)\n"
		"\n"
		"Resources & Scheduling:\n"
		"  --cpuset LIST                  Pin container to host CPUs (e.g. 0-3 or 4,5,6,7)\n"
		"  --mem-mb N                     Virtual /proc/meminfo MemTotal cap in MiB\n"
		"  --disk-mb N                    Virtual statfs/fstatfs capacity cap in MiB\n"
		"  --root-disk-mb N               Virtual statfs/fstatfs cap in MiB for root/lower mounts (reported full)\n"
		"  --disk-used-mb N               Baseline used MiB deducted from --disk-mb free space\n"
		"  --nice N                       Initial process nice value (-20..19)\n"
		"  --sched POLICY                 Initial scheduler policy: other|batch|idle\n"
		"\n"
		"Process & Identity:\n"
		"  -w, --workdir DIR              Guest working directory (absolute guest path)\n"
		"  -u, --user UID[:GID]           Initial guest uid and gid\n"
		"  --cap-add ALL|HEX              Add Linux capability bits to default bounding set\n"
		"  -e, --env KEY=VALUE            Set environment variable (repeatable)\n"
		"  --hostname NAME                Override uname nodename\n"
		"  --kernel-release VER           Override uname release\n"
		"  --kernel-sysname NAME          Override uname sysname\n"
		"  --proc-cmdline STR             Virtual /proc/cmdline content\n"
		"  --abstract-ns TAG              Prefix abstract AF_UNIX socket names for container isolation\n"
		"  --net-addr IP                  Virtual container IPv4 address (127.128.0.0/9)\n"
		"  --net-peers FILE               Peer container mapping file\n"
		"  --net-sock PATH                Userspace virtual network & TUN daemon socket\n"
		"  --pty-sock PATH                Userspace virtual Unix98 PTY daemon socket\n"
		"  --loopback-bind-port PORT      Restrict wildcard IPv4/IPv6 bind() on PORT to loopback\n"
		"\n"
		"Advanced:\n"
		"  --binfmt MATCH:INTERP[:FLAGS]  Cross-arch / binfmt_misc dispatch (MATCH: arm|x86_64|i386|riscv64|riscv32|magic@OFF=HEX[/MASK]; FLAGS: H|G|P|0|O)\n"
		"  --fault-log FILE               Append diagnostic sync fault records (SIGSEGV/SIGILL/SIGBUS) to host FILE\n"
		"  --ro-file-map FILE             Read-only file overlay manifest (TSV lines: <guest>\\t<host>)\n"
		"  --ro-exec-policy MODE          Unsigned exec policy: compat (default), strict, or hybrid\n"
		"  --exec-deny-log FILE           Append deduplicated strict exec-deny records to host FILE\n"
		"  --hybrid-bridge FILE           Signed freestanding bridge ELF for hybrid exec mode\n"
		"  --hybrid-rpc-sock PATH         Host Unix socket for external hybrid JIT service\n"
		"  --hybrid-arena-gb N            Optional 1..4 GiB shared memfd low-VA arena window\n"
		"  --hybrid-arena-min-uid UID     Activate hybrid arena only once effective UID >= UID\n"
		"  --hybrid-arena-base HEX        Preferred 4 GiB-aligned hybrid arena base VA\n"
		"  --payload FILE                 Load an external payload binary instead of the embedded one\n"
		"  --dump-filter                  Print compiled isolation seccomp BPF program and exit\n";
	z_fdprintf(fd, "%s", help);
}

void options_parse(int argc, char **argv, payload_config_t *cfg, struct loader_options *opt)
{
	int mode_explicit = 0;
	int guard_explicit = 0;
	int root_mode_explicit = 0;
	int handoff_given = 0;
	int user_opts_given = 0;
	int exec_exe_given = 0;
	char root_mode = 'w';
	char bind_modes[CONFIG_MAX_BINDS];

	z_memset(opt, 0, sizeof(*opt));
	opt->exec_fd = -1;
	opt->exec_interp_fd = -1;
	opt->binfmt_exec_fd = -1;
	opt->target = argc;
	z_memset(cfg, 0, sizeof(*cfg));
	cfg->mode = CONFIG_MODE_COMPAT;
	cfg->guard = GUARD_NONE;
	cfg->fake_group_count = -1;
	cfg->fd_state = -1;
	cfg->loader_fd = -1;
	cfg->mount_table_fd = -1;
	cfg->owner_db_fd = -1;
	cfg->proctab_fd = -1;
	cfg->vfs_cache_fd = -1;
	cfg->ns.pidns_fd = -1;
	cfg->ksu_su_fd = -1;
	cfg->nice_val = 0x7fffffff;
	cfg->sched_policy = -1;

	for (int i = 1; i < argc; i++) {
		const char *arg = argv[i];
		if (arg[0] != '-' || !arg[1]) {
			opt->target = i;
			break;
		}
		if (is(arg, "--")) {
			opt->target = i + 1;
			break;
		}
		/* Internal child-loader handoff options (never mixed with user CLI). */
		if (is(arg, SVBOX_CHILD_HANDOFF_FD)) {
			if (handoff_given || user_opts_given)
				z_errx(1, "unexpected internal handoff option");
			int hfd = (int)number(value(argc, argv, &i), 2147483647ul, "handoff fd");
			read_handoff(hfd, cfg, opt);
			handoff_given = 1;
			continue;
		}
		if (is(arg, SVBOX_CHILD_EXEC_EXE)) {
			if (!handoff_given || exec_exe_given)
				z_errx(1, "unexpected internal exec-exe option");
			const char *v = value(argc, argv, &i);
			if (v[0] != '/')
				z_errx(1, "invalid exec-exe value");
			exec_exe_given = 1;
			continue;
		}
		if (handoff_given)
			z_errx(1, "user options cannot follow internal handoff");
		user_opts_given = 1;

		if (is(arg, "-h") || is(arg, "--help")) {
			opt->show_help = 1;
			return;
		} else if (is(arg, "-V") || is(arg, "--version")) {
			opt->show_version = 1;
			return;
		} else if (is(arg, "--mode")) {
			const char *v = value(argc, argv, &i);
			if (is(v, "container"))
				cfg->mode = CONFIG_MODE_CONTAINER;
			else if (is(v, "compat"))
				cfg->mode = CONFIG_MODE_COMPAT;
			else
				z_errx(1, "invalid --mode %s (expect compat|container)", v);
			mode_explicit = 1;
		} else if (is(arg, "--root")) {
			copy_cstr(cfg->root, CONFIG_MAX_PATH, value(argc, argv, &i));
			if (!mode_explicit)
				cfg->mode = CONFIG_MODE_CONTAINER;
		} else if (is(arg, "--root-mode")) {
			if (root_mode_explicit)
				z_errx(1, "duplicate --root-mode option");
			root_mode = parse_access_mode(value(argc, argv, &i), "--root-mode");
			root_mode_explicit = 1;
		} else if (is(arg, "-v") || is(arg, "--bind")) {
			add_bind(cfg, bind_modes, value(argc, argv, &i));
		} else if (is(arg, "--lower")) {
			add_lower(cfg, value(argc, argv, &i));
		} else if (is(arg, "--guard")) {
			if (guard_explicit)
				z_errx(1, "duplicate --guard / --sandbox option");
			cfg->guard = parse_guard_level(value(argc, argv, &i));
			guard_explicit = 1;
		} else if (is(arg, "--sandbox")) {
			if (guard_explicit)
				z_errx(1, "duplicate --guard / --sandbox option");
			cfg->guard = GUARD_READS;
			cfg->allow_stdio_output = 1;
			cfg->allow_pipe_output = 1;
			cfg->allow_local_output = 1;
			cfg->allow_stream_input = 1;
			cfg->revalidate_file_fds = 1;
			guard_explicit = 1;
		} else if (is(arg, "--isolate")) {
			opt->isolate = 1;
		} else if (is(arg, "--allow-device")) {
			const char *v = value(argc, argv, &i);
			int index = z_strlen(v) < ISOLATE_PATH_MAX ? isolate_device_index(v) : -1;
			if (index < 0)
				z_errx(1, "unsupported isolated device %s", v);
			cfg->device_mask |= 1u << index;
		} else if (is(arg, "--pass-fd")) {
			pass_fd(cfg, value(argc, argv, &i));
		} else if (is(arg, "--allow-stdio")) {
			if (cfg->allow_stdio_output)
				z_errx(1, "duplicate --allow-stdio option");
			cfg->allow_stdio_output = 1;
		} else if (is(arg, "--allow-pipes")) {
			if (cfg->allow_pipe_output)
				z_errx(1, "duplicate --allow-pipes option");
			cfg->allow_pipe_output = 1;
		} else if (is(arg, "--allow-local-io")) {
			if (cfg->allow_local_output)
				z_errx(1, "duplicate --allow-local-io option");
			cfg->allow_local_output = 1;
		} else if (is(arg, "--allow-streams")) {
			if (cfg->allow_stream_input)
				z_errx(1, "duplicate --allow-streams option");
			cfg->allow_stream_input = 1;
		} else if (is(arg, "--revalidate-fds")) {
			if (cfg->revalidate_file_fds)
				z_errx(1, "duplicate --revalidate-fds option");
			cfg->revalidate_file_fds = 1;
		} else if (is(arg, "--fd-capacity")) {
			cfg->fd_capacity = (int32_t)number(value(argc, argv, &i), 1ul << 20, "fd capacity");
			if (!cfg->fd_capacity)
				z_errx(1, "fd capacity must be positive");
		} else if (is(arg, "--seccomp-backstop")) {
			cfg->seccomp_backstop = 1;
		} else if (is(arg, "--trap-sigsys")) {
			cfg->trap_sigsys = 1;
		} else if (is(arg, "--userspace-exec")) {
			cfg->userspace_exec = 1;
		} else if (is(arg, "--no-inline-patch")) {
			cfg->no_inline_patch_all = 1;
			cfg->seccomp_backstop = 1;
		} else if (is(arg, "--no-inline-patch-prefix")) {
			const char *v = value(argc, argv, &i);
			if (!v[0] || v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH)
				z_errx(1, "invalid guest prefix for %s: %s", arg, v);
			if (cfg->no_inline_patch_count >= 8)
				z_errx(1, "too many %s options (max 8)", arg);
			copy_cstr(cfg->no_inline_patch_prefixes[cfg->no_inline_patch_count],
				  CONFIG_MAX_PATH, v);
			size_t len = z_strlen(cfg->no_inline_patch_prefixes[cfg->no_inline_patch_count]);
			while (len > 1 && cfg->no_inline_patch_prefixes[cfg->no_inline_patch_count][len - 1] == '/')
				cfg->no_inline_patch_prefixes[cfg->no_inline_patch_count][--len] = '\0';
			cfg->no_inline_patch_count++;
			cfg->seccomp_backstop = 1;
		} else if (is(arg, "--cpuset")) {
			cfg->cpu_mask |= parse_cpuset(value(argc, argv, &i));
		} else if (is(arg, "--mem-mb")) {
			cfg->mem_limit_mb = (uint32_t)number(value(argc, argv, &i), 1024ul * 1024ul, "--mem-mb");
			if (!cfg->mem_limit_mb)
				z_errx(1, "--mem-mb must be positive");
		} else if (is(arg, "--disk-mb")) {
			cfg->disk_limit_mb = (uint32_t)number(value(argc, argv, &i), 1024ul * 1024ul * 16ul, "--disk-mb");
			if (!cfg->disk_limit_mb)
				z_errx(1, "--disk-mb must be positive");
		} else if (is(arg, "--root-disk-mb")) {
			cfg->root_disk_mb = (uint32_t)number(value(argc, argv, &i), 1024ul * 1024ul * 16ul, "--root-disk-mb");
			if (!cfg->root_disk_mb)
				z_errx(1, "--root-disk-mb must be positive");
		} else if (is(arg, "--disk-used-mb")) {
			cfg->disk_used_mb = (uint32_t)number(value(argc, argv, &i), 1024ul * 1024ul * 16ul, "--disk-used-mb");
		} else if (is(arg, "--nice")) {
			cfg->nice_val = parse_nice(value(argc, argv, &i));
		} else if (is(arg, "--sched")) {
			const char *v = value(argc, argv, &i);
			if (is(v, "other"))
				cfg->sched_policy = 0; /* SCHED_OTHER */
			else if (is(v, "batch"))
				cfg->sched_policy = 3; /* SCHED_BATCH */
			else if (is(v, "idle"))
				cfg->sched_policy = 5; /* SCHED_IDLE */
			else
				z_errx(1, "invalid --sched %s (expect other|batch|idle)", v);
		} else if (is(arg, "--link-copy")) {
			cfg->link_copy = 1;
		} else if (is(arg, "--emulate-mounts")) {
			opt->emulate_mounts = 1;
		} else if (is(arg, "--emulate-bpf")) {
			cfg->emulate_bpf = 1;
		} else if (is(arg, "--deny-memfd-prefix")) {
			const char *v = value(argc, argv, &i);
			if (!v[0] || z_strlen(v) >= sizeof(cfg->deny_memfd_prefix))
				z_errx(1, "invalid value for %s", arg);
			copy_cstr(cfg->deny_memfd_prefix, sizeof(cfg->deny_memfd_prefix), v);
		} else if (is(arg, "--mount-table")) {
			opt->mount_table = value(argc, argv, &i);
			if (opt->mount_table[0] != '/' || z_strlen(opt->mount_table) >= CONFIG_MAX_PATH)
				z_errx(1, "invalid value for %s", arg);
			copy_cstr(cfg->global_mount_table, CONFIG_MAX_PATH, opt->mount_table);
		} else if (is(arg, "--ksu")) {
			const char *v = value(argc, argv, &i);
			if (v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH)
				z_errx(1, "invalid value for %s", arg);
			copy_cstr(cfg->ksu_shm_path, CONFIG_MAX_PATH, v);
		} else if (is(arg, "--ksu-persist")) {
			const char *v = value(argc, argv, &i);
			if (v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH)
				z_errx(1, "invalid value for %s", arg);
			copy_cstr(cfg->ksu_persist_path, CONFIG_MAX_PATH, v);
		} else if (is(arg, "--ksu-su-bin")) {
			const char *v = value(argc, argv, &i);
			if (v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH)
				z_errx(1, "invalid value for %s", arg);
			copy_cstr(cfg->ksu_su_bin, CONFIG_MAX_PATH, v);
		} else if (is(arg, "--ksu-allow-shell")) {
			cfg->ksu_allow_shell = 1;
		} else if (is(arg, "--mount-scratch")) {
			const char *v = value(argc, argv, &i);
			if (v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH - 48)
				z_errx(1, "invalid value for %s", arg);
			copy_cstr(cfg->mount_scratch, CONFIG_MAX_PATH, v);
		} else if (is(arg, "--glue-dir")) {
			const char *v = value(argc, argv, &i);
			if (v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH - 32)
				z_errx(1, "invalid value for %s", arg);
			copy_cstr(cfg->glue_dir, CONFIG_MAX_PATH, v);
		} else if (is(arg, "--owner-db")) {
			opt->owner_db = value(argc, argv, &i);
		} else if (is(arg, "--owner-default-user")) {
			cfg->owner_default_user = 1;
		} else if (is(arg, "--enforce-dac")) {
			cfg->enforce_dac = 1;
			if (cfg->dac_min_uid == 0)
				cfg->dac_min_uid = 1;
		} else if (is(arg, "--enforce-dac-min-uid")) {
			const char *v = value(argc, argv, &i);
			unsigned long n = number(v, 0xfffffffful, "--enforce-dac-min-uid value");
			cfg->enforce_dac = 1;
			cfg->dac_min_uid = n > 0 ? (uint32_t)n : 1u;
		} else if (is(arg, "--selinux-default-context")) {
			const char *v = value(argc, argv, &i);
			if (!v[0] || z_strlen(v) >= sizeof(cfg->selinux_default_ctx))
				z_errx(1, "invalid value for %s", arg);
			copy_cstr(cfg->selinux_default_ctx, sizeof(cfg->selinux_default_ctx), v);
		} else if (is(arg, "--selinux-process-context")) {
			const char *v = value(argc, argv, &i);
			if (!v[0] || z_strlen(v) >= sizeof(cfg->selinux_proc_ctx))
				z_errx(1, "invalid value for %s", arg);
			copy_cstr(cfg->selinux_proc_ctx, sizeof(cfg->selinux_proc_ctx), v);
			cfg->emulate_selinux_permissive = 1;
		} else if (is(arg, "--emulate-selinux-permissive")) {
			cfg->emulate_selinux_permissive = 1;
		} else if (is(arg, "--selinux-context-rule")) {
			const char *v = value(argc, argv, &i);
			const char *eq = z_strchr(v, '=');
			if (!eq || eq == v || !eq[1])
				z_errx(1, "--selinux-context-rule needs PREFIX=CTX");
			if (cfg->selinux_rule_count >= CONFIG_MAX_SELINUX_RULES)
				z_errx(1, "too many --selinux-context-rule entries");
			size_t plen = (size_t)(eq - v);
			size_t clen = z_strlen(eq + 1);
			if (plen >= sizeof(cfg->selinux_rules[0].prefix) ||
			    clen >= sizeof(cfg->selinux_rules[0].ctx))
				z_errx(1, "invalid value for %s", arg);
			uint32_t idx = cfg->selinux_rule_count++;
			z_memcpy(cfg->selinux_rules[idx].prefix, v, plen);
			cfg->selinux_rules[idx].prefix[plen] = '\0';
			copy_cstr(cfg->selinux_rules[idx].ctx, sizeof(cfg->selinux_rules[idx].ctx), eq + 1);
		} else if (is(arg, "--proctab")) {
			opt->proctab = value(argc, argv, &i);
		} else if (is(arg, "--abstract-ns")) {
			const char *v = value(argc, argv, &i);
			if (!v[0] || z_strlen(v) >= sizeof(cfg->abstract_ns))
				z_errx(1, "invalid value for %s", arg);
			copy_cstr(cfg->abstract_ns, sizeof(cfg->abstract_ns), v);
		} else if (is(arg, "--vdev")) {
			const char *spec = value(argc, argv, &i);
			const char *c1 = z_strchr(spec, ':');
			if (!c1 || c1 == spec)
				z_errx(1, "--vdev needs GUEST:SOCK[:chr|binder|tun|compat32]");
			const char *c2 = z_strchr(c1 + 1, ':');
			size_t glen = (size_t)(c1 - spec);
			size_t slen = c2 ? (size_t)(c2 - (c1 + 1)) : z_strlen(c1 + 1);
			int32_t vtype = VDEV_TYPE_CHR;
			if (c2) {
				if (is(c2 + 1, "chr"))
					vtype = VDEV_TYPE_CHR;
				else if (is(c2 + 1, "binder"))
					vtype = VDEV_TYPE_BINDER;
				else if (is(c2 + 1, "tun"))
					vtype = VDEV_TYPE_TUN;
				else if (is(c2 + 1, "compat32"))
					vtype = VDEV_TYPE_COMPAT32;
				else
					z_errx(1, "invalid --vdev type %s (expect chr|binder|tun|compat32)", c2 + 1);
			}
			if (spec[0] != '/' || glen >= CONFIG_MAX_PATH || slen >= CONFIG_MAX_PATH)
				z_errx(1, "--vdev needs absolute GUEST path");
			if (vtype != VDEV_TYPE_COMPAT32 && (slen == 0 || c1[1] != '/'))
				z_errx(1, "--vdev needs absolute GUEST and SOCK paths");
			if (cfg->vdev_count >= CONFIG_MAX_VDEVS)
				z_errx(1, "too many --vdev entries");
			struct vdev_entry *ve = &cfg->vdevs[cfg->vdev_count++];
			z_memcpy(ve->guest, spec, glen);
			ve->guest[glen] = '\0';
			if (slen > 0)
				z_memcpy(ve->sock, c1 + 1, slen);
			ve->sock[slen] = '\0';
			ve->type = vtype;
		} else if (is(arg, "-w") || is(arg, "--workdir")) {
			const char *v = value(argc, argv, &i);
			if (v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH)
				z_errx(1, "--workdir needs an absolute guest path");
			opt->cwd = v;
		} else if (is(arg, "-u") || is(arg, "--user")) {
			uint32_t ids[2];
			const char *v = value(argc, argv, &i);
			int n = numbers(v, ':', ids, 2, 0);
			if (n < 1)
				z_errx(1, "--user needs UID[:GID]");
			for (int k = 0; k < 4; k++) {
				cfg->fake_ids[k] = ids[0];
				cfg->fake_ids[4 + k] = n > 1 ? ids[1] : 0;
			}
			cfg->fake_group_count = 1;
			cfg->fake_groups[0] = n > 1 ? ids[1] : 0;
		} else if (is(arg, "--cap-add")) {
			const char *v = value(argc, argv, &i);
			if (is(v, "ALL") || is(v, "all")) {
				cfg->extra_caps = ~0ull;
			} else {
				const char *p = v;
				if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
					p += 2;
				uint64_t mask = 0;
				if (!*p)
					z_errx(1, "--cap-add expects ALL or a hex capability mask");
				for (; *p; p++) {
					uint64_t d;
					if (*p >= '0' && *p <= '9') d = (uint64_t)(*p - '0');
					else if (*p >= 'a' && *p <= 'f') d = (uint64_t)(*p - 'a' + 10);
					else if (*p >= 'A' && *p <= 'F') d = (uint64_t)(*p - 'A' + 10);
					else z_errx(1, "--cap-add expects ALL or a hex capability mask");
					mask = (mask << 4) | d;
				}
				cfg->extra_caps |= mask;
			}
		} else if (is(arg, "-e") || is(arg, "--env")) {
			const char *kv = value(argc, argv, &i);
			if (!z_strchr(kv, '='))
				z_errx(1, "--env needs KEY=VALUE");
			if (opt->env_count >= LOADER_MAX_ENVS)
				z_errx(1, "too many env entries");
			opt->envs[opt->env_count++] = kv;
		} else if (is(arg, "--hostname")) {
			const char *v = value(argc, argv, &i);
			if (z_strlen(v) >= sizeof(cfg->hostname))
				z_errx(1, "invalid value for %s", arg);
			copy_cstr(cfg->hostname, sizeof(cfg->hostname), v);
		} else if (is(arg, "--kernel-release") || is(arg, "--kernel-sysname")) {
			char *field = arg[9] == 'r' ? cfg->kernel_release : cfg->kernel_sysname;
			const char *v = value(argc, argv, &i);
			if (z_strlen(v) >= sizeof(cfg->kernel_release))
				z_errx(1, "invalid value for %s", arg);
			copy_cstr(field, sizeof(cfg->kernel_release), v);
		} else if (is(arg, "--proc-cmdline")) {
			const char *v = value(argc, argv, &i);
			if (z_strlen(v) >= sizeof(cfg->proc_cmdline))
				z_errx(1, "invalid value for %s", arg);
			copy_cstr(cfg->proc_cmdline, sizeof(cfg->proc_cmdline), v);
		} else if (is(arg, "--net-addr")) {
			const char *v = value(argc, argv, &i);
			uint32_t ip = 0, part = 0;
			int dots = 0, digits = 0;
			for (const char *p = v; *p; p++) {
				if (*p >= '0' && *p <= '9' && digits < 3) {
					part = part * 10 + (uint32_t)(*p - '0');
					digits++;
				} else if (*p == '.' && digits && dots < 3) {
					ip = ip << 8 | part;
					part = 0;
					digits = 0;
					dots++;
				} else {
					z_errx(1, "--net-addr needs a dotted IPv4 address");
				}
				if (part > 255)
					z_errx(1, "--net-addr needs a dotted IPv4 address");
			}
			if (dots != 3 || !digits || ((ip << 8 | part) & 0xff800000u) != 0x7f800000u)
				z_errx(1, "--net-addr needs an address of 127.128.0.0/9");
			cfg->net_addr = ip << 8 | part;
		} else if (is(arg, "--net-peers")) {
			const char *v = value(argc, argv, &i);
			if (v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH)
				z_errx(1, "--net-peers needs an absolute host file");
			copy_cstr(cfg->net_peers, CONFIG_MAX_PATH, v);
		} else if (is(arg, "--net-sock")) {
			const char *v = value(argc, argv, &i);
			if (v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH)
				z_errx(1, "--net-sock needs an absolute host socket path");
			copy_cstr(cfg->net_sock, CONFIG_MAX_PATH, v);
		} else if (is(arg, "--pty-sock")) {
			const char *v = value(argc, argv, &i);
			if (v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH)
				z_errx(1, "--pty-sock needs an absolute host socket path");
			copy_cstr(cfg->pty_sock, CONFIG_MAX_PATH, v);
		} else if (is(arg, "--loopback-bind-port")) {
			const char *v = value(argc, argv, &i);
			unsigned long p = number(v, 65535ul, "--loopback-bind-port value");
			if (p == 0)
				z_errx(1, "--loopback-bind-port needs a port in 1..65535");
			cfg->loopback_bind_port = (uint16_t)p;
		} else if (is(arg, "--binfmt")) {
			add_binfmt(cfg, value(argc, argv, &i));
		} else if (is(arg, "--fault-log")) {
			const char *v = value(argc, argv, &i);
			if (v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH)
				z_errx(1, "--fault-log needs an absolute host path");
			copy_cstr(cfg->fault_log, CONFIG_MAX_PATH, v);
		} else if (is(arg, "--ro-file-map")) {
			const char *v = value(argc, argv, &i);
			if (v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH)
				z_errx(1, "--ro-file-map needs an absolute host path");
			copy_cstr(cfg->ro_file_map, CONFIG_MAX_PATH, v);
		} else if (is(arg, "--ro-exec-policy")) {
			const char *v = value(argc, argv, &i);
			if (is(v, "compat"))
				cfg->ro_exec_policy = 0;
			else if (is(v, "strict"))
				cfg->ro_exec_policy = 1;
			else if (is(v, "hybrid"))
				cfg->ro_exec_policy = 2;
			else
				z_errx(1, "invalid --ro-exec-policy %s (expect compat|strict|hybrid)", v);
		} else if (is(arg, "--exec-deny-log")) {
			const char *v = value(argc, argv, &i);
			if (v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH)
				z_errx(1, "--exec-deny-log needs an absolute host path");
			copy_cstr(cfg->exec_deny_log, CONFIG_MAX_PATH, v);
		} else if (is(arg, "--hybrid-bridge")) {
			const char *v = value(argc, argv, &i);
			if (v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH)
				z_errx(1, "--hybrid-bridge needs an absolute host path");
			copy_cstr(cfg->hybrid_bridge, CONFIG_MAX_PATH, v);
		} else if (is(arg, "--hybrid-rpc-sock")) {
			const char *v = value(argc, argv, &i);
			if (v[0] != '/' || z_strlen(v) >= CONFIG_MAX_PATH)
				z_errx(1, "--hybrid-rpc-sock needs an absolute host path");
			copy_cstr(cfg->hybrid_rpc_sock, CONFIG_MAX_PATH, v);
		} else if (is(arg, "--hybrid-arena-gb")) {
			cfg->hybrid_arena_gb = (uint32_t)number(value(argc, argv, &i), 4ul, "--hybrid-arena-gb");
		} else if (is(arg, "--hybrid-arena-min-uid")) {
			cfg->hybrid_arena_min_uid = (uint32_t)number(value(argc, argv, &i), 0xfffffffful, "--hybrid-arena-min-uid");
		} else if (is(arg, "--hybrid-arena-base")) {
			const char *v = value(argc, argv, &i);
			if (v[0] == '0' && (v[1] == 'x' || v[1] == 'X'))
				v += 2;
			if (!*v)
				z_errx(1, "invalid --hybrid-arena-base");
			uint64_t bv = 0;
			for (; *v; v++) {
				uint64_t d;
				if (*v >= '0' && *v <= '9') d = (uint64_t)(*v - '0');
				else if (*v >= 'a' && *v <= 'f') d = (uint64_t)(*v - 'a' + 10);
				else if (*v >= 'A' && *v <= 'F') d = (uint64_t)(*v - 'A' + 10);
				else z_errx(1, "invalid hex in --hybrid-arena-base");
				bv = (bv << 4) | d;
			}
			if ((bv & 0xffffffffull) != 0)
				z_errx(1, "--hybrid-arena-base must be 4 GiB aligned");
			cfg->hybrid_arena_base = bv;
		} else if (is(arg, "--log-level")) {
			cfg->log_level = (int32_t)number(value(argc, argv, &i), LOG_LEVEL_DEBUG, "log level");
		} else if (is(arg, "--payload")) {
			const char *v = value(argc, argv, &i);
			opt->payload = v;
			if (v[0] == '/' && z_strlen(v) < CONFIG_MAX_PATH)
				copy_cstr(cfg->payload_path, CONFIG_MAX_PATH, v);
		} else if (is(arg, "--dump-filter")) {
			opt->filter_dump = 1;
		} else {
			z_errx(1, "unknown option %s (use --help for usage)", arg);
		}
	}

	if (handoff_given)
		return;

	/* Finalize guard level and assemble mount access vector from --root-mode
	 * and per-bind :rw/:ro/:deny modes. */
	int has_ro = (root_mode == 'r');
	int has_deny = (root_mode == 'd');
	for (int k = 0; k < cfg->bind_count; k++) {
		if (bind_modes[k] == 'r')
			has_ro = 1;
		else if (bind_modes[k] == 'd')
			has_deny = 1;
	}
	if (has_ro || has_deny) {
		if (!guard_explicit) {
			cfg->guard = has_deny ? GUARD_READS : GUARD_PATHS;
		} else if (cfg->guard == GUARD_NONE) {
			z_errx(1, "read-only or denied mounts cannot be used with --guard none");
		} else if (cfg->guard == GUARD_TRACK) {
			z_errx(1, "read-only or denied mounts require --guard observe|paths|files|access");
		}
	}
	if (cfg->fd_capacity > 0 && cfg->guard == GUARD_NONE) {
		if (guard_explicit)
			z_errx(1, "--fd-capacity cannot be used with --guard none");
		cfg->guard = GUARD_TRACK;
	}
	if (cfg->guard >= GUARD_OBSERVE) {
		cfg->mount_access_observe[0] = root_mode;
		for (int k = 0; k < cfg->bind_count; k++)
			cfg->mount_access_observe[1 + k] = bind_modes[k];
		cfg->mount_access_observe[1 + cfg->bind_count] = '\0';
	}

	if (opt->emulate_mounts && opt->mount_table)
		z_errx(1, "--emulate-mounts and --mount-table are mutually exclusive");
	if (cfg->mount_scratch[0] && !opt->emulate_mounts && !opt->mount_table)
		z_errx(1, "--mount-scratch requires --emulate-mounts or --mount-table");
	if (cfg->lower_count && !cfg->root[0])
		z_errx(1, "--lower requires --root (the writable upper layer)");
	if (cfg->device_mask && !opt->isolate && !opt->filter_dump)
		z_errx(1, "--allow-device requires --isolate");
	if (cfg->revalidate_file_fds && cfg->guard < GUARD_FILES)
		z_errx(1, "--revalidate-fds requires --guard files or access");
	if (cfg->allow_local_output && cfg->guard < GUARD_FILES)
		z_errx(1, "--allow-local-io requires --guard files or access");
	if (cfg->allow_pipe_output && cfg->guard < GUARD_FILES)
		z_errx(1, "--allow-pipes requires --guard files or access");
	if (cfg->allow_stdio_output && cfg->guard < GUARD_FILES)
		z_errx(1, "--allow-stdio requires --guard files or access");
	if (cfg->allow_stream_input && cfg->guard != GUARD_READS)
		z_errx(1, "--allow-streams requires --guard access");
	if (cfg->passed_count && cfg->guard < GUARD_FILES)
		z_errx(1, "--pass-fd requires --guard files or access");
}
