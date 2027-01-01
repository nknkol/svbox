# Payload: position-independent, no libc; every intercepted syscall runs
# here. Includes both fast-path and guarded FD runtime (selected at runtime).
OBJ_DIR ?= ../../build/obj/payload
STRIP ?= llvm-strip
TARGET := $(OBJ_DIR)/payload.bin
DEBUG_TARGET := $(OBJ_DIR)/payload.debug
ARCH_DIR := arch/aarch64
PATH_SRC := ../path

SRC := $(addprefix logic/, config.c prof.c dispatch.c async_io.c bpf_emu.c integrity.c platform.c libc_shim.c broker_client.c hook_runtime.c fake_ids.c \
	container_state.c union_view.c lazy_layer.c net_view.c net_stack.c \
	vdev_core.c vdev_binder.c vdev_compat32.c vpty.c sysv_ipc.c \
	clone_notify.c vfs_cache.c vfs_glue.c vfs_walk.c vfs_ops.c vfs_bridge.c \
	ro_file_map.c hybrid_exec.c lazy_exec.c ns_domain.c seccomp_emu.c ksu.c \
	vfs_mounts.c vfs_procfs.c proctab.c vfd_table.c proc_maps.c vfs_exec.c vfs_auxv.c \
	vm_write_guard.c fs_policy.c fd_runtime.c fd_snapshot.c \
	fd_handoff.c fd_receive.c fd_table.c fd_clone.c fd_registry.c fd_guard.c \
	fd_close_queue.c fd_close_exec.c) \
	$(addprefix $(ARCH_DIR)/, entry.S raw_syscall.S syscall_disp.c mini_libc.c \
	reentry_guard.c payload_stack.c stub.c clone_entry.S)
OBJ := $(addprefix $(OBJ_DIR)/, $(patsubst %.S,%.o,$(SRC:.c=.o))) \
	$(addprefix $(OBJ_DIR)/path-build/, path_helpers.o canon_core.o resolve_core.o binding_core.o)

CPPFLAGS += -I. -Iinclude -I$(ARCH_DIR) -I.. -D_GNU_SOURCE
# Optimized: this code runs on every intercepted syscall. No strict aliasing:
# guest buffers and kernel records are reinterpreted in several places.
# x28 is never used: a signal can arrive while a thread is in the payload,
# and the guest's handler runs with the registers of that moment; Go's
# handler takes its g from x28 (arm64), as all its code does.
# -fvisibility=hidden keeps internal functions out of .dynsym/.hash.
CFLAGS := -Wall -O2 -g -fno-strict-aliasing -fPIC -fvisibility=hidden \
	-nostdlib -fno-stack-protector -fno-builtin -ffixed-x28

all: $(TARGET)

$(DEBUG_TARGET): $(OBJ)
	@mkdir -p $(dir $@)
	$(LD) -shared --no-undefined -Bsymbolic -e _start -o $@ $(OBJ)

$(TARGET): $(DEBUG_TARGET)
	$(STRIP) --strip-all -o $@ $<

$(OBJ_DIR)/path-build/%.o: $(PATH_SRC)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DNDEBUG -Djoin_paths=sv_path_join -MMD -MP -c $< -o $@
-include $(OBJ_DIR)/path-build/*.d

$(OBJ_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@
$(OBJ_DIR)/%.o: %.S
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

# Called by entry.S before it saves the guest's SIMD registers.
$(OBJ_DIR)/$(ARCH_DIR)/reentry_guard.o $(OBJ_DIR)/$(ARCH_DIR)/payload_stack.o $(OBJ_DIR)/logic/fake_ids.o: CFLAGS += -mgeneral-regs-only

$(OBJ_DIR)/$(ARCH_DIR)/entry.o: $(ARCH_DIR)/syscall_nums.h $(ARCH_DIR)/slow_syscalls.inc \
	$(ARCH_DIR)/fd_runtime_syscalls.inc $(ARCH_DIR)/fd_unsupported_syscalls.inc
$(OBJ_DIR)/logic/fd_runtime.o: $(ARCH_DIR)/fd_unsupported_syscalls.inc

clean:
	rm -rf $(OBJ_DIR)
