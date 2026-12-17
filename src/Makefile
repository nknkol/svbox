# AArch64 svbox loader with the embedded payload. Built by tools/build.py.
OBJ_DIR ?= $(CURDIR)/../build/obj
STRIP ?= llvm-strip
TARGET := $(OBJ_DIR)/svbox

CPPFLAGS += -I$(CURDIR)/include -I$(CURDIR)/loader -I$(CURDIR)/payload/include \
	-I$(CURDIR)/payload/arch/aarch64 -DELFCLASS=ELFCLASS64
CFLAGS += -pipe -Wall -Wextra -Os -fno-ident -fno-stack-protector -U_FORTIFY_SOURCE \
	-fvisibility=hidden -fno-asynchronous-unwind-tables -fno-unwind-tables
LDFLAGS += -nostartfiles -nodefaultlibs -nostdlib -s

PAYLOAD_BIN := $(OBJ_DIR)/payload/payload.bin
PAYLOAD_OBJ := $(OBJ_DIR)/payload/payload_embed.o

SRCS := $(wildcard loader/*.c) $(wildcard utils/*.c) arch/aarch64/arch.c \
	payload/arch/aarch64/stub.c
ASRCS := $(wildcard arch/aarch64/*.S)
OBJS := $(addprefix $(OBJ_DIR)/, $(SRCS:.c=.o) $(ASRCS:.S=.o)) $(PAYLOAD_OBJ)

.PHONY: all clean $(PAYLOAD_BIN)
all: $(TARGET)

$(TARGET): $(OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^

$(OBJ_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(OBJ_DIR)/%.o: %.S
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(PAYLOAD_BIN):
	$(MAKE) -C payload CC="$(CC)" LD="$(LD)" STRIP="$(STRIP)" OBJ_DIR="$(OBJ_DIR)/payload"

$(PAYLOAD_OBJ): $(PAYLOAD_BIN)
	(cd "$(OBJ_DIR)" && $(OBJCOPY) -I binary -O elf64-littleaarch64 -B aarch64 payload/payload.bin payload/payload_embed.o)

clean:
	rm -rf $(OBJ_DIR)
