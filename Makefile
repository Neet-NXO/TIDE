# The algorithm is Rust (tide.rs), the interface to the kernel is C (glue.c).
# The kernel does not need CONFIG_RUST, and rustc need not match the compiler of
# the kernel: tide.rs uses nothing from the kernel. But it does need the core
# library for bare metal, once:  rustup target add x86_64-unknown-none

# Called by the build system of the kernel? Not KERNELRELEASE, DKMS sets that too.
ifneq ($(KBUILD_EXTMOD),)

obj-m := tcp_tide.o
tcp_tide-y := glue.o paths.o tide.o
tcp_tide-$(CONFIG_NETFILTER) += copies.o

tide-target-$(CONFIG_X86_64)	:= x86_64-unknown-none
tide-target-$(CONFIG_ARM64)	:= aarch64-unknown-none-softfloat
TIDE_RUSTC ?= rustc
tide-rustc-minor := $(shell $(TIDE_RUSTC) --version | sed -n 's/^rustc 1\.\([0-9]*\).*/\1/p')
# "make clean" comes here as well, but without the configuration of the kernel.
ifneq ($(CONFIG_MODULES),)
ifeq ($(tide-target-y),)
$(error tcp_tide supports x86-64 and arm64 only)
endif
ifeq ($(tide-rustc-minor),)
$(error rustc not found, see README.md; or pass TIDE_RUSTC=/path/to/rustc)
endif
endif

# Position independent, so that it may be loaded anywhere. No jump tables: an
# indirect jump would need a retpoline. The -Z flags are the ones the kernel uses
# for its own Rust code; like there, RUSTC_BOOTSTRAP makes a stable rustc take them.
tide-rustflags-y := --edition 2021 --crate-type lib --crate-name tide \
	--target $(tide-target-y) -C opt-level=2 -C codegen-units=1 \
	-C panic=abort -C relocation-model=pic -C overflow-checks=off \
	$(if $(shell test $(tide-rustc-minor) -ge 93 && echo y),-C jump-tables=n,-Z no-jump-tables)
tide-rustflags-$(CONFIG_FRAME_POINTER)		+= -C force-frame-pointers=y
tide-rustflags-$(CONFIG_SHADOW_CALL_STACK)	+= -Z fixed-x18
tide-rustflags-$(CONFIG_X86_KERNEL_IBT)		+= -Z cf-protection=branch
ifneq ($(CONFIG_MITIGATION_RETHUNK)$(CONFIG_RETHUNK),)
tide-rustflags-y += -Z function-return=thunk-extern
endif

# Since 5.17 cmd_objtool is a command to append, before it was a rule of its own.
tide-objtool = $(if $(filter ;,$(firstword $(cmd_objtool))),$(cmd_objtool))

quiet_cmd_tide_rs = RUSTC [M] $@
      cmd_tide_rs = RUSTC_BOOTSTRAP=1 $(TIDE_RUSTC) $(tide-rustflags-y) \
	--emit=obj=$@ $< $(tide-objtool)

targets += tide.o
$(obj)/tide.o: $(src)/tide.rs FORCE
	$(call if_changed,tide_rs)

else

KDIR ?= /lib/modules/$(shell uname -r)/build
# install.sh has a compiler of its own. DKMS runs without the PATH of a login shell.
export TIDE_RUSTC ?= $(or $(wildcard /opt/tcp-tide/rust/bin/rustc),$(shell command -v rustc),$(wildcard $(HOME)/.cargo/bin/rustc),$(wildcard /root/.cargo/bin/rustc),rustc)

# Some distributions build a kernel with another gcc than their default one, which
# may not know all of its options.
kernel-cc := $(shell sed -n 's/^CONFIG_CC_VERSION_TEXT="\{0,1\}\([^" ]*\) .*/\1/p' $(KDIR)/include/config/auto.conf 2>/dev/null)
cc-arg = $(if $(filter default,$(origin CC)),$(if $(shell command -v $(or $(kernel-cc),none)),CC=$(kernel-cc)))

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) $(cc-arg) modules

install:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules_install
	depmod -a

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

# Unit tests of the algorithm, no kernel needed.
test:
	$(TIDE_RUSTC) --edition 2021 --test -o test/unit tide.rs
	test/unit

.PHONY: all install clean test

endif
