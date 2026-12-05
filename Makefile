# SPDX-License-Identifier: MIT
CLANG   ?= clang
BPFTOOL ?= bpftool
CC      ?= gcc
PREFIX  ?= /usr/local

OUT      := build
BIN      := $(OUT)/ebpf-syscall-tracer
ARCH     := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/;s/ppc64le/powerpc/;s/riscv64/riscv/;s/s390x/s390/')
MULTIARCH := $(shell $(CC) -print-multiarch 2>/dev/null)

BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -Wall -Isrc \
              $(if $(MULTIARCH),-I/usr/include/$(MULTIARCH))
CFLAGS     ?= -O2 -g
CFLAGS     += -Wall -Wextra -Wno-unused-parameter -D_GNU_SOURCE -Isrc -I$(OUT)
LDLIBS     := -lbpf -lelf -lz -lm

SRCS := src/main.c src/cgroup.c src/anomaly.c src/flame.c src/util.c
OBJS := $(patsubst src/%.c,$(OUT)/%.o,$(SRCS))

.PHONY: all clean install uninstall test test-unit test-smoke check-deps

all: $(BIN)

$(OUT):
	@mkdir -p $@

$(OUT)/tracer.bpf.o: src/tracer.bpf.c src/tracer.h | $(OUT)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(OUT)/tracer.skel.h: $(OUT)/tracer.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

$(OUT)/%.o: src/%.c $(OUT)/tracer.skel.h $(wildcard src/*.h) | $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) $^ $(LDLIBS) -o $@

$(OUT)/unit: tests/unit.c src/anomaly.c src/flame.c src/cgroup.c src/util.c | $(OUT)
	$(CC) $(CFLAGS) $^ -lm -o $@

test-unit: $(OUT)/unit
	$(OUT)/unit

test-smoke: $(BIN)
	$(if $(filter 0,$(shell id -u)),,sudo )tests/smoke.sh $(BIN)

test: test-unit

check-deps:
	@command -v $(CLANG)   >/dev/null || { echo "missing: clang"; exit 1; }
	@command -v $(BPFTOOL) >/dev/null || { echo "missing: bpftool"; exit 1; }
	@echo '#include <bpf/libbpf.h>' | $(CC) -E - >/dev/null 2>&1 || { echo "missing: libbpf-dev"; exit 1; }
	@echo '#include <libelf.h>' | $(CC) -E - >/dev/null 2>&1 || { echo "missing: libelf-dev"; exit 1; }
	@echo "all build dependencies present"

install: $(BIN)
	install -D -m 0755 $(BIN) $(DESTDIR)$(PREFIX)/bin/ebpf-syscall-tracer

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/ebpf-syscall-tracer

clean:
	rm -rf $(OUT)
