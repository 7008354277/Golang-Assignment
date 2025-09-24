CLANG ?= clang
LLVM_STRIP ?= llvm-strip
BPFTOOL ?= bpftool

ARCH := $(shell uname -m | sed 's/x86_64/x86/')
CFLAGS := -g -O2 -Wall

.PHONY: all clean

all: drop_tcp.o loader

drop_tcp.o: drop_tcp.c
	$(CLANG) -target bpf -D__TARGET_ARCH_$(ARCH) $(CFLAGS) \
	-c $< -o $@
	$(LLVM_STRIP) -g $@

loader: loader.c
	$(CC) $(CFLAGS) -o $@ $< -lbpf

clean:
	rm -f drop_tcp.o loader