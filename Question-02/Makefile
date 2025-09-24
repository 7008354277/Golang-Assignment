CLANG ?= clang
LLVM_STRIP ?= llvm-strip
BPFTOOL ?= bpftool

ARCH := $(shell uname -m | sed 's/x86_64/x86/')
CFLAGS := -g -O2 -Wall

.PHONY: all clean

all: process_port_filter.o loader_process testprocess

process_port_filter.o: process_port_filter.c
	$(CLANG) -target bpf -D__TARGET_ARCH_$(ARCH) $(CFLAGS) \
	-c $< -o $@
	$(LLVM_STRIP) -g $@

loader_process: loader_process.c
	$(CC) $(CFLAGS) -o $@ $< -lbpf

testprocess: test_process.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f process_port_filter.o loader_process testprocess