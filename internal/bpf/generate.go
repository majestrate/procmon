//go:build linux && amd64

package bpf

// Regenerate the embedded x86-64 object after editing monitor.c.
// Debian Trixie build dependencies: clang, llvm, libbpf-dev, linux-libc-dev.
// linux-libc-dev stores asm/ in the multiarch directory. The BPF target
// does not search that directory, so it is listed before /usr/include.
//
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.21.0 -target amd64 -tags linux,amd64 monitor monitor.c -- -O2 -g -Wall -D__TARGET_ARCH_x86 -mcpu=v3 -I/usr/include/x86_64-linux-gnu -I/usr/include
