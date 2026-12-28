//go:build linux && (amd64 || arm64 || riscv64)

package bpf

// Regenerate the embedded BPF object after editing monitor.bpf.c.
// Debian Trixie build dependencies: clang, llvm, libbpf-dev, linux-libc-dev.
// The BPF target does not search Debian's multiarch asm/ directory, so
// internal/bpf/include/asm/ forwards types.h, bitsperlong.h, and
// posix_types.h directly to <asm-generic/...>, keeping generation
// architecture-independent.
// monitor.bpf.c uses tracepoints and CO-RE without pt_regs, so a single
// little-endian BPF object (monitor_bpfel.o) is shared by amd64, arm64, and
// riscv64.
//
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.22.0 -target bpfel -tags linux monitor monitor.bpf.c -- -O2 -g -Wall -mcpu=v3 -I./include -I/usr/include
