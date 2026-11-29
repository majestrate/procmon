//go:build linux && (amd64 || arm64)

package bpf

// Regenerate the embedded BPF objects after editing monitor.c.
// Debian Trixie build dependencies: clang, llvm, libbpf-dev, linux-libc-dev.
// linux-libc-dev stores asm/ in the multiarch directory. The BPF target
// does not search that directory, so both multiarch directories are listed
// before /usr/include. The one this machine does not have is unused.
// bpf2go defines __TARGET_ARCH_x86 or __TARGET_ARCH_arm64 from -target.
// Go calls the aarch64 machine arm64.
//
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.21.0 -target amd64 -tags linux,amd64 monitor monitor.c -- -O2 -g -Wall -mcpu=v3 -I/usr/include/x86_64-linux-gnu -I/usr/include/aarch64-linux-gnu -I/usr/include
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.21.0 -target arm64 -tags linux,arm64 monitor monitor.c -- -O2 -g -Wall -mcpu=v3 -I/usr/include/x86_64-linux-gnu -I/usr/include/aarch64-linux-gnu -I/usr/include
