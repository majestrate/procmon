//go:build linux && (amd64 || arm64 || riscv64)

// Package arch names the machine this process was built for.
// Go and Debian call the 64-bit Arm machine arm64. The kernel calls it aarch64.
package arch

import (
	"fmt"
	"runtime"
)

// Info is the architecture of this process.
// Machine is the kernel name, x86_64, aarch64, or riscv64.
// GoArch is the Go name of that same machine, amd64, arm64, or riscv64.
type Info struct {
	Machine string `json:"machine"`
	GoArch  string `json:"goarch"`
}

// Current returns the architecture of this process.
// Syscall numbers collected and served by this process use that ABI.
func Current() (Info, error) {
	return forArch(runtime.GOARCH)
}

func forArch(goarch string) (Info, error) {
	switch goarch {
	case "amd64":
		return Info{Machine: "x86_64", GoArch: "amd64"}, nil
	case "arm64":
		return Info{Machine: "aarch64", GoArch: "arm64"}, nil
	case "riscv64":
		return Info{Machine: "riscv64", GoArch: "riscv64"}, nil
	default:
		return Info{}, fmt.Errorf("unsupported architecture %s", goarch)
	}
}
