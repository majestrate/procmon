//go:build linux && amd64

// Package syscalls names x86-64 Linux syscall numbers.
package syscalls

import "strconv"

// Name returns the x86-64 ABI name for nr.
// Numbers the ABI does not assign are reported as syscall_<nr>.
func Name(nr uint32) string {
	if int(nr) < len(names) && names[nr] != "" {
		return names[nr]
	}
	return "syscall_" + strconv.FormatUint(uint64(nr), 10)
}
