//go:build linux && (amd64 || arm64 || riscv64)

// Package syscalls names Linux syscall numbers for the host ABI.
// amd64 uses the x86-64 table. arm64 uses the aarch64 table.
// riscv64 uses the riscv64 table.
package syscalls

import "strconv"

// Entry is one syscall number the host ABI assigns a name.
type Entry struct {
	Nr   uint32
	Name string
}

// Name returns the host ABI name for nr.
// Numbers the ABI does not assign are reported as syscall_<nr>.
func Name(nr uint32) string {
	if int(nr) < len(names) && names[nr] != "" {
		return names[nr]
	}
	return "syscall_" + strconv.FormatUint(uint64(nr), 10)
}

// Table returns the assigned host-ABI syscall numbers in ascending order.
// Numbers the ABI never assigned are omitted.
func Table() []Entry {
	out := make([]Entry, 0, len(names))
	for nr, name := range names {
		if name == "" {
			continue
		}
		out = append(out, Entry{Nr: uint32(nr), Name: name})
	}
	return out
}
