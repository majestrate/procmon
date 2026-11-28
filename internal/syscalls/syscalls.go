//go:build linux && amd64

// Package syscalls names x86-64 Linux syscall numbers.
package syscalls

import "strconv"

// Entry is one syscall number the x86-64 ABI assigns a name.
type Entry struct {
	Nr   uint32
	Name string
}

// Name returns the x86-64 ABI name for nr.
// Numbers the ABI does not assign are reported as syscall_<nr>.
func Name(nr uint32) string {
	if int(nr) < len(names) && names[nr] != "" {
		return names[nr]
	}
	return "syscall_" + strconv.FormatUint(uint64(nr), 10)
}

// Table returns the assigned x86-64 syscall numbers in ascending order.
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
