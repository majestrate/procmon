//go:build linux && amd64

package syscalls

import "testing"

func TestName(t *testing.T) {
	if got := Name(0); got != "read" {
		t.Fatalf("Name(0) = %q", got)
	}
	if got := Name(39); got != "getpid" {
		t.Fatalf("Name(39) = %q", got)
	}
	if got := Name(60); got != "exit" {
		t.Fatalf("Name(60) = %q", got)
	}
	// 337 is inside the x86-64 gap that the ABI never assigned.
	if got := Name(337); got != "syscall_337" {
		t.Fatalf("Name(337) = %q", got)
	}
	if got := Name(100000); got != "syscall_100000" {
		t.Fatalf("Name(100000) = %q", got)
	}
}
