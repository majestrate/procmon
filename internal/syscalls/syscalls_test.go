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

func TestTable(t *testing.T) {
	table := Table()
	if len(table) == 0 || table[0].Nr != 0 || table[0].Name != "read" {
		t.Fatalf("table start = %+v", table[:1])
	}
	var prev uint32
	seen := map[uint32]string{}
	for i, e := range table {
		if e.Name == "" {
			t.Fatalf("empty name at %d", i)
		}
		if i > 0 && e.Nr <= prev {
			t.Fatalf("nr %d not after %d", e.Nr, prev)
		}
		prev = e.Nr
		seen[e.Nr] = e.Name
		if e.Name != Name(e.Nr) {
			t.Fatalf("Table nr %d name %q, Name() = %q", e.Nr, e.Name, Name(e.Nr))
		}
	}
	if seen[39] != "getpid" {
		t.Fatalf("getpid = %q", seen[39])
	}
	if _, ok := seen[337]; ok {
		t.Fatal("unassigned number 337 is in the table")
	}
	last := table[len(table)-1]
	if last.Nr != 469 || last.Name != "file_setattr" {
		t.Fatalf("table end = %+v", last)
	}
}
