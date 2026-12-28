//go:build linux && riscv64

package syscalls

import "testing"

func TestName(t *testing.T) {
	if got := Name(63); got != "read" {
		t.Fatalf("Name(63) = %q", got)
	}
	if got := Name(172); got != "getpid" {
		t.Fatalf("Name(172) = %q", got)
	}
	if got := Name(93); got != "exit" {
		t.Fatalf("Name(93) = %q", got)
	}
	if got := Name(258); got != "riscv_hwprobe" {
		t.Fatalf("Name(258) = %q", got)
	}
	if got := Name(259); got != "riscv_flush_icache" {
		t.Fatalf("Name(259) = %q", got)
	}
	// 38 (renameat) and 295 are unassigned on riscv64.
	if got := Name(38); got != "syscall_38" {
		t.Fatalf("Name(38) = %q", got)
	}
	if got := Name(295); got != "syscall_295" {
		t.Fatalf("Name(295) = %q", got)
	}
	if got := Name(100000); got != "syscall_100000" {
		t.Fatalf("Name(100000) = %q", got)
	}
}

func TestTable(t *testing.T) {
	table := Table()
	if len(table) == 0 || table[0].Nr != 0 || table[0].Name != "io_setup" {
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
	if seen[172] != "getpid" {
		t.Fatalf("getpid = %q", seen[172])
	}
	if seen[258] != "riscv_hwprobe" || seen[259] != "riscv_flush_icache" {
		t.Fatalf("riscv syscalls = %q, %q", seen[258], seen[259])
	}
	if _, ok := seen[38]; ok {
		t.Fatal("unassigned number 38 is in the table")
	}
	if _, ok := seen[295]; ok {
		t.Fatal("unassigned number 295 is in the table")
	}
	last := table[len(table)-1]
	if last.Nr != 469 || last.Name != "file_setattr" {
		t.Fatalf("table end = %+v", last)
	}
}
