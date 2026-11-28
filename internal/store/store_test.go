//go:build linux && amd64

package store

import (
	"flag"
	"testing"
	"time"
)

func TestWriteAndRetain(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	s, err := Open(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	base := time.Unix(1_700_000_000, 0).UTC()
	old := []Sample{{
		Container: "web", CgroupID: 42, Comm: "nginx",
		SyscallNr: 0, SyscallName: "read", Calls: 10, Errors: 1, TotalNs: 100,
	}}
	if err := s.Write(base, base, old, FlushMeta{ContainerCount: 1}); err != nil {
		t.Fatal(err)
	}

	later := base.Add(2 * time.Hour)
	cur := []Sample{{
		Container: "web", CgroupID: 42, Comm: "nginx",
		SyscallNr: 1, SyscallName: "write", Calls: 4, Errors: 0, TotalNs: 50,
	}}
	if err := s.Write(base.Add(time.Hour), later, cur, FlushMeta{ContainerCount: 1, Dropped: 3, Walks: 8}); err != nil {
		t.Fatal(err)
	}

	rows, err := s.db.Query(`SELECT syscall_name, calls FROM syscall_stats ORDER BY syscall_nr`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var name string
		var calls int64
		if err := rows.Scan(&name, &calls); err != nil {
			t.Fatal(err)
		}
		got = append(got, name)
		if name == "write" && calls != 4 {
			t.Fatalf("write calls = %d", calls)
		}
	}
	if len(got) != 1 || got[0] != "write" {
		t.Fatalf("rows = %v, want only the write sample (read is past retention)", got)
	}

	var dropped, walks, nrows int64
	if err := s.db.QueryRow(`SELECT dropped, walks, row_count FROM collector_flushes ORDER BY window_end DESC LIMIT 1`).Scan(&dropped, &walks, &nrows); err != nil {
		t.Fatal(err)
	}
	if dropped != 3 || walks != 8 || nrows != 1 {
		t.Fatalf("flush meta dropped=%d walks=%d rows=%d", dropped, walks, nrows)
	}

	var flushes int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM collector_flushes`).Scan(&flushes); err != nil {
		t.Fatal(err)
	}
	if flushes != 1 {
		t.Fatalf("flushes = %d, want the expired heartbeat removed", flushes)
	}
}

func TestRetainZeroKeepsEveryRow(t *testing.T) {
	fs := flag.NewFlagSet("procmon", flag.ContinueOnError)
	retain := fs.Duration("retain", 7*24*time.Hour, "delete samples older than this; 0 keeps every row")
	if err := fs.Parse([]string{"-retain", "0"}); err != nil {
		t.Fatal(err)
	}
	if *retain != 0 {
		t.Fatalf("-retain 0 = %v, want 0", *retain)
	}

	path := t.TempDir() + "/metrics.db"
	s, err := Open(path, *retain)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	base := time.Unix(1_700_000_000, 0).UTC()
	old := []Sample{{
		Container: "web", CgroupID: 42, Comm: "nginx",
		SyscallNr: 0, SyscallName: "read", Calls: 10, Errors: 1, TotalNs: 100,
	}}
	if err := s.Write(base, base, old, FlushMeta{ContainerCount: 1}); err != nil {
		t.Fatal(err)
	}

	later := base.Add(1000 * time.Hour)
	cur := []Sample{{
		Container: "web", CgroupID: 42, Comm: "nginx",
		SyscallNr: 1, SyscallName: "write", Calls: 4, Errors: 0, TotalNs: 50,
	}}
	if err := s.Write(base.Add(time.Hour), later, cur, FlushMeta{ContainerCount: 1}); err != nil {
		t.Fatal(err)
	}

	rows, err := s.db.Query(`SELECT syscall_name, calls FROM syscall_stats ORDER BY syscall_nr`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]int64{}
	for rows.Next() {
		var name string
		var calls int64
		if err := rows.Scan(&name, &calls); err != nil {
			t.Fatal(err)
		}
		got[name] = calls
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if got["read"] != 10 || got["write"] != 4 || len(got) != 2 {
		t.Fatalf("rows = %v, want read=10 and write=4 kept", got)
	}

	var flushes int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM collector_flushes`).Scan(&flushes); err != nil {
		t.Fatal(err)
	}
	if flushes != 2 {
		t.Fatalf("flushes = %d, want both windows kept", flushes)
	}
}
