//go:build linux && amd64

package store

import (
	"context"
	"testing"
	"time"
)

func TestReadOnlySumsAndFilters(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	w, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_700_000_000, 0).UTC()
	first := []Sample{
		{Container: "web", CgroupID: 7, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 10, Errors: 1, TotalNs: 100},
		{Container: "db", CgroupID: 8, Comm: "postgres", SyscallNr: 1, SyscallName: "write", Calls: 3, Errors: 0, TotalNs: 40},
	}
	if err := w.Write(base, base, first, FlushMeta{ContainerCount: 2, Dropped: 1, Walks: 4}); err != nil {
		t.Fatal(err)
	}
	later := base.Add(time.Minute)
	second := []Sample{
		{Container: "web", CgroupID: 7, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 5, Errors: 2, TotalNs: 50},
	}
	if err := w.Write(base.Add(time.Second), later, second, FlushMeta{ContainerCount: 1}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	r, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	ctx := context.Background()
	stats, err := r.SyscallStats(ctx, StatsFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 2 {
		t.Fatalf("stats = %+v, want web/read and db/write", stats)
	}
	if stats[0].Container != "web" || stats[0].Calls != 15 || stats[0].Errors != 3 || stats[0].TotalNs != 150 {
		t.Fatalf("summed read = %+v", stats[0])
	}

	filtered, err := r.SyscallStats(ctx, StatsFilter{
		Container:   "web",
		SyscallName: "read",
		Since:       base.Add(30 * time.Second),
		Limit:       10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 1 || filtered[0].Calls != 5 {
		t.Fatalf("filtered = %+v, want only the later web/read window", filtered)
	}

	flushes, err := r.Flushes(ctx, base.Add(30*time.Second), time.Time{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(flushes) != 1 || flushes[0].Calls != 5 || flushes[0].Dropped != 0 || !flushes[0].WindowEnd.Equal(later) {
		t.Fatalf("flushes = %+v", flushes)
	}
}
