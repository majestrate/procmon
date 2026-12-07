//go:build linux && (amd64 || arm64)

package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync"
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

func TestReadOnlyKeepsPidsSeparate(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	w, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_700_000_000, 0).UTC()
	samples := []Sample{
		{Container: "web", CgroupID: 7, Pid: 10, Tid: 10, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 4},
		{Container: "web", CgroupID: 7, Pid: 10, Tid: 20, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 6},
		{Container: "web", CgroupID: 7, Pid: 11, Tid: 11, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 3},
		{Container: "web", CgroupID: 7, Pid: 10, Tid: 10, Comm: "nginx", SyscallNr: 1, SyscallName: "write", Calls: 1},
	}
	if err := w.Write(base, base, samples, FlushMeta{}); err != nil {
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

	stats, err := r.SyscallStats(context.Background(), StatsFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 4 {
		t.Fatalf("stats = %+v, want one row per thread and syscall", stats)
	}
	if stats[0].Pid == nil || stats[0].Tid == nil || *stats[0].Pid != 10 || *stats[0].Tid != 20 || stats[0].Calls != 6 {
		t.Fatalf("first = %+v, want pid 10 tid 20 read", stats[0])
	}

	pid := uint32(10)
	tid := uint32(10)
	filtered, err := r.SyscallStats(context.Background(), StatsFilter{Pid: &pid, Tid: &tid, Comm: "nginx", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 2 || filtered[0].SyscallName != "read" || filtered[0].Calls != 4 || filtered[1].SyscallName != "write" {
		t.Fatalf("filtered = %+v, want tid 10 read and write", filtered)
	}
}

func TestReadOnlyFiltersZeroIDs(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	w, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(0, 0).UTC()
	if err := w.Write(base, base, []Sample{{
		Container: "web", CgroupID: 1, Pid: 0, Tid: 0, Comm: "swapper",
		SyscallNr: 0, SyscallName: "read", Calls: 2,
	}}, FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	later := base.Add(time.Hour)
	if err := w.Write(base, later, []Sample{{
		Container: "web", CgroupID: 1, Pid: 1, Tid: 1, Comm: "init",
		SyscallNr: 0, SyscallName: "read", Calls: 9,
	}}, FlushMeta{}); err != nil {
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
	zero := uint32(0)
	stats, err := r.SyscallStats(context.Background(), StatsFilter{Pid: &zero, Tid: &zero, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 1 || stats[0].Calls != 2 || stats[0].Pid == nil || *stats[0].Pid != 0 || stats[0].Tid == nil || *stats[0].Tid != 0 {
		t.Fatalf("zero ids = %+v", stats)
	}
	sinceEpoch, err := r.SyscallStats(context.Background(), StatsFilter{Since: base, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(sinceEpoch) != 2 {
		t.Fatalf("since unix epoch = %+v, want both windows", sinceEpoch)
	}
	onlyLater, err := r.Flushes(context.Background(), later, time.Time{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyLater) != 1 || !onlyLater[0].WindowEnd.Equal(later) {
		t.Fatalf("flushes since later = %+v", onlyLater)
	}
}

func TestWindowRangeUsesIndex(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	w, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_700_000_000, 0).UTC()
	t1 := t0.Add(time.Minute)
	t2 := t0.Add(2 * time.Minute)
	for _, end := range []time.Time{t0, t1, t2} {
		sample := []Sample{{
			Container: "web", CgroupID: 1, Pid: 1, Tid: 1, Comm: "nginx",
			SyscallNr: 0, SyscallName: "read", Calls: 1,
		}}
		if err := w.Write(end.Add(-time.Second), end, sample, FlushMeta{}); err != nil {
			t.Fatal(err)
		}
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

	newest, err := r.Flushes(ctx, time.Time{}, time.Time{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(newest) != 1 || !newest[0].WindowEnd.Equal(t2) {
		t.Fatalf("newest flush = %+v", newest)
	}
	until, err := r.Flushes(ctx, time.Time{}, t2, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(until) != 2 || !until[0].WindowEnd.Equal(t1) || !until[1].WindowEnd.Equal(t0) {
		t.Fatalf("flushes until t2 = %+v", until)
	}
	empty, err := r.Flushes(ctx, t1, t1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Fatalf("empty flush range = %+v", empty)
	}

	stats, err := r.SyscallStats(ctx, StatsFilter{Until: t1, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 1 || stats[0].Calls != 1 {
		t.Fatalf("stats until t1 = %+v", stats)
	}
	none, err := r.SyscallStats(ctx, StatsFilter{Since: t2, Until: t2, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(none) != 0 {
		t.Fatalf("empty stats range = %+v", none)
	}

	assertSearch(t, r, "sql/read/flushes.sql",
		[]any{int64(0), int64(9), 10},
		"SEARCH collector_flushes USING INDEX idx_collector_flushes_window_end")
	assertSearch(t, r, "sql/read/syscall_stats.sql",
		[]any{0, "", 0, int64(0), 0, int64(0), 0, "", 0, "", int64(0), int64(9), 10},
		"SEARCH s USING INDEX idx_syscall_stats_window_end")
}

func assertSearch(t *testing.T, r *Reader, path string, args []any, want string) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := r.db.Query("EXPLAIN QUERY PLAN "+string(body), args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(detail)
		plan.WriteByte('\n')
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), want) {
		t.Fatalf("%s plan:\n%s\nwant %s", path, plan.String(), want)
	}
}

func TestReadOnlyRejectsDatabaseWithoutSchema(t *testing.T) {
	path := t.TempDir() + "/empty.db"
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE unused (id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = OpenReadOnly(path)
	if err == nil || !strings.Contains(err.Error(), "database has no syscall_stats table") {
		t.Fatalf("open = %v", err)
	}
}

func TestReadOnlyPragmasOnEachConnection(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	w, err := Open(path, 0)
	if err != nil {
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

	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var queryOnly, busy int
			if err := r.db.QueryRow(`PRAGMA query_only`).Scan(&queryOnly); err != nil {
				errCh <- err
				return
			}
			if err := r.db.QueryRow(`PRAGMA busy_timeout`).Scan(&busy); err != nil {
				errCh <- err
				return
			}
			if queryOnly != 1 || busy != 5000 {
				errCh <- fmt.Errorf("query_only=%d busy_timeout=%d", queryOnly, busy)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}
