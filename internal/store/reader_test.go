//go:build linux && (amd64 || arm64 || riscv64)

package store

import (
	"context"
	"database/sql"
	"fmt"
	"math"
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
		Container: "web", CgroupID: 1, Pid: 0, Tid: 0, Ppid: 0, Uid: 0, Comm: "swapper",
		SyscallNr: 0, SyscallName: "read", Calls: 2,
	}}, FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	later := base.Add(time.Hour)
	if err := w.Write(base, later, []Sample{{
		Container: "web", CgroupID: 1, Pid: 1, Tid: 1, Ppid: 0, Uid: 1000, Comm: "init",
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
	stats, err := r.SyscallStats(context.Background(), StatsFilter{Pid: &zero, Tid: &zero, Ppid: &zero, Uid: &zero, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 1 || stats[0].Calls != 2 || stats[0].Pid == nil || *stats[0].Pid != 0 || stats[0].Tid == nil || *stats[0].Tid != 0 || stats[0].Ppid == nil || *stats[0].Ppid != 0 || stats[0].Uid == nil || *stats[0].Uid != 0 {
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

func TestReadOnlyFiltersPpidAndUid(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	w, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_700_000_000, 0).UTC()
	samples := []Sample{
		{Container: "web", CgroupID: 7, Pid: 10, Tid: 10, Ppid: 1, Uid: 0, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 4},
		{Container: "web", CgroupID: 7, Pid: 20, Tid: 20, Ppid: 10, Uid: 33, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 6},
		{Container: "web", CgroupID: 7, Pid: 21, Tid: 21, Ppid: 10, Uid: 1000, Comm: "worker", SyscallNr: 0, SyscallName: "read", Calls: 8},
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

	ppid := uint32(10)
	byPpid, err := r.SyscallStats(context.Background(), StatsFilter{Ppid: &ppid, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(byPpid) != 2 {
		t.Fatalf("ppid=10 stats = %+v, want 2 children", byPpid)
	}

	uid := uint32(33)
	byBoth, err := r.SyscallStats(context.Background(), StatsFilter{Ppid: &ppid, Uid: &uid, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(byBoth) != 1 || byBoth[0].Pid == nil || *byBoth[0].Pid != 20 || byBoth[0].Ppid == nil || *byBoth[0].Ppid != 10 || byBoth[0].Uid == nil || *byBoth[0].Uid != 33 {
		t.Fatalf("ppid=10 uid=33 = %+v", byBoth)
	}
}

func TestReadOnlyProcessForks(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	w, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_700_000_000, 0).UTC()
	t1 := t0.Add(30 * time.Second)
	t2 := t1.Add(30 * time.Second)

	// Window 1: parent pid 100 (host parent 1, outside container) and child pid 200 with two threads.
	if err := w.Write(t0, t1, []Sample{
		{Container: "web", CgroupID: 7, Pid: 100, Tid: 100, Ppid: 1, Uid: 0, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 5},
		{Container: "web", CgroupID: 7, Pid: 200, Tid: 200, Ppid: 100, Uid: 33, Comm: "nginx-worker", SyscallNr: 0, SyscallName: "read", Calls: 3},
		{Container: "web", CgroupID: 7, Pid: 200, Tid: 201, Ppid: 100, Uid: 33, Comm: "nginx-worker", SyscallNr: 1, SyscallName: "write", Calls: 4},
	}, FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	// Window 2: child 200 continues and spawns grandchild 300.
	if err := w.Write(t1, t2, []Sample{
		{Container: "web", CgroupID: 7, Pid: 200, Tid: 200, Ppid: 100, Uid: 33, Comm: "nginx-worker", SyscallNr: 0, SyscallName: "read", Calls: 2},
		{Container: "web", CgroupID: 7, Pid: 300, Tid: 300, Ppid: 200, Uid: 33, Comm: "helper", SyscallNr: 0, SyscallName: "read", Calls: 1},
	}, FlushMeta{}); err != nil {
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
	all, err := r.Forks(ctx, ForkFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	// Expect 3 distinct parent->child relationships: 1->100, 100->200 (threads collapsed), 200->300.
	if len(all) != 3 {
		t.Fatalf("forks = %+v, want 3 rows", all)
	}

	parent := uint32(100)
	children, err := r.Forks(ctx, ForkFilter{ParentPid: &parent, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(children) != 1 {
		t.Fatalf("parent 100 children = %+v, want 1", children)
	}
	c := children[0]
	if c.ParentPid != 100 || c.ParentUid == nil || *c.ParentUid != 0 || c.ParentComm == nil || *c.ParentComm != "nginx" ||
		c.ChildPid != 200 || c.ChildUid == nil || *c.ChildUid != 33 || c.ChildComm != "nginx-worker" ||
		!c.FirstSeen.Equal(t0) || !c.LastSeen.Equal(t2) {
		t.Fatalf("child fork = %+v", c)
	}

	// Host parent (pid 1) was never observed inside container, so parent_uid/parent_comm are nil.
	hostParent := uint32(1)
	top, err := r.Forks(ctx, ForkFilter{ParentPid: &hostParent, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(top) != 1 || top[0].ChildPid != 100 || top[0].ParentUid != nil || top[0].ParentComm != nil {
		t.Fatalf("host parent fork = %+v, want nil parent_uid/parent_comm", top)
	}

	// Time filter on last_seen: since t2 excludes pid 100 (last_seen=t1).
	recent, err := r.Forks(ctx, ForkFilter{Since: t2, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(recent) != 2 {
		t.Fatalf("recent forks = %+v, want 200 and 300", recent)
	}

	// Filter by container, child_pid, and uid.
	childPid := uint32(300)
	uid := uint32(33)
	one, err := r.Forks(ctx, ForkFilter{Container: "web", ChildPid: &childPid, Uid: &uid, Comm: "helper", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(one) != 1 || one[0].ParentPid != 200 || one[0].ParentComm == nil || *one[0].ParentComm != "nginx-worker" {
		t.Fatalf("child 300 = %+v", one)
	}

	// Query the process_forks SQL view directly to confirm it matches.
	var viewCount int
	if err := r.db.QueryRow(`SELECT COUNT(*) FROM process_forks WHERE container = 'web' AND parent_pid = 100`).Scan(&viewCount); err != nil {
		t.Fatal(err)
	}
	if viewCount != 1 {
		t.Fatalf("process_forks view count = %d, want 1", viewCount)
	}
}

func TestReadOnlyProcessesAndUIDs(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	w, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_700_000_000, 0).UTC()
	t1 := t0.Add(30 * time.Second)
	t2 := t1.Add(30 * time.Second)

	if err := w.Write(t0, t1, []Sample{
		{Container: "web", CgroupID: 7, Pid: 100, Tid: 100, Ppid: 1, Uid: 0, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 5, Errors: 1, TotalNs: 50},
		{Container: "web", CgroupID: 7, Pid: 200, Tid: 200, Ppid: 100, Uid: 33, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 3, Errors: 0, TotalNs: 30},
		{Container: "web", CgroupID: 7, Pid: 200, Tid: 201, Ppid: 100, Uid: 33, Comm: "nginx", SyscallNr: 1, SyscallName: "write", Calls: 4, Errors: 2, TotalNs: 40},
		{Container: "db", CgroupID: 8, Pid: 300, Tid: 300, Ppid: 1, Uid: 999, Comm: "postgres", SyscallNr: 0, SyscallName: "read", Calls: 10, Errors: 0, TotalNs: 100},
	}, FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(t1, t2, []Sample{
		{Container: "web", CgroupID: 7, Pid: 200, Tid: 200, Ppid: 100, Uid: 33, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 2, Errors: 0, TotalNs: 20},
		{Container: "web", CgroupID: 7, Pid: 205, Tid: 205, Ppid: 100, Uid: 33, Comm: "helper", SyscallNr: 0, SyscallName: "read", Calls: 1, Errors: 0, TotalNs: 10},
	}, FlushMeta{}); err != nil {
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
	ppid := uint32(100)
	uid := uint32(33)
	procs, err := r.Processes(ctx, ProcessFilter{Container: "web", Ppid: &ppid, Uid: &uid, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(procs) != 2 {
		t.Fatalf("web ppid=100 uid=33 processes = %+v, want 2", procs)
	}
	// Ordered by calls DESC: pid 200 (9 calls, 2 threads, 2 syscalls) then pid 205 (1 call).
	p0 := procs[0]
	if p0.Pid == nil || *p0.Pid != 200 || p0.Ppid == nil || *p0.Ppid != 100 || p0.Uid == nil || *p0.Uid != 33 ||
		p0.Comm != "nginx" || p0.Threads != 2 || p0.Syscalls != 2 || p0.Calls != 9 || p0.Errors != 2 || p0.TotalNs != 90 ||
		!p0.FirstSeen.Equal(t0) || !p0.LastSeen.Equal(t2) {
		t.Fatalf("rolled-up pid 200 = %+v", p0)
	}

	// Filter Processes by tid: only thread 201 of pid 200.
	tid := uint32(201)
	byTid, err := r.Processes(ctx, ProcessFilter{Tid: &tid, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(byTid) != 1 || byTid[0].Threads != 1 || byTid[0].Calls != 4 || byTid[0].Errors != 2 {
		t.Fatalf("processes tid=201 = %+v", byTid)
	}

	// Distinct UIDs in "web" across all time: uid 0 (1 proc) and uid 33 (2 procs: 200 and 205).
	webUIDs, err := r.UIDs(ctx, UIDFilter{Container: "web", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(webUIDs) != 2 ||
		webUIDs[0].Uid != 0 || webUIDs[0].Processes != 1 || webUIDs[0].Calls != 5 ||
		webUIDs[1].Uid != 33 || webUIDs[1].Processes != 2 || webUIDs[1].Calls != 10 || webUIDs[1].Errors != 2 ||
		!webUIDs[1].FirstSeen.Equal(t0) || !webUIDs[1].LastSeen.Equal(t2) {
		t.Fatalf("web uids = %+v", webUIDs)
	}

	// Distinct UIDs in "web" during [t2, inf): only uid 33 was active in window 2.
	recentWebUIDs, err := r.UIDs(ctx, UIDFilter{Container: "web", Since: t2, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(recentWebUIDs) != 1 || recentWebUIDs[0].Uid != 33 || recentWebUIDs[0].Processes != 2 || recentWebUIDs[0].Calls != 3 {
		t.Fatalf("recent web uids = %+v", recentWebUIDs)
	}

	// Distinct UIDs across all containers: db(999), web(0), web(33).
	allUIDs, err := r.UIDs(ctx, UIDFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(allUIDs) != 3 || allUIDs[0].Container != "db" || allUIDs[0].Uid != 999 || allUIDs[1].Uid != 0 || allUIDs[2].Uid != 33 {
		t.Fatalf("all uids = %+v", allUIDs)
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
		[]any{int64(0), int64(9), 10, 0},
		"SEARCH collector_flushes USING INDEX idx_collector_flushes_window_end")
	assertSearch(t, r, "sql/read/syscall_stats.sql",
		[]any{0, int64(0), 0, int64(0), 0, int64(0), 0, int64(0), 0, "", 0, "", 0, "", int64(0), int64(9), 10, 0},
		"SEARCH s USING INDEX idx_syscall_stats_window_end",
		"SEARCH u USING PRIMARY KEY")
	assertSearch(t, r, "sql/read/syscall_stats_by_container.sql",
		[]any{"web", 0, int64(0), 0, int64(0), 0, int64(0), 0, int64(0), 0, "", 0, "", int64(0), int64(9), 10, 0},
		"SEARCH s USING INDEX idx_syscall_stats_container_window",
		"SEARCH u USING PRIMARY KEY")
	assertSearch(t, r, "sql/read/syscall_stats_by_container_syscall.sql",
		[]any{"web", "read", 0, int64(0), 0, int64(0), 0, int64(0), 0, int64(0), 0, "", 0, "", int64(0), int64(9), 10, 0},
		"SEARCH s USING INDEX idx_syscall_stats_container",
		"SEARCH u USING PRIMARY KEY")
	assertSearch(t, r, "sql/read/forks.sql",
		[]any{0, int64(0), 0, int64(0), 0, int64(0), 0, "", int64(0), int64(9), 10, 0},
		"SEARCH s USING INDEX idx_syscall_stats_window_end",
		"SEARCH pm USING COVERING INDEX idx_pid_comm_pid",
		"SEARCH pu USING PRIMARY KEY",
		"SEARCH cu USING PRIMARY KEY")
	assertSearch(t, r, "sql/read/forks_by_container.sql",
		[]any{"web", 0, int64(0), 0, int64(0), 0, int64(0), 0, "", int64(0), int64(9), 10, 0},
		"SEARCH s USING INDEX idx_syscall_stats_container_window",
		"SEARCH pm USING COVERING INDEX idx_pid_comm_pid",
		"SEARCH pu USING PRIMARY KEY",
		"SEARCH cu USING PRIMARY KEY")
	assertSearch(t, r, "sql/read/processes.sql",
		[]any{0, int64(0), 0, int64(0), 0, int64(0), 0, int64(0), 0, "", 0, "", int64(0), int64(9), 10, 0},
		"SEARCH s USING INDEX idx_syscall_stats_window_end",
		"SEARCH u USING PRIMARY KEY")
	assertSearch(t, r, "sql/read/processes_by_container.sql",
		[]any{"web", 0, int64(0), 0, int64(0), 0, int64(0), 0, int64(0), 0, "", 0, "", int64(0), int64(9), 10, 0},
		"SEARCH s USING INDEX idx_syscall_stats_container_window",
		"SEARCH u USING PRIMARY KEY")
	assertSearch(t, r, "sql/read/uids.sql",
		[]any{int64(0), int64(9), 10, 0},
		"SEARCH s USING INDEX idx_syscall_stats_window_end",
		"SEARCH u USING PRIMARY KEY")
	assertSearch(t, r, "sql/read/uids_by_container.sql",
		[]any{"web", int64(0), int64(9), 10, 0},
		"SEARCH s USING INDEX idx_syscall_stats_container_window",
		"SEARCH u USING PRIMARY KEY")
	assertQueryPlan(t, r,
		`SELECT * FROM process_forks WHERE parent_pid = ?`,
		[]any{int64(1)},
		[]string{
			"SEARCH c USING INDEX idx_pid_comm_ppid",
			"SEARCH s USING INDEX idx_syscall_stats_pid_comm",
			"SEARCH pm USING COVERING INDEX idx_pid_comm_pid",
		},
		[]string{"USE TEMP B-TREE FOR ORDER BY"})
}

func assertSearch(t *testing.T, r *Reader, path string, args []any, wants ...string) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	assertQueryPlan(t, r, string(body), args, wants, nil)
}

func assertQueryPlan(t *testing.T, r *Reader, query string, args []any, wants, forbids []string) {
	t.Helper()
	rows, err := r.db.Query("EXPLAIN QUERY PLAN "+query, args...)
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
	got := plan.String()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Fatalf("plan:\n%s\nwant %s", got, want)
		}
	}
	for _, forbid := range forbids {
		if strings.Contains(got, forbid) {
			t.Fatalf("plan:\n%s\nforbids %s", got, forbid)
		}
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

func TestReadOnlyContainerUsersAndCgroupPath(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	w, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_700_000_000, 0).UTC()
	samples := []Sample{
		{
			Container: "web", CgroupID: 7, Pid: 100, Tid: 100, Ppid: 1, Uid: 100000,
			Comm: "nginx", CgroupPath: "/system.slice/nginx.service",
			SyscallNr: 0, SyscallName: "read", Calls: 10,
		},
		{
			Container: "web", CgroupID: 7, Pid: 200, Tid: 200, Ppid: 100, Uid: 100033,
			Comm: "nginx", CgroupPath: "/system.slice/nginx.service",
			SyscallNr: 1, SyscallName: "write", Calls: 20,
		},
		{
			Container: "web", CgroupID: 7, Pid: 300, Tid: 300, Ppid: 1, Uid: 101000,
			Comm: "bash", CgroupPath: "/user.slice/user-1000.slice/session-1.scope",
			SyscallNr: 0, SyscallName: "read", Calls: 5,
		},
	}
	if err := w.Write(base, base.Add(time.Second), samples, FlushMeta{ContainerCount: 1}); err != nil {
		t.Fatal(err)
	}
	cid0, cid33, cid1000 := uint32(0), uint32(33), uint32(1000)
	rootName, wwwName := "root", "www-data"
	if err := w.UpsertContainerUsers([]ContainerUser{
		{Container: "web", Uid: 100000, ContainerUid: &cid0, Username: &rootName},
		{Container: "web", Uid: 100033, ContainerUid: &cid33, Username: &wwwName},
		{Container: "web", Uid: 101000, ContainerUid: &cid1000},
	}, base); err != nil {
		t.Fatal(err)
	}
	// Upserting with nil Username preserves existing username.
	if err := w.UpsertContainerUsers([]ContainerUser{
		{Container: "web", Uid: 100033, ContainerUid: &cid33},
	}, base.Add(time.Minute)); err != nil {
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

	// Filter SyscallStats by cgroup_path.
	stats, err := r.SyscallStats(ctx, StatsFilter{
		Container:  "web",
		CgroupPath: "/user.slice/user-1000.slice/session-1.scope",
		Limit:      10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 1 || stats[0].Comm != "bash" ||
		stats[0].CgroupPath == nil || *stats[0].CgroupPath != "/user.slice/user-1000.slice/session-1.scope" ||
		stats[0].ContainerUid == nil || *stats[0].ContainerUid != 1000 || stats[0].Username != nil {
		t.Fatalf("filtered stats = %+v", stats)
	}

	// Processes includes username, container_uid, and cgroup_path.
	procs, err := r.Processes(ctx, ProcessFilter{
		Container:  "web",
		CgroupPath: "/system.slice/nginx.service",
		Limit:      10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(procs) != 2 ||
		procs[0].Username == nil || *procs[0].Username != "www-data" ||
		procs[0].ContainerUid == nil || *procs[0].ContainerUid != 33 ||
		procs[0].CgroupPath == nil || *procs[0].CgroupPath != "/system.slice/nginx.service" {
		t.Fatalf("procs = %+v", procs)
	}

	// UIDs includes container_uid and username.
	uids, err := r.UIDs(ctx, UIDFilter{Container: "web", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(uids) != 3 ||
		uids[0].Username == nil || *uids[0].Username != "root" || *uids[0].ContainerUid != 0 ||
		uids[1].Username == nil || *uids[1].Username != "www-data" || *uids[1].ContainerUid != 33 ||
		uids[2].Username != nil || *uids[2].ContainerUid != 1000 {
		t.Fatalf("uids = %+v", uids)
	}

	// Forks includes parent/child container_uid, username, and child_cgroup_path.
	parent := uint32(100)
	forks, err := r.Forks(ctx, ForkFilter{Container: "web", ParentPid: &parent, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(forks) != 1 ||
		forks[0].ParentUsername == nil || *forks[0].ParentUsername != "root" ||
		forks[0].ParentContainerUid == nil || *forks[0].ParentContainerUid != 0 ||
		forks[0].ChildUsername == nil || *forks[0].ChildUsername != "www-data" ||
		forks[0].ChildContainerUid == nil || *forks[0].ChildContainerUid != 33 ||
		forks[0].ChildCgroupPath == nil || *forks[0].ChildCgroupPath != "/system.slice/nginx.service" {
		t.Fatalf("forks = %+v", forks)
	}
}

func TestWindowBoundsClampsOutsideInt64Range(t *testing.T) {
	farPast := time.Date(1000, 1, 1, 0, 0, 0, 0, time.UTC)
	farFuture := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, _, ok := windowBounds(farFuture, time.Time{}); ok {
		t.Fatal("since in year 2500 should match no rows")
	}
	if _, _, ok := windowBounds(time.Time{}, farPast); ok {
		t.Fatal("until in year 1000 should match no rows")
	}
	if _, _, ok := windowBounds(time.Time{}, minUnixNano); ok {
		t.Fatal("until at minUnixNano should match no rows")
	}
	lo, hi, ok := windowBounds(farPast, farFuture)
	if !ok || lo != math.MinInt64 || hi != math.MaxInt64 {
		t.Fatalf("windowBounds(1000, 2500) = (%d, %d, %v), want full domain", lo, hi, ok)
	}
	lo, hi, ok = windowBounds(maxUnixNano, time.Time{})
	if !ok || lo != math.MaxInt64 || hi != math.MaxInt64 {
		t.Fatalf("windowBounds(maxUnixNano, zero) = (%d, %d, %v)", lo, hi, ok)
	}
}

func TestForksAndProcessesScopeParentAndCoalesceCgroupPath(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	w, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_700_000_000, 0).UTC()
	t1 := t0.Add(time.Minute)
	t2 := t1.Add(time.Minute)

	// Container "db" had pid 100 (postgres, uid 999) in window 1.
	// Container "web" later has child pid 200 whose parent pid is 100 (reused host PID not in web).
	if err := w.Write(t0, t1, []Sample{
		{Container: "db", CgroupID: 1, Pid: 100, Tid: 100, Ppid: 1, Uid: 999, Comm: "postgres", SyscallNr: 0, SyscallName: "read", Calls: 5},
	}, FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(t1, t2, []Sample{
		{Container: "web", CgroupID: 2, Pid: 200, Tid: 200, Ppid: 100, Uid: 33, Comm: "nginx", CgroupPath: "", SyscallNr: 0, SyscallName: "read", Calls: 4},
	}, FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	// Also insert a migrated-style row with cgroup_path IS NULL for the same process.
	var legacyID int64
	if err := w.db.QueryRow(`INSERT INTO pid_comm (pid, tid, ppid, uid, comm, cgroup_path) VALUES (200, 201, 100, 33, 'nginx', NULL) RETURNING id`).Scan(&legacyID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.db.Exec(`INSERT INTO syscall_stats (window_start, window_end, container, cgroup_id, pid_comm_id, syscall_nr, syscall_name, calls, errors, total_ns) VALUES (?, ?, 'web', 2, ?, 1, 'write', 3, 0, 10)`, t0.UnixNano(), t1.UnixNano(), legacyID); err != nil {
		t.Fatal(err)
	}
	// Also test syscall_nr out of uint32 range is rejected by Reader.SyscallStats.
	var badID int64
	if err := w.db.QueryRow(`INSERT INTO pid_comm (pid, tid, ppid, uid, comm, cgroup_path) VALUES (999, 999, 1, 0, 'bad', '') RETURNING id`).Scan(&badID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.db.Exec(`INSERT INTO syscall_stats (window_start, window_end, container, cgroup_id, pid_comm_id, syscall_nr, syscall_name, calls, errors, total_ns) VALUES (?, ?, 'bad', 3, ?, -1, 'invalid', 1, 0, 1)`, t0.UnixNano(), t1.UnixNano(), badID); err != nil {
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

	// Forks query must NOT attribute db's postgres as web's parent.
	forks, err := r.Forks(ctx, ForkFilter{Container: "web", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(forks) != 1 {
		t.Fatalf("web forks = %+v, want 1 coalesced row (NULL and '' cgroup_path merged)", forks)
	}
	if forks[0].ParentUid != nil || forks[0].ParentComm != nil {
		t.Fatalf("cross-container parent leaked into web fork: %+v", forks[0])
	}

	// process_forks view must match.
	var parentComm sql.NullString
	var viewRows int
	if err := r.db.QueryRow(`SELECT COUNT(*), MAX(parent_comm) FROM process_forks WHERE container = 'web'`).Scan(&viewRows, &parentComm); err != nil {
		t.Fatal(err)
	}
	if viewRows != 1 || parentComm.Valid {
		t.Fatalf("process_forks view = rows=%d parent_comm=%v, want 1 row with NULL parent_comm", viewRows, parentComm)
	}

	// Processes query must merge NULL and '' cgroup_path into one row (2 threads, 7 calls).
	procs, err := r.Processes(ctx, ProcessFilter{Container: "web", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(procs) != 1 || procs[0].Threads != 2 || procs[0].Calls != 7 || procs[0].CgroupPath != nil {
		t.Fatalf("web processes = %+v, want 1 merged row with 2 threads and 7 calls", procs)
	}

	if _, err := r.SyscallStats(ctx, StatsFilter{Container: "bad", Limit: 10}); err == nil {
		t.Fatal("expected out-of-range syscall_nr to fail")
	}
}

func TestOpenReadOnlyErrors(t *testing.T) {
	if _, err := OpenReadOnly(""); err == nil {
		t.Fatal("OpenReadOnly empty path succeeded")
	}
	if _, err := OpenReadOnly(t.TempDir()); err == nil {
		t.Fatal("OpenReadOnly directory succeeded")
	}
	if _, err := OpenReadOnly(t.TempDir() + "/missing.db"); err == nil {
		t.Fatal("OpenReadOnly missing file succeeded")
	}

	// Database with syscall_stats but missing pid_comm.
	path := t.TempDir() + "/partial.db"
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE syscall_stats (id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := OpenReadOnly(path); err == nil || !strings.Contains(err.Error(), "database has no pid_comm table") {
		t.Fatalf("missing pid_comm err = %v", err)
	}

	// Database with syscall_stats and pid_comm but missing container_users.
	db, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE pid_comm (id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := OpenReadOnly(path); err == nil || !strings.Contains(err.Error(), "database has no container_users table") {
		t.Fatalf("missing container_users err = %v", err)
	}
}

func TestReaderValidationAndEdgePaths(t *testing.T) {
	if _, err := u32Ptr(sql.NullInt64{Int64: -1, Valid: true}, "pid"); err == nil {
		t.Fatal("u32Ptr(-1) succeeded")
	}
	if _, err := u32Ptr(sql.NullInt64{Int64: math.MaxUint32 + 1, Valid: true}, "pid"); err == nil {
		t.Fatal("u32Ptr(MaxUint32+1) succeeded")
	}

	path := t.TempDir() + "/metrics.db"
	w, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_700_000_000, 0).UTC()
	t1 := t0.Add(time.Minute)
	if err := w.Write(t0, t1, []Sample{
		{Container: "web", CgroupID: 1, Pid: 10, Tid: 10, Ppid: 1, Uid: 33, Comm: "nginx", CgroupPath: "/system.slice/nginx.service", SyscallNr: 0, SyscallName: "read", Calls: 3},
	}, FlushMeta{ContainerCount: 1}); err != nil {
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

	// Limit < 1 rejected by all query methods.
	if _, err := r.SyscallStats(ctx, StatsFilter{Limit: 0}); err == nil {
		t.Fatal("SyscallStats Limit=0 succeeded")
	}
	if _, err := r.Processes(ctx, ProcessFilter{Limit: 0}); err == nil {
		t.Fatal("Processes Limit=0 succeeded")
	}
	if _, err := r.UIDs(ctx, UIDFilter{Limit: 0}); err == nil {
		t.Fatal("UIDs Limit=0 succeeded")
	}
	if _, err := r.Forks(ctx, ForkFilter{Limit: 0}); err == nil {
		t.Fatal("Forks Limit=0 succeeded")
	}
	if _, err := r.Flushes(ctx, time.Time{}, time.Time{}, 0); err == nil {
		t.Fatal("Flushes Limit=0 succeeded")
	}

	// Empty window bounds return empty slice cleanly on Processes, UIDs, and Forks.
	if procs, err := r.Processes(ctx, ProcessFilter{Since: t1, Until: t1, Limit: 10}); err != nil || len(procs) != 0 {
		t.Fatalf("empty Processes = %+v, %v", procs, err)
	}
	if uids, err := r.UIDs(ctx, UIDFilter{Since: t1, Until: t1, Limit: 10}); err != nil || len(uids) != 0 {
		t.Fatalf("empty UIDs = %+v, %v", uids, err)
	}
	if forks, err := r.Forks(ctx, ForkFilter{Since: t1, Until: t1, Limit: 10}); err != nil || len(forks) != 0 {
		t.Fatalf("empty Forks = %+v, %v", forks, err)
	}

	// SyscallStats filtered by SyscallName without Container (hits nameOn=1 in statsQuery).
	byName, err := r.SyscallStats(ctx, StatsFilter{SyscallName: "read", Limit: 10})
	if err != nil || len(byName) != 1 || byName[0].SyscallName != "read" {
		t.Fatalf("SyscallStats by SyscallName = %+v, %v", byName, err)
	}

	// Processes filtered by Pid and Comm without Container (hits pidOn=1, commOn=1 in processQuery).
	pid := uint32(10)
	byPidComm, err := r.Processes(ctx, ProcessFilter{Pid: &pid, Comm: "nginx", Limit: 10})
	if err != nil || len(byPidComm) != 1 || *byPidComm[0].Pid != 10 {
		t.Fatalf("Processes by pid/comm = %+v, %v", byPidComm, err)
	}

	// Canceled context fails cleanly on all query methods.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := r.SyscallStats(canceled, StatsFilter{Limit: 10}); err == nil {
		t.Fatal("canceled SyscallStats succeeded")
	}
	if _, err := r.Processes(canceled, ProcessFilter{Limit: 10}); err == nil {
		t.Fatal("canceled Processes succeeded")
	}
	if _, err := r.UIDs(canceled, UIDFilter{Limit: 10}); err == nil {
		t.Fatal("canceled UIDs succeeded")
	}
	if _, err := r.Forks(canceled, ForkFilter{Limit: 10}); err == nil {
		t.Fatal("canceled Forks succeeded")
	}
	if _, err := r.Flushes(canceled, time.Time{}, time.Time{}, 10); err == nil {
		t.Fatal("canceled Flushes succeeded")
	}
}

func TestReaderRejectsOutOfRangeDBValues(t *testing.T) {
	path := t.TempDir() + "/bad.db"
	w, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_700_000_000, 0).UTC()
	var badRowID int64
	if err := w.db.QueryRow(`INSERT INTO pid_comm (pid, tid, ppid, uid, comm, cgroup_path) VALUES (-1, -1, -1, -1, 'bad', '') RETURNING id`).Scan(&badRowID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.db.Exec(`INSERT INTO syscall_stats (window_start, window_end, container, cgroup_id, pid_comm_id, syscall_nr, syscall_name, calls, errors, total_ns) VALUES (?, ?, 'bad', 1, ?, 0, 'read', 1, 0, 1)`, t0.UnixNano(), t0.UnixNano(), badRowID); err != nil {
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

	if _, err := r.SyscallStats(ctx, StatsFilter{Limit: 10}); err == nil {
		t.Fatal("SyscallStats accepted negative pid")
	}
	if _, err := r.Processes(ctx, ProcessFilter{Limit: 10}); err == nil {
		t.Fatal("Processes accepted negative pid")
	}
	if _, err := r.UIDs(ctx, UIDFilter{Limit: 10}); err == nil {
		t.Fatal("UIDs accepted negative uid")
	}
	if _, err := r.Forks(ctx, ForkFilter{Limit: 10}); err == nil {
		t.Fatal("Forks accepted negative parent_pid")
	}
}

func TestReaderPaginationOffsets(t *testing.T) {
	path := t.TempDir() + "/page.db"
	w, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_700_000_000, 0).UTC()
	for i := 0; i < 3; i++ {
		end := base.Add(time.Duration(i+1) * time.Minute)
		pid := uint32(10 + i)
		uid := uint32(100 + i)
		if err := w.Write(end.Add(-30*time.Second), end, []Sample{{
			Container:   "c1",
			CgroupID:    1,
			Pid:         pid,
			Tid:         pid,
			Ppid:        1,
			Uid:         uid,
			Comm:        "app",
			SyscallNr:   uint32(i),
			SyscallName: "s" + string(rune('a'+i)),
			Calls:       uint64(30 - i*5),
		}}, FlushMeta{ContainerCount: 1}); err != nil {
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

	if stats, err := r.SyscallStats(ctx, StatsFilter{Limit: 2, Offset: 1}); err != nil || len(stats) != 2 || stats[0].SyscallName != "sb" {
		t.Fatalf("SyscallStats offset = %+v, %v", stats, err)
	}
	if procs, err := r.Processes(ctx, ProcessFilter{Limit: 2, Offset: 2}); err != nil || len(procs) != 1 || *procs[0].Pid != 12 {
		t.Fatalf("Processes offset = %+v, %v", procs, err)
	}
	if uids, err := r.UIDs(ctx, UIDFilter{Limit: 1, Offset: 1}); err != nil || len(uids) != 1 || uids[0].Uid != 101 {
		t.Fatalf("UIDs offset = %+v, %v", uids, err)
	}
	if forks, err := r.Forks(ctx, ForkFilter{Limit: 2, Offset: 1}); err != nil || len(forks) != 2 {
		t.Fatalf("Forks offset = %+v, %v", forks, err)
	}
	if flushes, err := r.FlushesPage(ctx, time.Time{}, time.Time{}, 2, 1); err != nil || len(flushes) != 2 {
		t.Fatalf("FlushesPage offset = %+v, %v", flushes, err)
	}

	// Negative offsets are rejected.
	if _, err := r.SyscallStats(ctx, StatsFilter{Limit: 1, Offset: -1}); err == nil {
		t.Fatal("SyscallStats accepted negative offset")
	}
	if _, err := r.Processes(ctx, ProcessFilter{Limit: 1, Offset: -1}); err == nil {
		t.Fatal("Processes accepted negative offset")
	}
	if _, err := r.UIDs(ctx, UIDFilter{Limit: 1, Offset: -1}); err == nil {
		t.Fatal("UIDs accepted negative offset")
	}
	if _, err := r.Forks(ctx, ForkFilter{Limit: 1, Offset: -1}); err == nil {
		t.Fatal("Forks accepted negative offset")
	}
	if _, err := r.FlushesPage(ctx, time.Time{}, time.Time{}, 1, -1); err == nil {
		t.Fatal("FlushesPage accepted negative offset")
	}
}

func TestReaderPaginationTieBreakers(t *testing.T) {
	path := t.TempDir() + "/ties.db"
	w, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_700_000_000, 0).UTC()
	// Two flushes with identical window_end must paginate deterministically by id DESC.
	if err := w.Write(t0, t0, []Sample{{
		Container: "web", CgroupID: 1, Pid: 10, Tid: 10, Ppid: 1, Uid: 0, Comm: "app", CgroupPath: "",
		SyscallNr: 0, SyscallName: "read", Calls: 5,
	}}, FlushMeta{ContainerCount: 1, Dropped: 1}); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(t0, t0, nil, FlushMeta{ContainerCount: 1, Dropped: 2}); err != nil {
		t.Fatal(err)
	}
	// Migrated-style NULL cgroup_path row with identical thread tuple and call count.
	var nullID int64
	if err := w.db.QueryRow(`INSERT INTO pid_comm (pid, tid, ppid, uid, comm, cgroup_path) VALUES (10, 10, 1, 0, 'app', NULL) RETURNING id`).Scan(&nullID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.db.Exec(`INSERT INTO syscall_stats (window_start, window_end, container, cgroup_id, pid_comm_id, syscall_nr, syscall_name, calls, errors, total_ns) VALUES (?, ?, 'web', 1, ?, 0, 'read', 5, 0, 10)`, t0.UnixNano(), t0.UnixNano(), nullID); err != nil {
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

	// Flushes with equal window_end come out in reverse insertion (id DESC) order without temp B-tree.
	p1, err := r.FlushesPage(ctx, time.Time{}, time.Time{}, 1, 0)
	if err != nil || len(p1) != 1 || p1[0].Dropped != 2 {
		t.Fatalf("flushes page 1 = %+v, %v", p1, err)
	}
	p2, err := r.FlushesPage(ctx, time.Time{}, time.Time{}, 1, 1)
	if err != nil || len(p2) != 1 || p2[0].Dropped != 1 {
		t.Fatalf("flushes page 2 = %+v, %v", p2, err)
	}
	assertQueryPlan(t, r,
		`SELECT window_start, window_end, container_count, row_count, calls, errors, dropped, walks FROM collector_flushes WHERE window_end >= ? AND window_end <= ? ORDER BY window_end DESC, id DESC LIMIT ? OFFSET ?`,
		[]any{int64(0), int64(9), 10, 0},
		[]string{"SEARCH collector_flushes USING INDEX idx_collector_flushes_window_end"},
		[]string{"USE TEMP B-TREE FOR ORDER BY"})

	// Tied syscall_stats rows paginate cleanly without duplication.
	s1, err := r.SyscallStats(ctx, StatsFilter{Container: "web", Limit: 1, Offset: 0})
	if err != nil || len(s1) != 1 {
		t.Fatalf("stats page 1 = %+v, %v", s1, err)
	}
	s2, err := r.SyscallStats(ctx, StatsFilter{Container: "web", Limit: 1, Offset: 1})
	if err != nil || len(s2) != 1 {
		t.Fatalf("stats page 2 = %+v, %v", s2, err)
	}
	if s1[0].TotalNs == s2[0].TotalNs {
		t.Fatalf("tied stats pages duplicated row: page1=%+v page2=%+v", s1[0], s2[0])
	}
}
