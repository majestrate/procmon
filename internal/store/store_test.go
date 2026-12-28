//go:build linux && (amd64 || arm64 || riscv64)

package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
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

func TestVacuumReclaimsFreedPages(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	s, err := Open(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	base := time.Unix(1_700_000_000, 0).UTC()
	old := make([]Sample, 400)
	for i := range old {
		old[i] = Sample{
			Container: "web", CgroupID: uint64(i), Comm: "worker",
			SyscallNr: uint32(i), SyscallName: "read", Calls: 1, TotalNs: 1,
		}
	}
	if err := s.Write(base, base, old, FlushMeta{ContainerCount: 1}); err != nil {
		t.Fatal(err)
	}
	before, err := pragmaInt(s, "page_count")
	if err != nil {
		t.Fatal(err)
	}
	later := base.Add(2 * time.Hour)
	cur := []Sample{{
		Container: "web", CgroupID: 1, Comm: "worker",
		SyscallNr: 1, SyscallName: "write", Calls: 4,
	}}
	if err := s.Write(base.Add(time.Hour), later, cur, FlushMeta{ContainerCount: 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.Vacuum(); err != nil {
		t.Fatal(err)
	}
	after, err := pragmaInt(s, "page_count")
	if err != nil {
		t.Fatal(err)
	}
	if after >= before {
		t.Fatalf("page_count %d -> %d, want vacuum to shrink the file", before, after)
	}
	var calls int64
	var name string
	if err := s.db.QueryRow(`SELECT syscall_name, calls FROM syscall_stats`).Scan(&name, &calls); err != nil {
		t.Fatal(err)
	}
	if name != "write" || calls != 4 {
		t.Fatalf("row after vacuum = %s %d", name, calls)
	}
}

func pragmaInt(s *Store, name string) (int, error) {
	var n int
	err := s.db.QueryRow(`PRAGMA ` + name).Scan(&n)
	return n, err
}

func TestRetainZeroKeepsEveryRow(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	s, err := Open(path, 0)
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

func TestPidCommIntersection(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	s, err := Open(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	base := time.Unix(1_700_000_000, 0).UTC()
	first := []Sample{
		{Container: "web", CgroupID: 7, Pid: 10, Tid: 10, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 4},
		{Container: "web", CgroupID: 7, Pid: 11, Tid: 11, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 6},
		{Container: "web", CgroupID: 7, Pid: 10, Tid: 10, Comm: "nginx", SyscallNr: 1, SyscallName: "write", Calls: 1},
		{Container: "web", CgroupID: 7, Pid: 10, Tid: 12, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 2},
	}
	if err := s.Write(base, base, first, FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	if n := countPidComm(t, s); n != 3 {
		t.Fatalf("pid_comm rows = %d, want one row per thread", n)
	}

	later := base.Add(2 * time.Hour)
	again := []Sample{
		{Container: "web", CgroupID: 7, Pid: 11, Tid: 11, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 3},
		{Container: "web", CgroupID: 7, Pid: 11, Tid: 11, Comm: "nginx-old", SyscallNr: 0, SyscallName: "read", Calls: 8},
	}
	if err := s.Write(base.Add(time.Hour), later, again, FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	if n := countPidComm(t, s); n != 2 {
		t.Fatalf("pid_comm rows = %d, want pid 10 dropped and pid 11 kept under both names", n)
	}
	var names int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pid_comm WHERE pid = 11`).Scan(&names); err != nil {
		t.Fatal(err)
	}
	if names != 2 {
		t.Fatalf("pid 11 names = %d, want nginx and nginx-old", names)
	}
	var reused int
	if err := s.db.QueryRow(`
SELECT COUNT(*) FROM syscall_stats AS s
JOIN pid_comm AS p ON p.id = s.pid_comm_id
WHERE p.pid = 11 AND p.comm = 'nginx'`).Scan(&reused); err != nil {
		t.Fatal(err)
	}
	if reused != 1 {
		t.Fatalf("surviving nginx rows for pid 11 = %d, want the later window only", reused)
	}
}

func TestMigrateLegacyComm(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
CREATE TABLE syscall_stats (
    id INTEGER PRIMARY KEY,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL,
    container TEXT NOT NULL,
    cgroup_id INTEGER NOT NULL,
    comm TEXT NOT NULL,
    syscall_nr INTEGER NOT NULL,
    syscall_name TEXT NOT NULL,
    calls INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    total_ns INTEGER NOT NULL
);
CREATE TABLE collector_flushes (
    id INTEGER PRIMARY KEY,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL,
    container_count INTEGER NOT NULL,
    row_count INTEGER NOT NULL,
    calls INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    dropped INTEGER NOT NULL,
    walks INTEGER NOT NULL
);
INSERT INTO syscall_stats (
    window_start, window_end, container, cgroup_id, comm,
    syscall_nr, syscall_name, calls, errors, total_ns
) VALUES (1, 2, 'web', 7, 'nginx', 0, 'read', 10, 1, 100),
         (1, 2, 'web', 7, 'nginx', 1, 'write', 4, 0, 40)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	var version int
	if err := s.db.QueryRow(`SELECT MAX(version_id) FROM goose_db_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 7 {
		t.Fatalf("goose version = %d, want 7", version)
	}
	var commCol int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('syscall_stats') WHERE name = 'comm'`).Scan(&commCol); err != nil {
		t.Fatal(err)
	}
	if commCol != 0 {
		t.Fatal("syscall_stats still has a comm column")
	}

	var calls int64
	var pid sql.NullInt64
	var comm string
	if err := s.db.QueryRow(`
SELECT p.pid, p.comm, SUM(s.calls)
FROM syscall_stats AS s
JOIN pid_comm AS p ON p.id = s.pid_comm_id
GROUP BY p.id`).Scan(&pid, &comm, &calls); err != nil {
		t.Fatal(err)
	}
	if pid.Valid || comm != "nginx" || calls != 14 {
		t.Fatalf("legacy row pid=%v comm=%q calls=%d, want a null pid and nginx calls 14", pid, comm, calls)
	}
	r, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	stats, err := r.SyscallStats(context.Background(), StatsFilter{Comm: "nginx", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 2 || stats[0].Pid != nil || stats[0].Tid != nil || stats[0].Ppid != nil || stats[0].Uid != nil || stats[1].Pid != nil || stats[1].Tid != nil || stats[1].Ppid != nil || stats[1].Uid != nil || stats[0].Comm != "nginx" {
		t.Fatalf("legacy stats = %+v, want two nginx rows with null pid, tid, ppid, and uid", stats)
	}

	base := time.Unix(1_700_000_000, 0).UTC()
	if err := s.Write(base, base, []Sample{{
		Container: "web", CgroupID: 7, Pid: 50, Comm: "nginx",
		SyscallNr: 0, SyscallName: "read", Calls: 2,
	}}, FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	if n := countPidComm(t, s); n != 2 {
		t.Fatalf("pid_comm rows = %d, want the legacy name and pid 50", n)
	}
}

func TestMigrateAddsThreadID(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
CREATE TABLE pid_comm (
    id INTEGER PRIMARY KEY,
    pid INTEGER,
    comm TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_pid_comm_known ON pid_comm(pid, comm) WHERE pid IS NOT NULL;
CREATE UNIQUE INDEX idx_pid_comm_legacy ON pid_comm(comm) WHERE pid IS NULL;
INSERT INTO pid_comm (pid, comm) VALUES (7, 'nginx');
CREATE TABLE syscall_stats (
    id INTEGER PRIMARY KEY,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL,
    container TEXT NOT NULL,
    cgroup_id INTEGER NOT NULL,
    pid_comm_id INTEGER NOT NULL REFERENCES pid_comm(id),
    syscall_nr INTEGER NOT NULL,
    syscall_name TEXT NOT NULL,
    calls INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    total_ns INTEGER NOT NULL
);
INSERT INTO syscall_stats (
    window_start, window_end, container, cgroup_id, pid_comm_id,
    syscall_nr, syscall_name, calls, errors, total_ns
) VALUES (1, 2, 'web', 7, 1, 0, 'read', 5, 0, 10);
CREATE TABLE collector_flushes (
    id INTEGER PRIMARY KEY,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL,
    container_count INTEGER NOT NULL,
    row_count INTEGER NOT NULL,
    calls INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    dropped INTEGER NOT NULL,
    walks INTEGER NOT NULL
);
CREATE TABLE goose_db_version (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version_id INTEGER NOT NULL,
    is_applied INTEGER NOT NULL,
    tstamp TIMESTAMP DEFAULT (datetime('now'))
);
INSERT INTO goose_db_version (version_id, is_applied) VALUES (0, 1), (1, 1), (2, 1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	var tid sql.NullInt64
	if err := s.db.QueryRow(`SELECT tid FROM pid_comm WHERE pid = 7 AND comm = 'nginx'`).Scan(&tid); err != nil {
		t.Fatal(err)
	}
	if tid.Valid {
		t.Fatalf("migrated tid = %v, want null", tid.Int64)
	}

	base := time.Unix(1_700_000_000, 0).UTC()
	if err := s.Write(base, base, []Sample{{
		Container: "web", CgroupID: 7, Pid: 7, Tid: 9, Comm: "nginx",
		SyscallNr: 0, SyscallName: "read", Calls: 2,
	}}, FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	if n := countPidComm(t, s); n != 2 {
		t.Fatalf("pid_comm rows = %d, want the old row and tid 9", n)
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
	if len(stats) != 2 {
		t.Fatalf("stats = %+v, want the legacy thread and tid 9", stats)
	}
	var sawOld, sawNew bool
	for _, st := range stats {
		if st.Pid == nil || *st.Pid != 7 || st.Comm != "nginx" {
			t.Fatalf("stat = %+v", st)
		}
		if st.Tid == nil && st.Ppid == nil && st.Uid == nil && st.Calls == 5 {
			sawOld = true
		}
		if st.Tid != nil && *st.Tid == 9 && st.Ppid != nil && st.Uid != nil && st.Calls == 2 {
			sawNew = true
		}
	}
	if !sawOld || !sawNew {
		t.Fatalf("stats = %+v, want a null tid and tid 9", stats)
	}
}

func TestMigrateAddsPpidAndUid(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
CREATE TABLE pid_comm (
    id INTEGER PRIMARY KEY,
    pid INTEGER,
    comm TEXT NOT NULL,
    tid INTEGER
);
CREATE UNIQUE INDEX idx_pid_comm_thread ON pid_comm(pid, tid, comm) WHERE pid IS NOT NULL AND tid IS NOT NULL;
CREATE UNIQUE INDEX idx_pid_comm_pid_only ON pid_comm(pid, comm) WHERE pid IS NOT NULL AND tid IS NULL;
CREATE UNIQUE INDEX idx_pid_comm_legacy ON pid_comm(comm) WHERE pid IS NULL;
INSERT INTO pid_comm (pid, tid, comm) VALUES (7, 9, 'nginx');
CREATE TABLE syscall_stats (
    id INTEGER PRIMARY KEY,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL,
    container TEXT NOT NULL,
    cgroup_id INTEGER NOT NULL,
    pid_comm_id INTEGER NOT NULL REFERENCES pid_comm(id),
    syscall_nr INTEGER NOT NULL,
    syscall_name TEXT NOT NULL,
    calls INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    total_ns INTEGER NOT NULL
);
INSERT INTO syscall_stats (
    window_start, window_end, container, cgroup_id, pid_comm_id,
    syscall_nr, syscall_name, calls, errors, total_ns
) VALUES (1, 2, 'web', 7, 1, 0, 'read', 5, 0, 10);
CREATE TABLE collector_flushes (
    id INTEGER PRIMARY KEY,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL,
    container_count INTEGER NOT NULL,
    row_count INTEGER NOT NULL,
    calls INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    dropped INTEGER NOT NULL,
    walks INTEGER NOT NULL
);
CREATE TABLE goose_db_version (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version_id INTEGER NOT NULL,
    is_applied INTEGER NOT NULL,
    tstamp TIMESTAMP DEFAULT (datetime('now'))
);
INSERT INTO goose_db_version (version_id, is_applied) VALUES (0, 1), (1, 1), (2, 1), (3, 1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	var ppid, uid sql.NullInt64
	if err := s.db.QueryRow(`SELECT ppid, uid FROM pid_comm WHERE pid = 7 AND tid = 9 AND comm = 'nginx'`).Scan(&ppid, &uid); err != nil {
		t.Fatal(err)
	}
	if ppid.Valid || uid.Valid {
		t.Fatalf("migrated ppid=%v uid=%v, want both null", ppid, uid)
	}

	base := time.Unix(1_700_000_000, 0).UTC()
	if err := s.Write(base, base, []Sample{{
		Container: "web", CgroupID: 7, Pid: 7, Tid: 9, Ppid: 1, Uid: 33, Comm: "nginx",
		SyscallNr: 0, SyscallName: "read", Calls: 2,
	}}, FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	if n := countPidComm(t, s); n != 2 {
		t.Fatalf("pid_comm rows = %d, want the v3 row and the v4 row", n)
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
	if len(stats) != 2 {
		t.Fatalf("stats = %+v, want legacy and new rows", stats)
	}
	var sawLegacy, sawFull bool
	for _, st := range stats {
		if st.Ppid == nil && st.Uid == nil && st.Calls == 5 {
			sawLegacy = true
		}
		if st.Ppid != nil && *st.Ppid == 1 && st.Uid != nil && *st.Uid == 33 && st.Calls == 2 {
			sawFull = true
		}
	}
	if !sawLegacy || !sawFull {
		t.Fatalf("stats = %+v, want legacy row and ppid=1 uid=33 row", stats)
	}

	forks, err := r.Forks(context.Background(), ForkFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(forks) != 1 || forks[0].ParentPid != 1 || forks[0].ChildPid != 7 || forks[0].ChildUid == nil || *forks[0].ChildUid != 33 {
		t.Fatalf("forks = %+v, want only the v4 row with ppid=1 child_pid=7 uid=33", forks)
	}
}

func TestPidCommSeparatesPpidAndUid(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	s, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	base := time.Unix(1_700_000_000, 0).UTC()
	samples := []Sample{
		{Container: "web", CgroupID: 7, Pid: 100, Tid: 100, Ppid: 10, Uid: 0, Comm: "worker", SyscallNr: 0, SyscallName: "read", Calls: 3},
		{Container: "web", CgroupID: 7, Pid: 100, Tid: 100, Ppid: 10, Uid: 1000, Comm: "worker", SyscallNr: 0, SyscallName: "read", Calls: 5},
		{Container: "web", CgroupID: 7, Pid: 100, Tid: 100, Ppid: 1, Uid: 1000, Comm: "worker", SyscallNr: 0, SyscallName: "read", Calls: 7},
	}
	if err := s.Write(base, base, samples, FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	if n := countPidComm(t, s); n != 3 {
		t.Fatalf("pid_comm rows = %d, want 3 distinct (ppid, uid) combinations", n)
	}
}

func TestOpenPreparesWriteQueries(t *testing.T) {
	s, err := Open(t.TempDir()+"/metrics.db", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if len(s.stmts) != len(writeQueries) {
		t.Fatalf("prepared %d statements, want %d", len(s.stmts), len(writeQueries))
	}
	for _, name := range writeQueries {
		if _, err := s.stmts.Get(name); err != nil {
			t.Fatal(err)
		}
	}
	var mode string
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	var fk, busy, syncMode int
	if err := s.db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`PRAGMA busy_timeout`).Scan(&busy); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`PRAGMA synchronous`).Scan(&syncMode); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" || fk != 1 || busy != 5000 || syncMode != 1 {
		t.Fatalf("journal_mode=%s foreign_keys=%d busy_timeout=%d synchronous=%d", mode, fk, busy, syncMode)
	}
}

func TestNegativeRetainRejected(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	if _, err := Open(path, -time.Second); err == nil {
		t.Fatal("Open accepted negative retain")
	}
	s, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.SetRetain(-time.Second); err == nil {
		t.Fatal("SetRetain accepted negative retain")
	}
}

func TestRetentionPrunesStaleContainerUsers(t *testing.T) {
	path := t.TempDir() + "/metrics.db"
	s, err := Open(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	base := time.Unix(1_700_000_000, 0).UTC()
	cid0, cid33 := uint32(0), uint32(33)
	rootName, wwwName := "root", "www-data"
	if err := s.UpsertContainerUsers([]ContainerUser{
		{Container: "gone", Uid: 100000, ContainerUid: &cid0, Username: &rootName},
		{Container: "live", Uid: 100033, ContainerUid: &cid33, Username: &wwwName},
	}, base); err != nil {
		t.Fatal(err)
	}
	if err := s.Write(base, base, []Sample{
		{Container: "gone", CgroupID: 1, Pid: 10, Tid: 10, Ppid: 1, Uid: 100000, Comm: "init", SyscallNr: 0, SyscallName: "read", Calls: 1},
	}, FlushMeta{ContainerCount: 1}); err != nil {
		t.Fatal(err)
	}

	later := base.Add(2 * time.Hour)
	if err := s.Write(later.Add(-time.Second), later, []Sample{
		{Container: "live", CgroupID: 2, Pid: 20, Tid: 20, Ppid: 1, Uid: 100033, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 1},
	}, FlushMeta{ContainerCount: 1}); err != nil {
		t.Fatal(err)
	}

	pruned := s.DrainPrunedUsers()
	if len(pruned) != 1 || pruned[0].Container != "gone" || pruned[0].Uid != 100000 {
		t.Fatalf("pruned = %+v, want [{gone 100000}]", pruned)
	}
	if again := s.DrainPrunedUsers(); len(again) != 0 {
		t.Fatalf("second DrainPrunedUsers = %+v, want empty", again)
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM container_users WHERE container = 'live' AND uid = 100033`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("live container_users count = %d, want 1", count)
	}
}

func countPidComm(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pid_comm`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestStoreOpenAndClosedErrors(t *testing.T) {
	if _, err := Open("", 0); err == nil {
		t.Fatal("Open empty path succeeded")
	}
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(blocker, "metrics.db"), 0); err == nil {
		t.Fatal("Open under regular file succeeded")
	}
	if _, err := Open(dir, 0); err == nil {
		t.Fatal("Open directory succeeded")
	}

	s, err := Open(filepath.Join(dir, "metrics.db"), 0)
	if err != nil {
		t.Fatal(err)
	}
	// Empty UpsertContainerUsers is a no-op.
	if err := s.UpsertContainerUsers(nil, time.Now()); err != nil {
		t.Fatalf("empty UpsertContainerUsers = %v", err)
	}
	// SetRetain valid values.
	if err := s.SetRetain(time.Hour); err != nil {
		t.Fatalf("SetRetain(1h) = %v", err)
	}
	if err := s.SetRetain(0); err != nil {
		t.Fatalf("SetRetain(0) = %v", err)
	}
	// Write with unsorted samples exercising every sort tie-breaker field.
	base := time.Unix(1_700_000_000, 0).UTC()
	samples := []Sample{
		{Container: "web", CgroupID: 1, Pid: 10, Tid: 10, Ppid: 1, Uid: 0, Comm: "b", CgroupPath: "/b", SyscallNr: 2, SyscallName: "open", Calls: 1},
		{Container: "web", CgroupID: 1, Pid: 10, Tid: 10, Ppid: 1, Uid: 0, Comm: "b", CgroupPath: "/b", SyscallNr: 1, SyscallName: "write", Calls: 1},
		{Container: "web", CgroupID: 1, Pid: 10, Tid: 10, Ppid: 1, Uid: 0, Comm: "b", CgroupPath: "/a", SyscallNr: 1, SyscallName: "write", Calls: 1},
		{Container: "web", CgroupID: 1, Pid: 10, Tid: 10, Ppid: 1, Uid: 0, Comm: "a", CgroupPath: "/a", SyscallNr: 1, SyscallName: "write", Calls: 1},
		{Container: "web", CgroupID: 1, Pid: 10, Tid: 10, Ppid: 2, Uid: 1, Comm: "a", CgroupPath: "/a", SyscallNr: 1, SyscallName: "write", Calls: 1},
		{Container: "web", CgroupID: 1, Pid: 10, Tid: 10, Ppid: 2, Uid: 0, Comm: "a", CgroupPath: "/a", SyscallNr: 1, SyscallName: "write", Calls: 1},
		{Container: "app", CgroupID: 2, Pid: 5, Tid: 5, Ppid: 1, Uid: 0, Comm: "a", CgroupPath: "/", SyscallNr: 0, SyscallName: "read", Calls: 1},
	}
	if err := s.Write(base, base, samples, FlushMeta{ContainerCount: 2}); err != nil {
		t.Fatal(err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Write(base, base, samples, FlushMeta{}); err == nil {
		t.Fatal("Write succeeded after Close")
	}
	cid := uint32(0)
	if err := s.UpsertContainerUsers([]ContainerUser{{Container: "web", Uid: 0, ContainerUid: &cid}}, base); err == nil {
		t.Fatal("UpsertContainerUsers succeeded after Close")
	}
	if err := s.Vacuum(); err == nil {
		t.Fatal("Vacuum succeeded after Close")
	}
}
