//go:build linux && (amd64 || arm64 || riscv64)

package agent

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/majestrate/procmon/internal/config"
	"github.com/majestrate/procmon/internal/lxc"
	"github.com/majestrate/procmon/internal/store"
)

func TestReloadSkipsInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"missing.toml":  "",
		"broken.toml":   "db = [\n",
		"zero.toml":     "flush_interval = \"0s\"\n",
		"negative.toml": "retain = \"-1s\"\n",
		"vacuum.toml":   "vacuum_interval = \"-1s\"\n",
		"unknown.toml":  "nope = true\n",
	}
	a := &Agent{
		Discover:      lxc.Discoverer{Prefix: lxc.DefaultPrefix},
		flushEvery:    time.Second,
		discoverEvery: 2 * time.Second,
		vacuumEvery:   time.Hour,
		vacuumOnStart: true,
		dbPath:        "/var/lib/procmon/metrics.db",
	}
	for name, body := range cases {
		path := filepath.Join(dir, name)
		if body != "" {
			if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		a.reload(func() (config.Settings, error) {
			return config.LoadConfig(path)
		}, nil, nil, nil)
		if a.Discover.Prefix != lxc.DefaultPrefix || a.flushEvery != time.Second || a.discoverEvery != 2*time.Second || a.vacuumEvery != time.Hour || !a.vacuumOnStart || a.dbPath != "/var/lib/procmon/metrics.db" {
			t.Fatalf("%s changed running config: prefix %q flush %s discover %s vacuum %s on_start %v db %q", name, a.Discover.Prefix, a.flushEvery, a.discoverEvery, a.vacuumEvery, a.vacuumOnStart, a.dbPath)
		}
	}
}

func TestApplyKeepsRunningConfig(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "metrics.db")
	db, err := store.Open(dbPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	root := cgroupFixture(t)
	a := &Agent{
		Store:         db,
		Discover:      lxc.Discoverer{Root: root, Prefix: lxc.DefaultPrefix},
		dbPath:        dbPath,
		flushEvery:    time.Second,
		discoverEvery: 2 * time.Second,
		vacuumEvery:   24 * time.Hour,
	}
	sample := store.Sample{Container: "c", Comm: "sh", SyscallName: "read", Calls: 1}
	kept := time.Now().Add(-2 * time.Hour)
	if err := db.Write(kept.Add(-time.Second), kept, []store.Sample{sample}, store.FlushMeta{}); err != nil {
		t.Fatal(err)
	}

	badRoot := a.cfg(root)
	badRoot.CgroupRoot = filepath.Join(dir, "missing")
	badRoot.PayloadPrefix = "other."
	badRoot.FlushInterval = 5 * time.Second
	badRoot.Retain = time.Hour
	badRoot.VacuumInterval = time.Minute
	badRoot.VacuumOnStart = true
	if err := a.apply(badRoot); err == nil {
		t.Fatal("expected cgroup root to be rejected")
	}
	if a.Discover.Prefix != lxc.DefaultPrefix || a.flushEvery != time.Second || a.vacuumEvery != 24*time.Hour || a.vacuumOnStart || a.Discover.Root != root {
		t.Fatalf("invalid cgroup root was applied: %+v vacuum %s on_start %v", a.Discover, a.vacuumEvery, a.vacuumOnStart)
	}

	blocked := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(blocked, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	badDB := a.cfg(root)
	badDB.DB = filepath.Join(blocked, "metrics.db")
	badDB.VacuumInterval = time.Minute
	badDB.VacuumOnStart = true
	if err := a.apply(badDB); err == nil {
		t.Fatal("expected database open to fail")
	}
	if a.dbPath != dbPath || a.Store != db || a.vacuumEvery != 24*time.Hour || a.vacuumOnStart {
		t.Fatalf("failed database open changed the store to %q vacuum %s on_start %v", a.dbPath, a.vacuumEvery, a.vacuumOnStart)
	}
	if err := db.Write(time.Now().Add(-time.Second), time.Now(), []store.Sample{sample}, store.FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	if n := countStats(t, dbPath); n != 2 {
		t.Fatalf("failed apply changed retention, rows = %d", n)
	}

	next := a.cfg(root)
	next.PayloadPrefix = "audit."
	next.FlushInterval = 9 * time.Second
	next.DiscoverInterval = 3 * time.Second
	next.Retain = 48 * time.Hour
	next.VacuumInterval = 6 * time.Hour
	next.VacuumOnStart = true
	if err := a.apply(next); err != nil {
		t.Fatal(err)
	}
	if a.Discover.Prefix != "audit." || a.flushEvery != 9*time.Second || a.discoverEvery != 3*time.Second || a.vacuumEvery != 6*time.Hour || !a.vacuumOnStart {
		t.Fatalf("apply did not install intervals and prefix: %+v %s %s vacuum %s on_start %v", a.Discover, a.flushEvery, a.discoverEvery, a.vacuumEvery, a.vacuumOnStart)
	}
	aged := time.Now().Add(-100 * time.Hour)
	if err := db.Write(aged.Add(-time.Second), aged, []store.Sample{sample}, store.FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(time.Now().Add(-time.Second), time.Now(), []store.Sample{sample}, store.FlushMeta{}); err != nil {
		t.Fatal(err)
	}
	if n := countStats(t, dbPath); n != 3 {
		t.Fatalf("syscall_stats rows = %d, want 3 after 48h retain", n)
	}
}

func countStats(t *testing.T, path string) int {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM syscall_stats`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (a *Agent) cfg(root string) config.Settings {
	return config.Settings{
		DB:               a.dbPath,
		FlushInterval:    a.flushEvery,
		DiscoverInterval: a.discoverEvery,
		VacuumInterval:   a.vacuumEvery,
		VacuumOnStart:    a.vacuumOnStart,
		CgroupRoot:       root,
		PayloadPrefix:    a.Discover.Prefix,
	}
}

func TestIntervalTickerDisable(t *testing.T) {
	var v intervalTicker
	v.Reset(time.Hour)
	if v.C == nil {
		t.Fatal("expected a ticker")
	}
	v.Reset(0)
	if v.C != nil {
		t.Fatal("vacuum interval 0 still has a ticker")
	}
	v.Reset(time.Minute)
	if v.C == nil {
		t.Fatal("expected a ticker after re-enabling")
	}
	v.Stop()
	if v.C != nil {
		t.Fatal("stopped ticker still fires")
	}
}

func cgroupFixture(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "cgroup")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cgroup.controllers"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}
