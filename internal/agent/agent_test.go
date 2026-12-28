//go:build linux && (amd64 || arm64 || riscv64)

package agent

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/majestrate/procmon/internal/bpf"
	"github.com/majestrate/procmon/internal/config"
	"github.com/majestrate/procmon/internal/lxc"
	"github.com/majestrate/procmon/internal/store"
)

type fakeCollector struct {
	mu          sync.Mutex
	watched     map[uint64]bool
	epochs      []uint32
	attached    int
	detached    int
	metrics     []bpf.Metric
	counters    bpf.Counters
	watchErr    error
	unwatchErr  error
	epochErr    error
	attachErr   error
	drainErr    error
	counterErr  error
	drainCalled chan struct{}
}

func newFakeCollector() *fakeCollector {
	return &fakeCollector{watched: make(map[uint64]bool)}
}

func (f *fakeCollector) Watch(id uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.watchErr != nil {
		return f.watchErr
	}
	f.watched[id] = true
	return nil
}

func (f *fakeCollector) Unwatch(id uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unwatchErr != nil {
		return f.unwatchErr
	}
	delete(f.watched, id)
	return nil
}

func (f *fakeCollector) SetEpoch(epoch uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.epochErr != nil {
		return f.epochErr
	}
	f.epochs = append(f.epochs, epoch)
	return nil
}

func (f *fakeCollector) Attach() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.attachErr != nil {
		return f.attachErr
	}
	f.attached++
	return nil
}

func (f *fakeCollector) Detach() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.detached++
}

func (f *fakeCollector) Drain() ([]bpf.Metric, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.drainCalled != nil {
		select {
		case f.drainCalled <- struct{}{}:
		default:
		}
	}
	if f.drainErr != nil {
		return nil, f.drainErr
	}
	out := f.metrics
	f.metrics = nil
	return out, nil
}

func (f *fakeCollector) CounterDelta() (bpf.Counters, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.counterErr != nil {
		return bpf.Counters{}, f.counterErr
	}
	c := f.counters
	f.counters = bpf.Counters{}
	return c, nil
}

func TestStartAndLogContainers(t *testing.T) {
	root := cgroupFixture(t)
	dbPath := filepath.Join(t.TempDir(), "metrics.db")
	db, err := store.Open(dbPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Empty root starts cleanly with zero containers and triggers OnReady.
	coll := newFakeCollector()
	ready := false
	a := &Agent{
		Collector: coll,
		Store:     db,
		Discover:  lxc.Discoverer{Root: root, Prefix: lxc.DefaultPrefix},
		OnReady:   func() { ready = true },
	}
	if err := a.start(); err != nil {
		t.Fatal(err)
	}
	if !ready || coll.attached != 1 || a.Epoch != 1 || len(a.Known) != 0 {
		t.Fatalf("empty start: ready=%v attached=%d epoch=%d known=%v", ready, coll.attached, a.Epoch, a.Known)
	}

	// Add a container with metadata and verify start watches and refreshes metadata.
	cg := filepath.Join(root, "lxc.payload.web")
	if err := os.MkdirAll(cg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte("42\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	proc := filepath.Join(t.TempDir(), "proc")
	etc := filepath.Join(proc, "42", "root", "etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "42", "uid_map"), []byte("0 100000 65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etc, "passwd"), []byte("root:x:0:0::/root:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	coll2 := newFakeCollector()
	a2 := &Agent{
		Collector: coll2,
		Store:     db,
		Discover:  lxc.Discoverer{Root: root, Prefix: lxc.DefaultPrefix},
		ProcRoot:  proc,
	}
	if err := a2.start(); err != nil {
		t.Fatal(err)
	}
	cgIno := statIno(t, cg)
	if !coll2.watched[cgIno] || len(a2.Known) != 1 || !a2.persistedUsers[containerUIDKey{cgroupID: cgIno, container: "web", uid: 100000}] {
		t.Fatalf("start with container: watched=%v known=%v persisted=%v", coll2.watched, a2.Known, a2.persistedUsers)
	}

	// Error paths in start: empty root, Watch error, SetEpoch error, Attach error.
	if err := (&Agent{Collector: newFakeCollector()}).start(); err == nil {
		t.Fatal("start with empty Discover.Root succeeded")
	}
	wErr := newFakeCollector()
	wErr.watchErr = errors.New("watch fail")
	if err := (&Agent{Collector: wErr, Discover: lxc.Discoverer{Root: root}}).start(); err == nil {
		t.Fatal("start ignored Watch error")
	}
	eErr := newFakeCollector()
	eErr.epochErr = errors.New("epoch fail")
	if err := (&Agent{Collector: eErr, Discover: lxc.Discoverer{Root: root}}).start(); err == nil {
		t.Fatal("start ignored SetEpoch error")
	}
	atErr := newFakeCollector()
	atErr.attachErr = errors.New("attach fail")
	if err := (&Agent{Collector: atErr, Discover: lxc.Discoverer{Root: root}}).start(); err == nil {
		t.Fatal("start ignored Attach error")
	}
}

func TestReconcileAddRemoveRenameAndErrors(t *testing.T) {
	root := cgroupFixture(t)
	cgWeb := filepath.Join(root, "lxc.payload.web")
	if err := os.MkdirAll(cgWeb, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(t.TempDir(), "metrics.db")
	db, err := store.Open(dbPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	coll := newFakeCollector()
	a := &Agent{
		Collector: coll,
		Store:     db,
		Discover:  lxc.Discoverer{Root: root, Prefix: lxc.DefaultPrefix},
	}
	if err := a.start(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(time.Second)

	// No changes is a no-op.
	if err := a.reconcile(now); err != nil {
		t.Fatal(err)
	}
	if a.Epoch != 1 {
		t.Fatalf("epoch changed with no container changes: %d", a.Epoch)
	}

	// Rename-only updates Known without bumping epoch or flushing.
	webIno := statIno(t, cgWeb)
	a.Known[webIno] = lxc.Container{ID: webIno, Name: "web-old", Path: cgWeb}
	if err := a.reconcile(now); err != nil {
		t.Fatal(err)
	}
	if a.Known[webIno].Name != "web" || a.Epoch != 1 {
		t.Fatalf("rename reconcile: known=%+v epoch=%d", a.Known, a.Epoch)
	}

	// Add db, remove web, and test uint32 epoch wraparound from MaxUint32 -> 1.
	cgDB := filepath.Join(root, "lxc.payload.db")
	if err := os.MkdirAll(cgDB, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(cgWeb); err != nil {
		t.Fatal(err)
	}
	a.Epoch = math.MaxUint32
	a.persistedUsers = map[containerUIDKey]bool{{cgroupID: webIno, container: "web", uid: 100000}: true}
	if err := a.reconcile(now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	dbIno := statIno(t, cgDB)
	if coll.watched[webIno] || !coll.watched[dbIno] || a.Epoch != 1 || len(a.persistedUsers) != 0 {
		t.Fatalf("reconcile add/remove: watched=%v epoch=%d persisted=%v", coll.watched, a.Epoch, a.persistedUsers)
	}

	// Error paths in reconcile: Scan error, Flush error, Unwatch error, Watch error, SetEpoch error.
	savedRoot := a.Discover.Root
	a.Discover.Root = ""
	if err := a.reconcile(now); err == nil {
		t.Fatal("reconcile ignored Scan error")
	}
	a.Discover.Root = savedRoot

	cgApp := filepath.Join(root, "lxc.payload.app")
	if err := os.MkdirAll(cgApp, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(cgDB); err != nil {
		t.Fatal(err)
	}

	coll.drainErr = errors.New("drain fail")
	if err := a.reconcile(now); err == nil {
		t.Fatal("reconcile ignored Flush error")
	}
	coll.drainErr = nil

	coll.unwatchErr = errors.New("unwatch fail")
	if err := a.reconcile(now); err == nil {
		t.Fatal("reconcile ignored Unwatch error")
	}
	coll.unwatchErr = nil

	coll.watchErr = errors.New("watch fail")
	if err := a.reconcile(now); err == nil {
		t.Fatal("reconcile ignored Watch error")
	}
	coll.watchErr = nil

	coll.epochErr = errors.New("epoch fail")
	if err := a.reconcile(now); err == nil {
		t.Fatal("reconcile ignored SetEpoch error")
	}
	coll.epochErr = nil
}

func TestFlushRetryPendingAndEdgeCases(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "metrics.db")
	db, err := store.Open(dbPath, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	coll := newFakeCollector()
	t0 := time.Unix(1_700_000_000, 0).UTC()
	a := &Agent{
		Collector: coll,
		Store:     db,
		Window:    t0,
		Known:     map[uint64]lxc.Container{7: {ID: 7, Name: "web", Path: filepath.Join(dir, "missing")}},
	}

	// Flush with now < Window clamps now, CounterDelta error is non-fatal, and zero-count metrics are skipped.
	coll.counterErr = errors.New("counter error")
	coll.metrics = []bpf.Metric{
		{CgroupID: 7, Calls: 0, Errors: 0, TotalNs: 0},
		{CgroupID: 7, LeafCgroupID: 0, Pid: 10, Tid: 10, Ppid: 1, Uid: 0, Comm: "sh", Syscall: 0, Calls: 2},
		{CgroupID: 99, LeafCgroupID: 99, Pid: 11, Tid: 11, Ppid: 1, Uid: 0, Comm: "unk", Syscall: 0, Calls: 3},
		{CgroupID: 99, LeafCgroupID: 100, Pid: 12, Tid: 12, Ppid: 1, Uid: 0, Comm: "unk2", Syscall: 0, Calls: 1},
	}
	if err := a.Flush(t0.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !a.Window.Equal(t0) || countStats(t, dbPath) != 3 {
		t.Fatalf("flush after clamp: window=%v rows=%d", a.Window, countStats(t, dbPath))
	}

	// Close store so writePending fails and queues the batch; subsequent Flush retries pending and fails until store is replaced.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	coll.counterErr = nil
	coll.metrics = []bpf.Metric{{CgroupID: 7, LeafCgroupID: 7, Pid: 10, Tid: 10, Ppid: 1, Uid: 0, Comm: "sh", Syscall: 1, Calls: 5}}
	if err := a.Flush(t0.Add(time.Minute)); err == nil {
		t.Fatal("Flush succeeded with closed store")
	}
	if len(a.pending) != 1 {
		t.Fatalf("pending = %d, want 1", len(a.pending))
	}
	if err := a.Flush(t0.Add(2 * time.Minute)); err == nil {
		t.Fatal("second Flush succeeded with closed store")
	}

	// Reopen store and retry Flush; queued batch drains into SQLite.
	db2, err := store.Open(dbPath, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	a.Store = db2
	if err := a.Flush(t0.Add(2 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(a.pending) != 0 || countStats(t, dbPath) != 4 {
		t.Fatalf("after retry: pending=%d rows=%d", len(a.pending), countStats(t, dbPath))
	}
}

func TestRunLoopReloadVacuumAndShutdown(t *testing.T) {
	dir := t.TempDir()
	root := cgroupFixture(t)
	dbPath := filepath.Join(dir, "metrics.db")
	dbPath2 := filepath.Join(dir, "metrics2.db")
	db, err := store.Open(dbPath, 0)
	if err != nil {
		t.Fatal(err)
	}

	coll := newFakeCollector()
	coll.drainCalled = make(chan struct{}, 16)
	a := &Agent{
		Collector: coll,
		Store:     db,
		Discover:  lxc.Discoverer{Root: root, Prefix: lxc.DefaultPrefix},
	}
	cfg := config.Settings{
		DB:               dbPath,
		CgroupRoot:       root,
		PayloadPrefix:    lxc.DefaultPrefix,
		FlushInterval:    15 * time.Millisecond,
		DiscoverInterval: 15 * time.Millisecond,
		VacuumInterval:   20 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	hup := make(chan os.Signal, 2)
	reloaded := make(chan int, 2)
	var reloadIdx int
	reloadFn := func() (config.Settings, error) {
		reloadIdx++
		defer func() { reloaded <- reloadIdx }()
		if reloadIdx == 1 {
			// First reload switches DB path and enables debug.
			next := cfg
			next.DB = dbPath2
			next.Debug = true
			next.VacuumInterval = 0
			return next, nil
		}
		// Second reload fails apply (invalid cgroup root).
		bad := cfg
		bad.DB = dbPath2
		bad.CgroupRoot = filepath.Join(dir, "no-such-cgroup")
		return bad, nil
	}

	done := make(chan error, 1)
	go func() {
		done <- a.Run(ctx, cfg, hup, reloadFn)
	}()

	// Wait for at least one periodic flush and give vacuum ticker time to fire before reload.
	select {
	case <-coll.drainCalled:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for periodic flush")
	}
	hup <- syscall.SIGHUP
	select {
	case <-reloaded:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first reload")
	}
	hup <- syscall.SIGHUP
	select {
	case <-reloaded:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for second reload")
	}
	// Wait for one more flush after reloadFn returns so apply() has definitely finished before cancel().
	select {
	case <-coll.drainCalled:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for post-reload flush")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not exit on cancel")
	}
	if coll.detached == 0 {
		t.Fatal("Run did not detach collector on exit")
	}
	if a.dbPath != dbPath2 {
		t.Fatalf("dbPath = %q, want %q after reload", a.dbPath, dbPath2)
	}
	if a.Store != nil {
		_ = a.Store.Close()
	}
	// Restore default info log level.
	setLogLevel(false)
}

func TestRunReturnsStartError(t *testing.T) {
	coll := newFakeCollector()
	coll.attachErr = errors.New("attach denied")
	a := &Agent{
		Collector: coll,
		Discover:  lxc.Discoverer{Root: cgroupFixture(t)},
	}
	cfg := config.Settings{FlushInterval: time.Second, DiscoverInterval: time.Second}
	if err := a.Run(context.Background(), cfg, nil, nil); err == nil {
		t.Fatal("Run succeeded despite start error")
	}
}

func TestApplyDBSwitchRollbackAndMetadataEdgeCases(t *testing.T) {
	dir := t.TempDir()
	root := cgroupFixture(t)
	dbPath1 := filepath.Join(dir, "db1.db")
	dbPath2 := filepath.Join(dir, "db2.db")
	db1, err := store.Open(dbPath1, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer db1.Close()

	coll := newFakeCollector()
	a := &Agent{
		Collector: coll,
		Store:     db1,
		Discover:  lxc.Discoverer{Root: root, Prefix: lxc.DefaultPrefix},
		dbPath:    dbPath1,
	}

	// Switching DB when CgroupRoot fails must close newly opened DB and return error.
	badRoot := config.Settings{DB: dbPath2, CgroupRoot: filepath.Join(dir, "missing"), FlushInterval: time.Second, DiscoverInterval: time.Second}
	if err := a.apply(badRoot); err == nil || a.dbPath != dbPath1 {
		t.Fatalf("apply badRoot: err=%v dbPath=%q", err, a.dbPath)
	}

	// Switching DB when Flush fails must close newly opened DB and keep old store.
	coll.drainErr = errors.New("drain fail")
	switchDB := config.Settings{DB: dbPath2, CgroupRoot: root, FlushInterval: time.Second, DiscoverInterval: time.Second}
	if err := a.apply(switchDB); err == nil || a.dbPath != dbPath1 {
		t.Fatalf("apply switchDB flush fail: err=%v dbPath=%q", err, a.dbPath)
	}
	coll.drainErr = nil

	// Negative retain fails SetRetain.
	negRetain := config.Settings{DB: dbPath1, CgroupRoot: root, Retain: -time.Second, FlushInterval: time.Second, DiscoverInterval: time.Second}
	if err := a.apply(negRetain); err == nil {
		t.Fatal("apply accepted negative retain")
	}

	// refreshContainerMetadata edge cases: error scanning subcgroups, passwdErr preserving cache, nil store, closed store.
	cg := filepath.Join(root, "lxc.payload.web")
	if err := os.MkdirAll(cg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte("77\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	proc := filepath.Join(dir, "proc")
	etc := filepath.Join(proc, "77", "root", "etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "77", "uid_map"), []byte("0 100000 65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etc, "passwd"), []byte("root:x:0:0::/root:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cgIno := statIno(t, cg)
	c := lxc.Container{ID: cgIno, Name: "web", Path: cg}
	a.ProcRoot = proc
	a.Known = map[uint64]lxc.Container{cgIno: c}
	now := time.Unix(1_700_000_000, 0).UTC()

	// Empty path triggers ScanSubcgroups and ResolveUsers errors cleanly.
	a.refreshContainerMetadata(lxc.Container{ID: 1, Name: "empty", Path: ""}, now)

	// Normal refresh populates cache and DB.
	a.refreshContainerMetadata(c, now)
	if a.users[cgIno] == nil || a.users[cgIno].ByHostUID[100000].Username != "root" {
		t.Fatalf("refresh failed: %+v", a.users[cgIno])
	}

	// Removing passwd causes PasswdErr; existing cached ByHostUID is preserved.
	if err := os.Remove(filepath.Join(etc, "passwd")); err != nil {
		t.Fatal(err)
	}
	a.refreshContainerMetadata(c, now.Add(time.Second))
	if a.users[cgIno].ByHostUID[100000].Username != "root" {
		t.Fatalf("existing cache lost after PasswdErr: %+v", a.users[cgIno])
	}

	// Duplicate UID in same toSamples batch hits queued[key] branch.
	a.persistedUsers = nil
	a.toSamples([]bpf.Metric{
		{CgroupID: cgIno, LeafCgroupID: cgIno, Pid: 77, Tid: 77, Ppid: 1, Uid: 100000, Comm: "sh", Calls: 1},
		{CgroupID: cgIno, LeafCgroupID: cgIno, Pid: 77, Tid: 78, Ppid: 1, Uid: 100000, Comm: "sh", Calls: 2},
	}, now.Add(2*time.Second))

	// Nil store in refreshContainerMetadata returns cleanly after updating cache.
	a.Store = nil
	a.users = nil
	if err := os.WriteFile(filepath.Join(etc, "passwd"), []byte("root:x:0:0::/root:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a.refreshContainerMetadata(c, now.Add(3*time.Second))
	if a.users[cgIno] == nil {
		t.Fatal("expected users cache populated even with nil store")
	}

	// Closed store logs warning cleanly on upsert in refreshContainerMetadata and toSamples.
	closedDB, err := store.Open(filepath.Join(dir, "closed.db"), 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = closedDB.Close()
	a.Store = closedDB
	a.persistedUsers = nil
	a.refreshContainerMetadata(c, now.Add(4*time.Second))
	a.toSamples([]bpf.Metric{{CgroupID: cgIno, LeafCgroupID: cgIno, Pid: 77, Tid: 77, Ppid: 1, Uid: 100000, Comm: "sh", Calls: 1}}, now.Add(5*time.Second))
}
