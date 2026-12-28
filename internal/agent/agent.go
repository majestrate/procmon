//go:build linux && (amd64 || arm64 || riscv64)

// Package agent scans LXC payloads, drains the kernel aggregates, and writes them.
package agent

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"time"

	"github.com/majestrate/procmon/internal/bpf"
	"github.com/majestrate/procmon/internal/config"
	"github.com/majestrate/procmon/internal/lxc"
	"github.com/majestrate/procmon/internal/store"
	"github.com/majestrate/procmon/internal/syscalls"
)

// Collector is the eBPF collector interface used by Agent.
// *bpf.Collector implements it.
type Collector interface {
	Watch(id uint64) error
	Unwatch(id uint64) error
	SetEpoch(epoch uint32) error
	Attach() error
	Detach()
	Drain() ([]bpf.Metric, error)
	CounterDelta() (bpf.Counters, error)
}

const defaultUserRetryInterval = 5 * time.Minute

// Agent ties cgroup discovery, the BPF collector, and SQLite together.
type Agent struct {
	Collector Collector
	Store     *store.Store
	Discover  lxc.Discoverer
	ProcRoot  string

	Known    map[uint64]lxc.Container
	Epoch    uint32
	Window   time.Time
	OnReady  func()

	subcgroups     map[uint64]map[uint64]string
	users          map[uint64]*lxc.ContainerUsers
	persistedUsers map[containerUIDKey]bool
	userRefreshAt  map[uint64]time.Time
	userRetryEvery time.Duration

	pending       []batch
	dbPath        string
	flushEvery    time.Duration
	discoverEvery time.Duration
	vacuumEvery   time.Duration
	vacuumOnStart bool
}

type containerUIDKey struct {
	cgroupID  uint64
	container string
	uid       uint32
}

type batch struct {
	start   time.Time
	end     time.Time
	samples []store.Sample
	meta    store.FlushMeta
}

// Run attaches the tracepoints and flushes until ctx is cancelled.
// hup rereads configuration through reload. A reload error leaves the
// running configuration unchanged. A cancelled context still attempts one
// last flush and then returns nil.
func (a *Agent) Run(ctx context.Context, cfg config.Settings, hup <-chan os.Signal, reload func() (config.Settings, error)) error {
	if err := a.start(); err != nil {
		return err
	}
	defer a.Collector.Detach()
	a.dbPath = cfg.DB
	a.flushEvery = cfg.FlushInterval
	a.discoverEvery = cfg.DiscoverInterval
	a.vacuumEvery = cfg.VacuumInterval
	a.vacuumOnStart = cfg.VacuumOnStart

	flushTick := time.NewTicker(a.flushEvery)
	defer flushTick.Stop()
	scanTick := time.NewTicker(a.discoverEvery)
	defer scanTick.Stop()
	var vacuum intervalTicker
	vacuum.Reset(a.vacuumEvery)
	defer vacuum.Stop()

	for {
		select {
		case <-ctx.Done():
			if err := a.Flush(time.Now()); err != nil {
				slog.Error("final flush failed", "err", err)
			}
			return nil
		case <-hup:
			a.reload(reload, flushTick, scanTick, &vacuum)
		case now := <-scanTick.C:
			if err := a.reconcile(now); err != nil {
				slog.Error("rescan failed", "err", err)
			}
		case now := <-flushTick.C:
			if err := a.Flush(now); err != nil {
				slog.Error("flush failed", "err", err)
			}
		case <-vacuum.C:
			if err := a.Store.Vacuum(); err != nil {
				slog.Error("vacuum failed", "err", err)
				continue
			}
			slog.Info("vacuumed database", "db", a.dbPath)
		}
	}
}

func (a *Agent) reload(load func() (config.Settings, error), flushTick, scanTick *time.Ticker, vacuum *intervalTicker) {
	next, err := load()
	if err != nil {
		slog.Error("config reload skipped", "err", err)
		return
	}
	if err := a.apply(next); err != nil {
		slog.Error("config reload skipped", "err", err)
		return
	}
	setLogLevel(next.Debug)
	flushTick.Reset(a.flushEvery)
	scanTick.Reset(a.discoverEvery)
	vacuum.Reset(a.vacuumEvery)
	if err := a.reconcile(time.Now()); err != nil {
		slog.Error("rescan failed", "err", err)
	}
	if err := a.Flush(time.Now()); err != nil {
		slog.Error("flush failed", "err", err)
	}
	slog.Info("reloaded configuration",
		"db", a.dbPath,
		"flush_interval", a.flushEvery.String(),
		"discover_interval", a.discoverEvery.String(),
		"vacuum_interval", a.vacuumEvery.String(),
		"vacuum_on_start", a.vacuumOnStart,
		"retain", next.Retain.String(),
		"payload_prefix", a.Discover.Prefix,
	)
}

// intervalTicker is a time.Ticker that can be turned off. A nil C never fires,
// which is how vacuum_interval 0 disables vacuum.
type intervalTicker struct {
	t *time.Ticker
	C <-chan time.Time
}

func (v *intervalTicker) Reset(d time.Duration) {
	if d <= 0 {
		v.Stop()
		return
	}
	if v.t == nil {
		v.t = time.NewTicker(d)
		v.C = v.t.C
		return
	}
	v.t.Reset(d)
}

func (v *intervalTicker) Stop() {
	if v.t == nil {
		return
	}
	v.t.Stop()
	v.t = nil
	v.C = nil
}

// apply installs cfg. On error the previous configuration is still in effect.
func (a *Agent) apply(cfg config.Settings) error {
	var opened *store.Store
	if cfg.DB != a.dbPath {
		s, err := store.Open(cfg.DB, cfg.Retain)
		if err != nil {
			return err
		}
		opened = s
	}
	root, err := lxc.ResolveRoot(cfg.CgroupRoot)
	if err != nil {
		if opened != nil {
			_ = opened.Close()
		}
		return err
	}
	if opened != nil {
		if err := a.Flush(time.Now()); err != nil {
			_ = opened.Close()
			return err
		}
		old := a.Store
		a.Store = opened
		a.dbPath = cfg.DB
		a.persistedUsers = nil
		_ = old.Close()
	} else {
		if err := a.Store.SetRetain(cfg.Retain); err != nil {
			return err
		}
	}
	a.Discover.Root = root
	a.Discover.Prefix = cfg.PayloadPrefix
	a.flushEvery = cfg.FlushInterval
	a.discoverEvery = cfg.DiscoverInterval
	a.vacuumEvery = cfg.VacuumInterval
	a.vacuumOnStart = cfg.VacuumOnStart
	return nil
}

func setLogLevel(debug bool) {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
}

func (a *Agent) start() error {
	found, err := a.Discover.Scan()
	if err != nil {
		return err
	}
	for id := range found {
		if err := a.Collector.Watch(id); err != nil {
			return err
		}
	}
	a.Epoch = 1
	if err := a.Collector.SetEpoch(a.Epoch); err != nil {
		return err
	}
	if err := a.Collector.Attach(); err != nil {
		return err
	}
	a.Known = found
	a.Window = time.Now()
	for _, c := range found {
		a.refreshContainerMetadata(c, a.Window)
	}
	logContainers(found)
	if a.OnReady != nil {
		a.OnReady()
	}
	return nil
}

func (a *Agent) reconcile(now time.Time) error {
	found, err := a.Discover.Scan()
	if err != nil {
		return err
	}
	added, removed, renamed := lxc.Changed(a.Known, found)
	if len(added) == 0 && len(removed) == 0 && !renamed {
		return nil
	}
	if len(added) == 0 && len(removed) == 0 {
		a.Known = found
		return nil
	}
	// Drain before the id set changes so a reused cgroup id cannot merge
	// two containers into one aggregate key.
	if err := a.Flush(now); err != nil {
		return err
	}
	for _, id := range removed {
		if err := a.Collector.Unwatch(id); err != nil {
			return err
		}
		delete(a.subcgroups, id)
		delete(a.users, id)
		delete(a.userRefreshAt, id)
		a.prunePersistedForCgroup(id)
	}
	for _, id := range added {
		if err := a.Collector.Watch(id); err != nil {
			return err
		}
	}
	a.Epoch++
	if a.Epoch == 0 {
		a.Epoch = 1
	}
	if err := a.Collector.SetEpoch(a.Epoch); err != nil {
		return err
	}
	a.Known = found
	for _, id := range added {
		a.refreshContainerMetadata(found[id], now)
	}
	slog.Info("lxc container set changed", "added", len(added), "removed", len(removed), "epoch", a.Epoch)
	logContainers(found)
	return nil
}

// Flush moves the in-kernel aggregates into SQLite.
// A failed write stays queued and is retried on the next flush.
func (a *Agent) Flush(now time.Time) error {
	if err := a.writePending(); err != nil {
		return err
	}
	if now.Before(a.Window) {
		now = a.Window
	}
	metrics, err := a.Collector.Drain()
	if err != nil {
		return err
	}
	delta, err := a.Collector.CounterDelta()
	if err != nil {
		slog.Warn("reading bpf counters", "err", err)
	}
	samples := a.toSamples(metrics, now)
	var calls, errors uint64
	for _, sm := range samples {
		calls += sm.Calls
		errors += sm.Errors
	}
	a.pending = append(a.pending, batch{
		start:   a.Window,
		end:     now,
		samples: samples,
		meta: store.FlushMeta{
			ContainerCount: len(a.Known),
			Dropped:        delta.Dropped,
			Walks:          delta.Walks,
		},
	})
	a.Window = now
	if err := a.writePending(); err != nil {
		return err
	}
	slog.Info("flushed syscall aggregates",
		"rows", len(samples),
		"calls", calls,
		"errors", errors,
		"dropped", delta.Dropped,
		"walks", delta.Walks,
		"containers", len(a.Known),
	)
	return nil
}

func (a *Agent) writePending() error {
	for len(a.pending) > 0 {
		b := a.pending[0]
		if err := a.Store.Write(b.start, b.end, b.samples, b.meta); err != nil {
			return err
		}
		a.pending = a.pending[1:]
		a.forgetPrunedUsers(a.Store.DrainPrunedUsers())
	}
	return nil
}

func (a *Agent) prunePersistedForCgroup(cgroupID uint64) {
	for k := range a.persistedUsers {
		if k.cgroupID == cgroupID {
			delete(a.persistedUsers, k)
		}
	}
}

func (a *Agent) forgetPrunedUsers(pruned []store.ContainerUserKey) {
	if len(pruned) == 0 || len(a.persistedUsers) == 0 {
		return
	}
	dropped := make(map[store.ContainerUserKey]struct{}, len(pruned))
	for _, u := range pruned {
		dropped[u] = struct{}{}
	}
	for k := range a.persistedUsers {
		if _, ok := dropped[store.ContainerUserKey{Container: k.container, Uid: k.uid}]; ok {
			delete(a.persistedUsers, k)
		}
	}
}

func (a *Agent) refreshContainerMetadata(c lxc.Container, now time.Time) {
	if a.subcgroups == nil {
		a.subcgroups = make(map[uint64]map[uint64]string)
	}
	if subs, err := lxc.ScanSubcgroups(c.Path, a.Discover.Prefix); err != nil {
		slog.Debug("scan container subcgroups", "container", c.Name, "err", err)
	} else {
		a.subcgroups[c.ID] = subs
	}
	cu, err := lxc.ResolveUsers(c.Path, a.Discover.Prefix, a.ProcRoot)
	if err != nil {
		slog.Debug("resolve container users", "container", c.Name, "err", err)
		return
	}
	if cu.PasswdErr != nil {
		slog.Debug("read container passwd", "container", c.Name, "err", cu.PasswdErr)
	}
	if a.users == nil {
		a.users = make(map[uint64]*lxc.ContainerUsers)
	}
	a.recordUserRefresh(c.ID, now)
	if existing := a.users[c.ID]; existing != nil && cu.PasswdErr != nil && len(existing.ByHostUID) > 0 {
		existing.Map = cu.Map
		return
	}
	a.users[c.ID] = cu
	if a.Store == nil || len(cu.ByHostUID) == 0 {
		return
	}
	batch := make([]store.ContainerUser, 0, len(cu.ByHostUID))
	for _, entry := range cu.ByHostUID {
		cid := entry.ContainerUID
		uname := entry.Username
		batch = append(batch, store.ContainerUser{
			Container:    c.Name,
			Uid:          entry.HostUID,
			ContainerUid: &cid,
			Username:     &uname,
		})
	}
	if err := a.Store.UpsertContainerUsers(batch, now); err != nil {
		slog.Warn("upsert container users", "container", c.Name, "err", err)
		return
	}
	if a.persistedUsers == nil {
		a.persistedUsers = make(map[containerUIDKey]bool)
	}
	for _, u := range batch {
		hasName := u.Username != nil && *u.Username != ""
		a.persistedUsers[containerUIDKey{cgroupID: c.ID, container: u.Container, uid: u.Uid}] = hasName
	}
}

func (a *Agent) toSamples(metrics []bpf.Metric, now time.Time) []store.Sample {
	out := make([]store.Sample, 0, len(metrics))
	refreshedCgroups := make(map[uint64]bool)
	refreshedUsers := make(map[uint64]bool)
	var newUsers []store.ContainerUser
	var newUserKeys []containerUIDKey
	queuedUsers := make(map[containerUIDKey]struct{})

	for _, m := range metrics {
		if m.Calls == 0 && m.Errors == 0 && m.TotalNs == 0 {
			continue
		}
		name := fmt.Sprintf("cgroup:%d", m.CgroupID)
		c, known := a.Known[m.CgroupID]
		if known {
			name = c.Name
		}

		cgPath := a.resolveCgroupPath(c, known, m.CgroupID, m.LeafCgroupID, refreshedCgroups)
		if known {
			if u, key, ok := a.resolveUserForFlush(c, m.Uid, now, refreshedUsers, queuedUsers); ok {
				newUsers = append(newUsers, u)
				newUserKeys = append(newUserKeys, key)
			}
		}

		out = append(out, store.Sample{
			Container:   name,
			CgroupID:    m.CgroupID,
			Pid:         m.Pid,
			Tid:         m.Tid,
			Ppid:        m.Ppid,
			Uid:         m.Uid,
			Comm:        m.Comm,
			CgroupPath:  cgPath,
			SyscallNr:   m.Syscall,
			SyscallName: syscalls.Name(m.Syscall),
			Calls:       m.Calls,
			Errors:      m.Errors,
			TotalNs:     m.TotalNs,
		})
	}

	if len(newUsers) > 0 && a.Store != nil {
		if err := a.Store.UpsertContainerUsers(newUsers, now); err != nil {
			slog.Warn("upsert container users", "err", err)
		} else {
			if a.persistedUsers == nil {
				a.persistedUsers = make(map[containerUIDKey]bool)
			}
			for i, u := range newUsers {
				hasName := u.Username != nil && *u.Username != ""
				a.persistedUsers[newUserKeys[i]] = hasName
			}
		}
	}
	return out
}

func (a *Agent) resolveCgroupPath(c lxc.Container, known bool, cgroupID, leafID uint64, refreshed map[uint64]bool) string {
	if leafID == 0 {
		return ""
	}
	if subs := a.subcgroups[cgroupID]; subs != nil {
		if p, ok := subs[leafID]; ok {
			return p
		}
	}
	if known && !refreshed[cgroupID] {
		refreshed[cgroupID] = true
		if subs, err := lxc.ScanSubcgroups(c.Path, a.Discover.Prefix); err == nil {
			if a.subcgroups == nil {
				a.subcgroups = make(map[uint64]map[uint64]string)
			}
			a.subcgroups[cgroupID] = subs
			if p, ok := subs[leafID]; ok {
				return p
			}
		}
	}
	if leafID == cgroupID {
		return "/"
	}
	return ""
}

func (a *Agent) recordUserRefresh(cgroupID uint64, now time.Time) {
	if a.userRefreshAt == nil {
		a.userRefreshAt = make(map[uint64]time.Time)
	}
	a.userRefreshAt[cgroupID] = now
}

func (a *Agent) userRetryInterval() time.Duration {
	if a.userRetryEvery > 0 {
		return a.userRetryEvery
	}
	return defaultUserRetryInterval
}

func (a *Agent) resolveUserForFlush(c lxc.Container, hostUID uint32, now time.Time, refreshed map[uint64]bool, queued map[containerUIDKey]struct{}) (store.ContainerUser, containerUIDKey, bool) {
	key := containerUIDKey{cgroupID: c.ID, container: c.Name, uid: hostUID}
	hasPersistedName, alreadyPersisted := a.persistedUsers[key]
	if alreadyPersisted && hasPersistedName {
		return store.ContainerUser{}, containerUIDKey{}, false
	}
	if _, ok := queued[key]; ok {
		return store.ContainerUser{}, containerUIDKey{}, false
	}
	cu := a.users[c.ID]
	hasNamed := false
	if cu != nil {
		_, hasNamed = cu.ByHostUID[hostUID]
	}
	shouldRefresh := !hasNamed && !refreshed[c.ID]
	if shouldRefresh && cu != nil && alreadyPersisted {
		if last, ok := a.userRefreshAt[c.ID]; ok && now.Sub(last) < a.userRetryInterval() {
			shouldRefresh = false
		}
	}
	if shouldRefresh {
		refreshed[c.ID] = true
		a.recordUserRefresh(c.ID, now)
		if fresh, err := lxc.ResolveUsers(c.Path, a.Discover.Prefix, a.ProcRoot); err == nil {
			if a.users == nil {
				a.users = make(map[uint64]*lxc.ContainerUsers)
			}
			if cu != nil && fresh.PasswdErr != nil && len(cu.ByHostUID) > 0 {
				cu.Map = fresh.Map
			} else {
				a.users[c.ID] = fresh
				cu = fresh
			}
		}
	}
	cid, uname, ok := cu.Lookup(hostUID)
	if !ok {
		return store.ContainerUser{}, containerUIDKey{}, false
	}
	if alreadyPersisted && uname == "" {
		return store.ContainerUser{}, containerUIDKey{}, false
	}
	queued[key] = struct{}{}
	u := store.ContainerUser{
		Container:    c.Name,
		Uid:          hostUID,
		ContainerUid: &cid,
	}
	if uname != "" {
		u.Username = &uname
	}
	return u, key, true
}

func logContainers(found map[uint64]lxc.Container) {
	if len(found) == 0 {
		slog.Info("no lxc payload cgroups found")
		return
	}
	names := make([]string, 0, len(found))
	for _, c := range found {
		names = append(names, c.Name)
		slog.Debug("lxc payload", "name", c.Name, "cgroup_id", c.ID, "path", c.Path)
	}
	slices.Sort(names)
	slog.Info("watching lxc containers", "count", len(names), "containers", names)
}
