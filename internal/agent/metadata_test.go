//go:build linux && (amd64 || arm64 || riscv64)

package agent

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/majestrate/procmon/internal/bpf"
	"github.com/majestrate/procmon/internal/lxc"
	"github.com/majestrate/procmon/internal/store"
)

func TestToSamplesResolvesSubcgroupsAndUsers(t *testing.T) {
	tmp := t.TempDir()
	cg := filepath.Join(tmp, "cgroup", "lxc.payload.web")
	svc := filepath.Join(cg, "system.slice", "nginx.service")
	if err := os.MkdirAll(svc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(svc, "cgroup.procs"), []byte("555\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	proc := filepath.Join(tmp, "proc")
	etcDir := filepath.Join(proc, "555", "root", "etc")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "555", "uid_map"), []byte("0 100000 65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcDir, "passwd"), []byte("www-data:x:33:33::/var/www:/usr/sbin/nologin\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(tmp, "metrics.db")
	db, err := store.Open(dbPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	cgIno := statIno(t, cg)
	svcIno := statIno(t, svc)

	a := &Agent{
		Store:    db,
		Discover: lxc.Discoverer{Prefix: lxc.DefaultPrefix},
		ProcRoot: proc,
		Known: map[uint64]lxc.Container{
			cgIno: {Name: "web", ID: cgIno, Path: cg},
		},
	}

	now := time.Unix(1_700_000_000, 0).UTC()
	samples := a.toSamples([]bpf.Metric{
		{
			CgroupID:     cgIno,
			LeafCgroupID: svcIno,
			Pid:          555,
			Tid:          555,
			Ppid:         1,
			Uid:          100033,
			Comm:         "nginx",
			Syscall:      0,
			Calls:        7,
		},
	}, now)
	if len(samples) != 1 || samples[0].CgroupPath != "/system.slice/nginx.service" {
		t.Fatalf("samples = %+v, want cgroup_path /system.slice/nginx.service", samples)
	}
	if err := db.Write(now, now.Add(time.Second), samples, store.FlushMeta{ContainerCount: 1}); err != nil {
		t.Fatal(err)
	}

	r, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	uids, err := r.UIDs(context.Background(), store.UIDFilter{Container: "web", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(uids) != 1 || uids[0].Username == nil || *uids[0].Username != "www-data" || uids[0].ContainerUid == nil || *uids[0].ContainerUid != 33 {
		t.Fatalf("uids = %+v, want www-data (container_uid 33)", uids)
	}
}

func TestPersistedUsersRetryPasswdPruneAndPreserveCache(t *testing.T) {
	tmp := t.TempDir()
	cg := filepath.Join(tmp, "cgroup", "lxc.payload.web")
	if err := os.MkdirAll(cg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte("555\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	proc := filepath.Join(tmp, "proc")
	etcDir := filepath.Join(proc, "555", "root", "etc")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "555", "uid_map"), []byte("0 100000 65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	passwdPath := filepath.Join(etcDir, "passwd")
	if err := os.WriteFile(passwdPath, []byte("root:x:0:0::/root:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(tmp, "metrics.db")
	db, err := store.Open(dbPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	cgIno := statIno(t, cg)
	a := &Agent{
		Store:    db,
		Discover: lxc.Discoverer{Prefix: lxc.DefaultPrefix},
		ProcRoot: proc,
		Known:    map[uint64]lxc.Container{cgIno: {Name: "web", ID: cgIno, Path: cg}},
	}
	now := time.Unix(1_700_000_000, 0).UTC()

	// UID 101001 is initially mapped in uid_map but absent from /etc/passwd.
	a.toSamples([]bpf.Metric{{CgroupID: cgIno, LeafCgroupID: cgIno, Pid: 555, Tid: 555, Ppid: 1, Uid: 101001, Comm: "app", Calls: 1}}, now)
	if got := a.persistedUsers[containerUIDKey{cgroupID: cgIno, container: "web", uid: 101001}]; got {
		t.Fatal("expected nameless persistedUsers entry to remain retryable")
	}

	// Adding the user later does not rescan /proc within the retry cooldown.
	if err := os.WriteFile(passwdPath, []byte("root:x:0:0::/root:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a.toSamples([]bpf.Metric{{CgroupID: cgIno, LeafCgroupID: cgIno, Pid: 555, Tid: 555, Ppid: 1, Uid: 101001, Comm: "app", Calls: 1}}, now.Add(time.Second))
	if a.persistedUsers[containerUIDKey{cgroupID: cgIno, container: "web", uid: 101001}] {
		t.Fatal("expected nameless UID retry to stay throttled within cooldown")
	}

	// Once the cooldown elapses, bob is resolved and updates container_users.
	afterCooldown := now.Add(defaultUserRetryInterval)
	a.toSamples([]bpf.Metric{{CgroupID: cgIno, LeafCgroupID: cgIno, Pid: 555, Tid: 555, Ppid: 1, Uid: 101001, Comm: "app", Calls: 1}}, afterCooldown)
	if !a.persistedUsers[containerUIDKey{cgroupID: cgIno, container: "web", uid: 101001}] {
		t.Fatal("expected bob to be marked persisted with username after cooldown")
	}
	samples := a.toSamples([]bpf.Metric{{CgroupID: cgIno, LeafCgroupID: cgIno, Pid: 555, Tid: 555, Ppid: 1, Uid: 101001, Comm: "app", Calls: 1}}, afterCooldown.Add(time.Second))
	if err := db.Write(now, afterCooldown.Add(time.Second), samples, store.FlushMeta{ContainerCount: 1}); err != nil {
		t.Fatal(err)
	}

	// A transient passwd read failure must not wipe cached usernames in memory.
	if err := os.Remove(passwdPath); err != nil {
		t.Fatal(err)
	}
	a.toSamples([]bpf.Metric{{CgroupID: cgIno, LeafCgroupID: cgIno, Pid: 555, Tid: 555, Ppid: 1, Uid: 102002, Comm: "app", Calls: 1}}, afterCooldown.Add(2*time.Second))
	if a.users[cgIno] == nil || a.users[cgIno].ByHostUID[101001].Username != "bob" {
		t.Fatalf("cached bob wiped after transient passwd error: %+v", a.users[cgIno])
	}

	// Pruning a removed cgroup removes its persistedUsers entries.
	a.prunePersistedForCgroup(cgIno)
	if len(a.persistedUsers) != 0 {
		t.Fatalf("persistedUsers not pruned: %+v", a.persistedUsers)
	}

	// forgetPrunedUsers drops only matching (container, uid) entries.
	a.persistedUsers[containerUIDKey{cgroupID: cgIno, container: "web", uid: 101001}] = true
	a.persistedUsers[containerUIDKey{cgroupID: cgIno, container: "web", uid: 100000}] = true
	a.forgetPrunedUsers([]store.ContainerUserKey{{Container: "web", Uid: 101001}})
	if _, ok := a.persistedUsers[containerUIDKey{cgroupID: cgIno, container: "web", uid: 101001}]; ok {
		t.Fatal("forgetPrunedUsers did not drop pruned entry")
	}
	if _, ok := a.persistedUsers[containerUIDKey{cgroupID: cgIno, container: "web", uid: 100000}]; !ok {
		t.Fatal("forgetPrunedUsers dropped unrelated entry")
	}

	// Verify bob was persisted to SQLite.
	r, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	uids, err := r.UIDs(context.Background(), store.UIDFilter{Container: "web", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(uids) != 1 || uids[0].Username == nil || *uids[0].Username != "bob" {
		t.Fatalf("uids = %+v, want bob", uids)
	}
}

func statIno(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t).Ino
}
