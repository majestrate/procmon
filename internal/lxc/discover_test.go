//go:build linux && (amd64 || arm64)

package lxc

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestScanPayloads(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{
		"lxc.payload.web/init.scope",
		"lxc.payload.db",
		"lxc.monitor.host/child",
		"system.slice/docker-abc.scope",
		"user.slice/user-1000.slice/lxc.payload.app",
		"lxc.payload.outer/lxc.payload.inner",
		"lxc.payload.",
	} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	got, err := (Discoverer{Root: root, Prefix: DefaultPrefix}).Scan()
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(got))
	seen := map[uint64]string{}
	for id, c := range got {
		if id == 0 || c.ID != id {
			t.Fatalf("bad id %+v", c)
		}
		if prev, ok := seen[id]; ok {
			t.Fatalf("duplicate id %d for %s and %s", id, prev, c.Name)
		}
		seen[id] = c.Name
		names = append(names, c.Name)
	}
	slices.Sort(names)
	want := []string{"app", "db", "inner", "outer", "web"}
	if !slices.Equal(names, want) {
		t.Fatalf("names = %v, want %v", names, want)
	}
}

func TestScanMissingRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "missing")
	got, err := (Discoverer{Root: root}).Scan()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("got %v, want empty result", got)
	}
}

func TestChanged(t *testing.T) {
	a := Container{Name: "a", ID: 1}
	b := Container{Name: "b", ID: 2}
	prev := map[uint64]Container{1: a, 2: b}
	next := map[uint64]Container{2: {Name: "bee", ID: 2}, 3: {Name: "c", ID: 3}}
	added, removed, renamed := Changed(prev, next)
	slices.Sort(added)
	slices.Sort(removed)
	if !slices.Equal(added, []uint64{3}) || !slices.Equal(removed, []uint64{1}) || !renamed {
		t.Fatalf("added %v removed %v renamed %v", added, removed, renamed)
	}
}

func TestHostCgroupScan(t *testing.T) {
	root, err := ResolveRoot("/sys/fs/cgroup")
	if err != nil {
		t.Skip(err)
	}
	found, err := (Discoverer{Root: root, Prefix: DefaultPrefix}).Scan()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("root %s payloads %d", root, len(found))
	for _, c := range found {
		if c.ID == 0 || c.Name == "" || c.Path == "" {
			t.Fatalf("incomplete container %+v", c)
		}
		t.Log(c.Name, c.ID, c.Path)
	}
}

func TestResolveRootRejectsPlainDir(t *testing.T) {
	_, err := ResolveRoot(t.TempDir())
	if err == nil {
		t.Fatal("expected an error for a directory that is not cgroup v2")
	}
}

func TestDisambiguateAvoidsExistingSuffixedName(t *testing.T) {
	got := disambiguate(map[uint64]Container{
		10: {ID: 10, Name: "web"},
		20: {ID: 20, Name: "web"},
		30: {ID: 30, Name: "web#20"},
	})
	seen := make(map[string]uint64, len(got))
	for id, c := range got {
		if prev, dup := seen[c.Name]; dup {
			t.Fatalf("duplicate disambiguated name %q for ids %d and %d", c.Name, prev, id)
		}
		seen[c.Name] = id
	}
	if got[10].Name != "web" || got[30].Name != "web#20" || got[20].Name == "web#20" {
		t.Fatalf("unexpected names: %+v", got)
	}
}
