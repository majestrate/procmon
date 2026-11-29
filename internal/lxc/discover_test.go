//go:build linux && (amd64 || arm64)

package lxc

import (
	"errors"
	"io/fs"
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

func TestScanVanishedPayload(t *testing.T) {
	for _, failure := range []string{"walk", "stat"} {
		t.Run(failure, func(t *testing.T) {
			root := t.TempDir()
			for _, name := range []string{"a", "missing", "z"} {
				if err := os.Mkdir(filepath.Join(root, DefaultPrefix+name), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			missing := filepath.Join(root, DefaultPrefix+"missing")
			injected := false
			walk := func(root string, fn fs.WalkDirFunc) error {
				return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
					if failure == "walk" && path == missing {
						injected = true
						if err := fn(path, nil, &os.PathError{Op: "lstat", Path: path, Err: fs.ErrNotExist}); err != nil {
							return err
						}
						return fs.SkipDir
					}
					return fn(path, entry, err)
				})
			}
			stat := func(path string) (os.FileInfo, error) {
				if failure == "stat" && path == missing {
					injected = true
					return nil, &os.PathError{Op: "stat", Path: path, Err: fs.ErrNotExist}
				}
				return os.Stat(path)
			}
			got, err := (Discoverer{Root: root}).scan(walk, stat)
			if err != nil {
				t.Fatal(err)
			}
			if !injected {
				t.Fatal("failure was not injected")
			}
			names := make([]string, 0, len(got))
			for id, c := range got {
				if id == 0 || c.ID != id || c.Path != filepath.Join(root, DefaultPrefix+c.Name) {
					t.Fatalf("bad container: %+v", c)
				}
				names = append(names, c.Name)
			}
			slices.Sort(names)
			if want := []string{"a", "z"}; !slices.Equal(names, want) {
				t.Fatalf("names = %v, want %v", names, want)
			}
		})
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

func TestScanPropagatesOtherErrors(t *testing.T) {
	root := t.TempDir()
	payload := filepath.Join(root, DefaultPrefix+"test")
	if err := os.Mkdir(payload, 0o755); err != nil {
		t.Fatal(err)
	}
	want := errors.New("unexpected filesystem error")
	for _, failure := range []string{"walk", "stat"} {
		t.Run(failure, func(t *testing.T) {
			walk := func(root string, fn fs.WalkDirFunc) error {
				return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
					if failure == "walk" && path == payload {
						return fn(path, nil, want)
					}
					return fn(path, entry, err)
				})
			}
			stat := func(path string) (os.FileInfo, error) {
				if failure == "stat" && path == payload {
					return nil, want
				}
				return os.Stat(path)
			}
			if _, err := (Discoverer{Root: root}).scan(walk, stat); !errors.Is(err, want) {
				t.Fatalf("error = %v, want %v", err, want)
			}
		})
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
