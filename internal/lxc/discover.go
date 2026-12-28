//go:build linux && (amd64 || arm64 || riscv64)

// Package lxc finds running LXC payload cgroups on a cgroup v2 host.
package lxc

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// DefaultPrefix is the directory name LXC gives a container's own cgroup.
// lxc.monitor.<name> is the host-side monitor and is not a payload.
const DefaultPrefix = "lxc.payload."

// Container is one running LXC payload.
type Container struct {
	Name string
	ID   uint64
	Path string
}

// Discoverer walks a cgroup v2 hierarchy for payload directories.
type Discoverer struct {
	Root   string
	Prefix string
}

// ResolveRoot returns the cgroup v2 mount. Debian Trixie mounts it at
// /sys/fs/cgroup. A hybrid layout keeps it at <path>/unified.
func ResolveRoot(path string) (string, error) {
	if hasControllers(path) {
		return path, nil
	}
	unified := filepath.Join(path, "unified")
	if hasControllers(unified) {
		return unified, nil
	}
	return "", fmt.Errorf("cgroup v2 hierarchy not found at %s (no cgroup.controllers file)", path)
}

func hasControllers(path string) bool {
	info, err := os.Stat(filepath.Join(path, "cgroup.controllers"))
	return err == nil && !info.IsDir()
}

// Scan returns payload cgroups keyed by cgroup id. On cgroup v2 that id is
// the inode number of the cgroup directory, which is what
// bpf_get_current_cgroup_id reports.
func (d Discoverer) Scan() (map[uint64]Container, error) {
	prefix := d.Prefix
	if prefix == "" {
		prefix = DefaultPrefix
	}
	root := d.Root
	if root == "" {
		return nil, errors.New("cgroup root is empty")
	}

	found := make(map[uint64]Container)
	err := filepath.WalkDir(root, func(path string, ent fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrPermission) || errors.Is(walkErr, fs.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if !ent.IsDir() {
			return nil
		}
		name := ent.Name()
		// The monitor cgroup holds the host lxc-monitor process.
		if strings.HasPrefix(name, "lxc.monitor.") {
			return fs.SkipDir
		}
		if !strings.HasPrefix(name, prefix) {
			return nil
		}
		cname := strings.TrimPrefix(name, prefix)
		if cname == "" || strings.ContainsRune(cname, 0) {
			return nil
		}
		info, err := os.Stat(path)
		if err != nil {
			if errors.Is(err, os.ErrPermission) || errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Ino == 0 {
			return fmt.Errorf("cgroup %s has no inode", path)
		}
		found[stat.Ino] = Container{Name: cname, ID: stat.Ino, Path: path}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return disambiguate(found), nil
}

// Two payloads can theoretically share a leaf name. The lower cgroup id
// keeps the bare name; the other is suffixed with its id (and a counter if
// that suffixed name is already taken).
func disambiguate(in map[uint64]Container) map[uint64]Container {
	ids := make([]uint64, 0, len(in))
	for id := range in {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	used := make(map[string]struct{}, len(ids))
	out := make(map[uint64]Container, len(ids))
	var collisions []uint64
	for _, id := range ids {
		c := in[id]
		if _, dup := used[c.Name]; dup {
			collisions = append(collisions, id)
			continue
		}
		used[c.Name] = struct{}{}
		out[id] = c
	}
	for _, id := range collisions {
		c := in[id]
		name := fmt.Sprintf("%s#%d", c.Name, id)
		for n := 1; ; n++ {
			if _, dup := used[name]; !dup {
				break
			}
			name = fmt.Sprintf("%s#%d#%d", c.Name, id, n)
		}
		c.Name = name
		used[name] = struct{}{}
		out[id] = c
	}
	return out
}

// Changed reports membership differences. renamed is set when an id is in
// both maps under a different name.
func Changed(prev, next map[uint64]Container) (added, removed []uint64, renamed bool) {
	for id, c := range prev {
		n, ok := next[id]
		if !ok {
			removed = append(removed, id)
			continue
		}
		if n.Name != c.Name {
			renamed = true
		}
	}
	for id := range next {
		if _, ok := prev[id]; !ok {
			added = append(added, id)
		}
	}
	return added, removed, renamed
}
