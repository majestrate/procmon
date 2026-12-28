//go:build linux && (amd64 || arm64 || riscv64)

package lxc

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	// maxPasswdBytes caps how much of a container's /etc/passwd is read so a
	// malicious or corrupt file cannot exhaust host memory.
	maxPasswdBytes = 4 << 20
	// maxCandidatePIDs limits how many tasks from cgroup.procs are tried when
	// looking up /proc/<pid>/uid_map in case an early PID exits mid-scan.
	maxCandidatePIDs = 8
)

// ScanSubcgroups walks a container payload directory and maps each cgroup's
// inode number to its container-relative path with a leading slash.
// The payload root itself maps to "/". Nested LXC payload and monitor
// subtrees are skipped so they stay attributed to the inner container.
func ScanSubcgroups(containerPath, payloadPrefix string) (map[uint64]string, error) {
	if containerPath == "" {
		return nil, errors.New("container cgroup path is empty")
	}
	if payloadPrefix == "" {
		payloadPrefix = DefaultPrefix
	}
	out := make(map[uint64]string)
	err := filepath.WalkDir(containerPath, func(path string, ent fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrPermission) || errors.Is(walkErr, fs.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if !ent.IsDir() {
			return nil
		}
		if path != containerPath {
			name := ent.Name()
			if strings.HasPrefix(name, "lxc.monitor.") || strings.HasPrefix(name, payloadPrefix) {
				return fs.SkipDir
			}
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
			return nil
		}
		rel, err := filepath.Rel(containerPath, path)
		if err != nil {
			return nil
		}
		if rel == "." {
			out[stat.Ino] = "/"
		} else {
			out[stat.Ino] = "/" + filepath.ToSlash(rel)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// UIDRange is one line from /proc/<pid>/uid_map.
type UIDRange struct {
	Inside  uint64
	Outside uint64
	Length  uint64
}

// UIDMap translates between host (outside) UIDs and container (inside) UIDs.
type UIDMap []UIDRange

// ParseUIDMap parses the Linux /proc/<pid>/uid_map format:
// "<inside_id> <outside_id> <length>" per line.
func ParseUIDMap(r io.Reader) (UIDMap, error) {
	var out UIDMap
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 3 {
			return nil, fmt.Errorf("malformed uid_map line %q", sc.Text())
		}
		inside, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("uid_map inside id %q: %w", fields[0], err)
		}
		outside, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("uid_map outside id %q: %w", fields[1], err)
		}
		length, err := strconv.ParseUint(fields[2], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("uid_map length %q: %w", fields[2], err)
		}
		if length == 0 {
			continue
		}
		out = append(out, UIDRange{Inside: inside, Outside: outside, Length: length})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ToHost maps a container UID to its host UID.
func (m UIDMap) ToHost(containerUID uint32) (uint32, bool) {
	id := uint64(containerUID)
	for _, r := range m {
		if id >= r.Inside && id-r.Inside < r.Length {
			offset := id - r.Inside
			if r.Outside > math.MaxUint32 || offset > math.MaxUint32-r.Outside {
				return 0, false
			}
			return uint32(r.Outside + offset), true
		}
	}
	return 0, false
}

// ToContainer maps a host UID to its container UID.
func (m UIDMap) ToContainer(hostUID uint32) (uint32, bool) {
	id := uint64(hostUID)
	for _, r := range m {
		if id >= r.Outside && id-r.Outside < r.Length {
			offset := id - r.Outside
			if r.Inside > math.MaxUint32 || offset > math.MaxUint32-r.Inside {
				return 0, false
			}
			return uint32(r.Inside + offset), true
		}
	}
	return 0, false
}

// ParsePasswd extracts uid -> username mappings from a passwd(5) file.
// When multiple entries share a UID, the first entry wins (matching getpwuid).
func ParsePasswd(r io.Reader) (map[uint32]string, error) {
	out := make(map[uint32]string)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 3 || fields[0] == "" {
			continue
		}
		uid, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			continue
		}
		u32 := uint32(uid)
		if _, exists := out[u32]; !exists {
			out[u32] = fields[0]
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// UserEntry is one resolved host UID inside a container.
type UserEntry struct {
	HostUID      uint32
	ContainerUID uint32
	Username     string
}

// ContainerUsers holds a container's user namespace UID map and any usernames
// parsed from its /etc/passwd. PasswdErr is non-nil when uid_map succeeded
// but /etc/passwd could not be read (e.g., missing CAP_SYS_PTRACE or no file).
type ContainerUsers struct {
	Map       UIDMap
	ByHostUID map[uint32]UserEntry
	PasswdErr error
}

// Lookup resolves a host UID to its container UID and optional username.
func (u *ContainerUsers) Lookup(hostUID uint32) (containerUID uint32, username string, ok bool) {
	if u == nil {
		return 0, "", false
	}
	if e, found := u.ByHostUID[hostUID]; found {
		return e.ContainerUID, e.Username, true
	}
	if cid, mapped := u.Map.ToContainer(hostUID); mapped {
		return cid, "", true
	}
	return 0, "", false
}

// ResolveUsers performs a best-effort lookup of a running container's UID map
// and /etc/passwd using /proc/<pid>/uid_map and /proc/<pid>/root/etc/passwd.
// procRoot defaults to "/proc" when empty.
func ResolveUsers(containerPath, payloadPrefix, procRoot string) (*ContainerUsers, error) {
	if containerPath == "" {
		return nil, errors.New("container cgroup path is empty")
	}
	if payloadPrefix == "" {
		payloadPrefix = DefaultPrefix
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	pids, err := findContainerPIDs(containerPath, payloadPrefix, maxCandidatePIDs)
	if err != nil {
		return nil, err
	}
	if len(pids) == 0 {
		return nil, fs.ErrNotExist
	}
	var lastErr error
	var fallback *ContainerUsers
	for _, pid := range pids {
		uidMap, err := readUIDMap(procRoot, pid)
		if err != nil {
			lastErr = err
			continue
		}
		cu := &ContainerUsers{
			Map:       uidMap,
			ByHostUID: make(map[uint32]UserEntry),
		}
		passwd, err := readContainerPasswd(procRoot, pid)
		if err != nil {
			cu.PasswdErr = err
			if fallback == nil {
				fallback = cu
			}
			continue
		}
		for cid, name := range passwd {
			hostUID, ok := uidMap.ToHost(cid)
			if !ok {
				continue
			}
			cu.ByHostUID[hostUID] = UserEntry{
				HostUID:      hostUID,
				ContainerUID: cid,
				Username:     name,
			}
		}
		return cu, nil
	}
	if fallback != nil {
		return fallback, nil
	}
	return nil, lastErr
}

func findContainerPIDs(containerPath, payloadPrefix string, limit int) ([]int, error) {
	var pids []int
	seen := make(map[int]struct{})
	appendPIDs := func(dir string) {
		if len(pids) >= limit {
			return
		}
		f, err := os.Open(filepath.Join(dir, "cgroup.procs"))
		if err != nil {
			return
		}
		defer f.Close()
		sc := bufio.NewScanner(io.LimitReader(f, 64*1024))
		for sc.Scan() {
			pid, err := strconv.Atoi(strings.TrimSpace(sc.Text()))
			if err != nil || pid <= 0 {
				continue
			}
			if _, ok := seen[pid]; ok {
				continue
			}
			seen[pid] = struct{}{}
			pids = append(pids, pid)
			if len(pids) >= limit {
				return
			}
		}
	}

	// Prefer the payload root and systemd's init.scope before lexical subtrees
	// (such as app.slice) that may hold sandboxed or chrooted workers.
	appendPIDs(containerPath)
	initScope := filepath.Join(containerPath, "init.scope")
	appendPIDs(initScope)
	if len(pids) >= limit {
		return pids, nil
	}

	errStop := errors.New("stop")
	err := filepath.WalkDir(containerPath, func(path string, ent fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrPermission) || errors.Is(walkErr, fs.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if !ent.IsDir() {
			return nil
		}
		if path == containerPath || path == initScope {
			return nil
		}
		name := ent.Name()
		if strings.HasPrefix(name, "lxc.monitor.") || strings.HasPrefix(name, payloadPrefix) {
			return fs.SkipDir
		}
		appendPIDs(path)
		if len(pids) >= limit {
			return errStop
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return nil, err
	}
	return pids, nil
}

func readUIDMap(procRoot string, pid int) (UIDMap, error) {
	f, err := os.Open(filepath.Join(procRoot, strconv.Itoa(pid), "uid_map"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseUIDMap(io.LimitReader(f, 64*1024))
}

func readContainerPasswd(procRoot string, pid int) (map[uint32]string, error) {
	rootPath := filepath.Join(procRoot, strconv.Itoa(pid), "root")
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// Open non-blocking so a FIFO inside an untrusted container cannot hang
	// the collector, then reject any non-regular file.
	f, err := root.OpenFile("etc/passwd", os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("etc/passwd is not a regular file (%v)", info.Mode().Type())
	}
	return ParsePasswd(io.LimitReader(f, maxPasswdBytes))
}
