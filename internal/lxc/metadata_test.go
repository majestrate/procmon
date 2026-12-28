//go:build linux && (amd64 || arm64)

package lxc

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestScanSubcgroupsSkipsNestedPayloads(t *testing.T) {
	root := t.TempDir()
	outer := filepath.Join(root, "lxc.payload.outer")
	nginx := filepath.Join(outer, "system.slice", "nginx.service")
	session := filepath.Join(outer, "user.slice", "user-1000.slice", "session-1.scope")
	nested := filepath.Join(outer, "lxc.payload.inner", "system.slice", "app.service")
	monitor := filepath.Join(outer, "lxc.monitor.inner")

	for _, d := range []string{nginx, session, nested, monitor} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	got, err := ScanSubcgroups(outer, DefaultPrefix)
	if err != nil {
		t.Fatal(err)
	}

	wantPaths := map[string]string{
		outer:   "/",
		nginx:   "/system.slice/nginx.service",
		session: "/user.slice/user-1000.slice/session-1.scope",
	}
	for dir, want := range wantPaths {
		ino := mustIno(t, dir)
		if got[ino] != want {
			t.Fatalf("path for %s (ino %d) = %q, want %q", dir, ino, got[ino], want)
		}
	}

	for _, skipped := range []string{nested, monitor} {
		ino := mustIno(t, skipped)
		if p, ok := got[ino]; ok {
			t.Fatalf("nested/monitor dir %s unexpectedly mapped to %q", skipped, p)
		}
	}
}

func TestUIDMapConversion(t *testing.T) {
	// Unprivileged container shifted by 100000.
	m, err := ParseUIDMap(strings.NewReader("         0     100000      65536\n"))
	if err != nil {
		t.Fatal(err)
	}
	if host, ok := m.ToHost(0); !ok || host != 100000 {
		t.Fatalf("ToHost(0) = %d, %v; want 100000, true", host, ok)
	}
	if host, ok := m.ToHost(33); !ok || host != 100033 {
		t.Fatalf("ToHost(33) = %d, %v; want 100033, true", host, ok)
	}
	if _, ok := m.ToHost(65536); ok {
		t.Fatal("ToHost(65536) unexpectedly succeeded")
	}
	if cid, ok := m.ToContainer(100033); !ok || cid != 33 {
		t.Fatalf("ToContainer(100033) = %d, %v; want 33, true", cid, ok)
	}
	if _, ok := m.ToContainer(33); ok {
		t.Fatal("ToContainer(33) unexpectedly succeeded for unprivileged map")
	}

	// Privileged identity map covering full 32-bit range.
	priv, err := ParseUIDMap(strings.NewReader("0 0 4294967295\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cid, ok := priv.ToContainer(1000); !ok || cid != 1000 {
		t.Fatalf("priv ToContainer(1000) = %d, %v", cid, ok)
	}

	// Malformed huge offsets must not wrap uint64 into uint32.
	overflow := UIDMap{
		{Inside: 0, Outside: ^uint64(0), Length: 10},
		{Inside: ^uint64(0), Outside: 0, Length: 10},
	}
	if host, ok := overflow.ToHost(1); ok {
		t.Fatalf("overflow ToHost(1) = %d, want false", host)
	}
	if cid, ok := overflow.ToContainer(1); ok {
		t.Fatalf("overflow ToContainer(1) = %d, want false", cid)
	}
}

func TestResolveUsersAndPasswdLookup(t *testing.T) {
	tmp := t.TempDir()
	cg := filepath.Join(tmp, "cgroup", "lxc.payload.web")
	svc := filepath.Join(cg, "system.slice", "nginx.service")
	if err := os.MkdirAll(svc, 0o755); err != nil {
		t.Fatal(err)
	}
	// First PID does not exist in fake proc; second PID does.
	if err := os.WriteFile(filepath.Join(svc, "cgroup.procs"), []byte("99999\n4321\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	proc := filepath.Join(tmp, "proc")
	pidRoot := filepath.Join(proc, "4321", "root", "etc")
	if err := os.MkdirAll(pidRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "4321", "uid_map"), []byte("0 100000 65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	passwd := "# comment\nroot:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nwww-dup:x:33:33::/:/bin/false\n"
	if err := os.WriteFile(filepath.Join(pidRoot, "passwd"), []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}

	cu, err := ResolveUsers(cg, DefaultPrefix, proc)
	if err != nil {
		t.Fatal(err)
	}
	if cu.PasswdErr != nil {
		t.Fatalf("unexpected PasswdErr: %v", cu.PasswdErr)
	}
	if cid, name, ok := cu.Lookup(100000); !ok || cid != 0 || name != "root" {
		t.Fatalf("Lookup(100000) = (%d, %q, %v), want (0, root, true)", cid, name, ok)
	}
	if cid, name, ok := cu.Lookup(100033); !ok || cid != 33 || name != "www-data" {
		t.Fatalf("Lookup(100033) = (%d, %q, %v), want (33, www-data, true)", cid, name, ok)
	}
	// UID mapped in uid_map but absent from /etc/passwd still returns container_uid.
	if cid, name, ok := cu.Lookup(101000); !ok || cid != 1000 || name != "" {
		t.Fatalf("Lookup(101000) = (%d, %q, %v), want (1000, \"\", true)", cid, name, ok)
	}
	if _, _, ok := cu.Lookup(500); ok {
		t.Fatal("Lookup(500) unexpectedly matched outside uid_map")
	}
}

func TestResolveUsersBlocksSymlinkEscape(t *testing.T) {
	tmp := t.TempDir()
	cg := filepath.Join(tmp, "cgroup", "lxc.payload.untrusted")
	if err := os.MkdirAll(cg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte("1234\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	hostSecret := filepath.Join(tmp, "host-secret")
	if err := os.WriteFile(hostSecret, []byte("escaped:x:0:0::/:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	proc := filepath.Join(tmp, "proc")
	etcDir := filepath.Join(proc, "1234", "root", "etc")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "1234", "uid_map"), []byte("0 100000 65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Malicious symlink pointing outside the container root.
	if err := os.Symlink(hostSecret, filepath.Join(etcDir, "passwd")); err != nil {
		t.Fatal(err)
	}

	cu, err := ResolveUsers(cg, DefaultPrefix, proc)
	if err != nil {
		t.Fatalf("ResolveUsers should degrade cleanly on passwd error: %v", err)
	}
	if cu.PasswdErr == nil {
		t.Fatal("expected PasswdErr when /etc/passwd escapes container root")
	}
	// uid_map still resolves container_uid even though passwd was rejected.
	if cid, name, ok := cu.Lookup(100000); !ok || cid != 0 || name != "" {
		t.Fatalf("Lookup(100000) = (%d, %q, %v), want (0, \"\", true)", cid, name, ok)
	}
}

func TestResolveUsersRejectsFIFOWithoutBlocking(t *testing.T) {
	tmp := t.TempDir()
	cg := filepath.Join(tmp, "cgroup", "lxc.payload.fifo")
	if err := os.MkdirAll(cg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte("1234\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	proc := filepath.Join(tmp, "proc")
	etcDir := filepath.Join(proc, "1234", "root", "etc")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "1234", "uid_map"), []byte("0 100000 65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(etcDir, "passwd"), 0o600); err != nil {
		t.Fatal(err)
	}

	cu, err := ResolveUsers(cg, DefaultPrefix, proc)
	if err != nil {
		t.Fatalf("ResolveUsers should degrade cleanly on FIFO passwd: %v", err)
	}
	if cu.PasswdErr == nil || !strings.Contains(cu.PasswdErr.Error(), "not a regular file") {
		t.Fatalf("PasswdErr = %v, want non-regular file error", cu.PasswdErr)
	}
}

func TestResolveUsersPrefersInitScopeAndFallsBackAcrossPIDs(t *testing.T) {
	tmp := t.TempDir()
	cg := filepath.Join(tmp, "cgroup", "lxc.payload.web")
	app := filepath.Join(cg, "app.slice")
	initScope := filepath.Join(cg, "init.scope")
	for _, d := range []string{app, initScope} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(app, "cgroup.procs"), []byte("200\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(initScope, "cgroup.procs"), []byte("100\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	proc := filepath.Join(tmp, "proc")
	for _, tc := range []struct {
		pid    string
		uidMap string
		passwd string
	}{
		{"100", "0 100000 65536\n", "init-user:x:0:0::/root:/bin/sh\n"},
		{"200", "0 200000 65536\n", "sandbox:x:0:0::/:/bin/false\n"},
	} {
		etc := filepath.Join(proc, tc.pid, "root", "etc")
		if err := os.MkdirAll(etc, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(proc, tc.pid, "uid_map"), []byte(tc.uidMap), 0o644); err != nil {
			t.Fatal(err)
		}
		if tc.passwd != "" {
			if err := os.WriteFile(filepath.Join(etc, "passwd"), []byte(tc.passwd), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	cu, err := ResolveUsers(cg, DefaultPrefix, proc)
	if err != nil {
		t.Fatal(err)
	}
	if cid, name, ok := cu.Lookup(100000); !ok || cid != 0 || name != "init-user" {
		t.Fatalf("Lookup(100000) = (%d, %q, %v), want init-user from init.scope", cid, name, ok)
	}

	// If the preferred PID's passwd cannot be read, fall back to the next PID.
	if err := os.Remove(filepath.Join(proc, "100", "root", "etc", "passwd")); err != nil {
		t.Fatal(err)
	}
	cu, err = ResolveUsers(cg, DefaultPrefix, proc)
	if err != nil {
		t.Fatal(err)
	}
	if cu.PasswdErr != nil {
		t.Fatalf("expected fallback PID to succeed, got PasswdErr: %v", cu.PasswdErr)
	}
	if cid, name, ok := cu.Lookup(200000); !ok || cid != 0 || name != "sandbox" {
		t.Fatalf("Lookup(200000) = (%d, %q, %v), want sandbox fallback", cid, name, ok)
	}
}

func mustIno(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("stat %s missing Stat_t", path)
	}
	return st.Ino
}
