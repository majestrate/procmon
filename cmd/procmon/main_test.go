//go:build linux && (amd64 || arm64 || riscv64)

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/majestrate/procmon/internal/bpf"
)

type stubCollector struct {
	validateErr error
	attached    chan struct{}
	drained     chan struct{}
	closed      bool
}

func (s *stubCollector) Watch(uint64) error    { return nil }
func (s *stubCollector) Unwatch(uint64) error  { return nil }
func (s *stubCollector) SetEpoch(uint32) error { return nil }
func (s *stubCollector) Detach()               {}
func (s *stubCollector) Drain() ([]bpf.Metric, error) {
	if s.drained != nil {
		select {
		case s.drained <- struct{}{}:
		default:
		}
	}
	return nil, nil
}
func (s *stubCollector) CounterDelta() (bpf.Counters, error) {
	return bpf.Counters{}, nil
}
func (s *stubCollector) Validate() error { return s.validateErr }
func (s *stubCollector) Close() error {
	s.closed = true
	return nil
}
func (s *stubCollector) Attach() error {
	if s.attached != nil {
		select {
		case s.attached <- struct{}{}:
		default:
		}
	}
	return nil
}

func TestStartupFailsWhenEBPFUnavailable(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "metrics.db")
	cfgPath := filepath.Join(dir, "procmon.toml")
	if err := os.WriteFile(cfgPath, []byte("db = "+`"`+dbPath+`"`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	orig := loadCollector
	t.Cleanup(func() { loadCollector = orig })
	loadCollector = func() (collector, error) {
		return nil, errors.New("bpf syscall denied")
	}

	err := run([]string{"-config", cfgPath})
	if err == nil || !strings.Contains(err.Error(), "ebpf startup check failed") {
		t.Fatalf("run() err = %v, want ebpf startup check failed", err)
	}
	if _, statErr := os.Stat(dbPath); !os.IsNotExist(statErr) {
		t.Fatalf("database %s should not be created when ebpf startup check fails (stat err = %v)", dbPath, statErr)
	}
}

func TestStartupFailsWhenEBPFValidateFails(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "metrics.db")
	cfgPath := filepath.Join(dir, "procmon.toml")
	if err := os.WriteFile(cfgPath, []byte("db = "+`"`+dbPath+`"`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	orig := loadCollector
	t.Cleanup(func() { loadCollector = orig })
	loadCollector = func() (collector, error) {
		return &bpf.Collector{}, nil
	}

	err := run([]string{"-config", cfgPath})
	if err == nil || !strings.Contains(err.Error(), "ebpf startup check failed") {
		t.Fatalf("run() err = %v, want ebpf startup check failed", err)
	}
	if _, statErr := os.Stat(dbPath); !os.IsNotExist(statErr) {
		t.Fatalf("database %s should not be created when ebpf validate fails (stat err = %v)", dbPath, statErr)
	}
}

func TestStartupFailsUnprivilegedRealEBPF(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root; unprivileged eBPF rejection does not apply")
	}
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "metrics.db")
	cfgPath := filepath.Join(dir, "procmon.toml")
	if err := os.WriteFile(cfgPath, []byte("db = "+`"`+dbPath+`"`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := run([]string{"-config", cfgPath})
	if err == nil || !strings.Contains(err.Error(), "ebpf startup check failed") {
		t.Fatalf("unprivileged run() err = %v, want ebpf startup check failed", err)
	}
	if _, statErr := os.Stat(dbPath); !os.IsNotExist(statErr) {
		t.Fatalf("database %s should not be created when eBPF check fails", dbPath)
	}
}

func TestNotifyReadySendsDatagram(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "notify.sock")
	addr := &net.UnixAddr{Name: sockPath, Net: "unixgram"}
	conn, err := net.ListenUnixgram("unixgram", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	t.Setenv("NOTIFY_SOCKET", sockPath)
	notifyReady()

	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "READY=1" {
		t.Fatalf("notify payload = %q, want READY=1", buf[:n])
	}
}

func TestNotifyReadyEmptyAbstractAndDialError(t *testing.T) {
	// Empty NOTIFY_SOCKET is a no-op.
	t.Setenv("NOTIFY_SOCKET", "")
	notifyReady()

	// Missing socket logs warning and returns cleanly.
	t.Setenv("NOTIFY_SOCKET", filepath.Join(t.TempDir(), "missing.sock"))
	notifyReady()

	// Abstract unixgram socket prefixed with '@'.
	name := fmt.Sprintf("procmon-test-notify-%d-%d", os.Getpid(), time.Now().UnixNano())
	addr := &net.UnixAddr{Name: "\x00" + name, Net: "unixgram"}
	conn, err := net.ListenUnixgram("unixgram", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	t.Setenv("NOTIFY_SOCKET", "@"+name)
	notifyReady()

	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "READY=1" {
		t.Fatalf("abstract notify payload = %q, want READY=1", buf[:n])
	}
}

func TestRunFlagsConfigAndLifecycle(t *testing.T) {
	// -h prints usage and returns nil.
	if err := run([]string{"-h"}); err != nil {
		t.Fatalf("run(-h) = %v", err)
	}
	// Unknown flag and positional args fail.
	if err := run([]string{"-nope"}); err == nil {
		t.Fatal("unknown flag succeeded")
	}
	if err := run([]string{"extra"}); err == nil {
		t.Fatal("unexpected positional arg succeeded")
	}
	// Missing config file fails.
	if err := run([]string{"-config", filepath.Join(t.TempDir(), "missing.toml")}); err == nil {
		t.Fatal("missing config succeeded")
	}

	dir := t.TempDir()
	orig := loadCollector
	t.Cleanup(func() { loadCollector = orig })

	// Bad cgroup root fails after collector validation.
	badRootCfg := filepath.Join(dir, "badroot.toml")
	if err := os.WriteFile(badRootCfg, []byte(
		"db = "+`"`+filepath.Join(dir, "m.db")+`"`+"\n"+
			"cgroup_root = "+`"`+filepath.Join(dir, "no-cg")+`"`+"\n"+
			"debug = true\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	loadCollector = func() (collector, error) { return &stubCollector{}, nil }
	if err := run([]string{"-config", badRootCfg}); err == nil {
		t.Fatal("run accepted invalid cgroup root")
	}

	// Valid cgroup root, blocked DB path fails store.Open.
	cgRoot := filepath.Join(dir, "cgroup")
	if err := os.MkdirAll(cgRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgRoot, "cgroup.controllers"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badDBCfg := filepath.Join(dir, "baddb.toml")
	if err := os.WriteFile(badDBCfg, []byte(
		"db = "+`"`+filepath.Join(blocker, "metrics.db")+`"`+"\n"+
			"cgroup_root = "+`"`+cgRoot+`"`+"\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-config", badDBCfg}); err == nil {
		t.Fatal("run accepted unwritable DB path")
	}

	// Full run lifecycle with vacuum_on_start, SIGHUP reload, and SIGTERM shutdown.
	dbPath := filepath.Join(dir, "live.db")
	liveCfg := filepath.Join(dir, "live.toml")
	if err := os.WriteFile(liveCfg, []byte(
		"db = "+`"`+dbPath+`"`+"\n"+
			"cgroup_root = "+`"`+cgRoot+`"`+"\n"+
			"vacuum_on_start = true\n"+
			"flush_interval = \"1h\"\n"+
			"discover_interval = \"1h\"\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	stub := &stubCollector{
		attached: make(chan struct{}, 1),
		drained:  make(chan struct{}, 4),
	}
	loadCollector = func() (collector, error) { return stub, nil }
	t.Setenv("NOTIFY_SOCKET", "")

	errCh := make(chan error, 1)
	go func() {
		errCh <- run([]string{"-config", liveCfg})
	}()

	select {
	case <-stub.attached:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for collector attach")
	}
	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := proc.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stub.drained:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SIGHUP reload flush")
	}
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("live run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("live run did not exit on SIGTERM")
	}
	if !stub.closed {
		t.Fatal("collector was not closed on exit")
	}
}
