//go:build linux && (amd64 || arm64)

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/majestrate/procmon/internal/bpf"
)

func TestStartupFailsWhenEBPFUnavailable(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "metrics.db")
	cfgPath := filepath.Join(dir, "procmon.toml")
	if err := os.WriteFile(cfgPath, []byte("db = "+`"`+dbPath+`"`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	orig := loadCollector
	t.Cleanup(func() { loadCollector = orig })
	loadCollector = func() (*bpf.Collector, error) {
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
	loadCollector = func() (*bpf.Collector, error) {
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
