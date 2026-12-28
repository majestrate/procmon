//go:build linux && (amd64 || arm64 || riscv64)

package main

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/majestrate/procmon/internal/api"
	"github.com/majestrate/procmon/internal/store"
)

func TestSIGTERMStopsArgonCache(t *testing.T) {
	if n := argonPurgeLoops(); n != 1 {
		t.Fatalf("purge loops before signal = %d, want 1", n)
	}
	dir := t.TempDir()
	metrics := filepath.Join(dir, "metrics.db")
	opened, err := store.Open(metrics, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := api.Settings{
		BaseURL:    "https://procmon.example/procmon",
		Listen:     filepath.Join(dir, "api.sock"),
		ListenMode: 0o660,
		DB:         metrics,
		ClientsDB:  filepath.Join(dir, "oauth.db"),
		SigningKey: filepath.Join(dir, "oauth-signing.pem"),
		APISecret:  filepath.Join(dir, "api-secret.key"),
		TokenTTL:   time.Hour,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- serve(cfg, filepath.Join(dir, "api.toml"))
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, dialErr := net.Dial("unix", cfg.Listen)
		if dialErr == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not listen: %v", dialErr)
		}
		time.Sleep(5 * time.Millisecond)
	}
	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	// Send SIGHUP to exercise the reload select arm (missing config file is skipped cleanly).
	if err := proc.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)
	// SIGINT is handled by the same NotifyContext case.
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not exit on SIGTERM")
	}
	if n := argonPurgeLoops(); n != 0 {
		t.Fatalf("purge loops after SIGTERM = %d, want 0", n)
	}

	// serve returns startup error when newState fails.
	badCfg := cfg
	badCfg.DB = filepath.Join(dir, "missing.db")
	if err := serve(badCfg, filepath.Join(dir, "api.toml")); err == nil {
		t.Fatal("serve succeeded with missing DB")
	}
}

func argonPurgeLoops() int {
	buf := make([]byte, 1<<16)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return strings.Count(string(buf[:n]), "(*argonSet).loop")
		}
		buf = make([]byte, len(buf)*2)
	}
}
