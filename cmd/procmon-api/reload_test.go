//go:build linux && (amd64 || arm64)

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/majestrate/procmon/internal/api"
	"github.com/majestrate/procmon/internal/store"
)

func TestReloadSkipsInvalidConfig(t *testing.T) {
	st := testState(t)
	dir := t.TempDir()
	cases := map[string]string{
		"missing.toml":  "",
		"broken.toml":   "base_url = [\n",
		"relative.toml": "base_url = \"https://procmon.example/procmon\"\nlisten = \"relative\"\n",
		"ttl.toml":      "base_url = \"https://procmon.example/procmon\"\ntoken_ttl = \"0s\"\n",
	}
	before := st.cfg
	handler := st.handler.h
	for name, body := range cases {
		path := filepath.Join(dir, name)
		if body != "" {
			if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		st.reload(path)
		if st.cfg != before || st.handler.h != handler {
			t.Fatalf("%s changed running config: %+v", name, st.cfg)
		}
	}
}

func TestApplyKeepsRunningConfig(t *testing.T) {
	st := testState(t)
	before := st.cfg

	missing := before
	missing.DB = filepath.Join(t.TempDir(), "missing.db")
	missing.TokenTTL = 2 * time.Hour
	if err := st.apply(missing); err == nil {
		t.Fatal("expected missing database to fail")
	}
	if st.cfg != before {
		t.Fatalf("failed apply changed config: %+v", st.cfg)
	}

	mode := before
	mode.ListenMode = 0o600
	mode.ListenGroup = "procmon-no-such-group"
	if err := st.apply(mode); err == nil {
		t.Fatal("expected unknown group to fail")
	}
	if st.cfg != before {
		t.Fatalf("failed socket change was kept: %+v", st.cfg)
	}
	info, err := os.Stat(before.Listen)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode = %o, want 0660", info.Mode().Perm())
	}

	next := before
	next.BaseURL = "https://procmon.example/audit"
	next.TokenTTL = 2 * time.Hour
	next.Debug = true
	if err := st.apply(next); err != nil {
		t.Fatal(err)
	}
	if st.cfg.BaseURL != next.BaseURL || st.cfg.TokenTTL != 2*time.Hour || !st.cfg.Debug {
		t.Fatalf("apply did not install config: %+v", st.cfg)
	}
	if status := get(st, "/procmon/openapi.json"); status != http.StatusNotFound {
		t.Fatalf("old prefix status = %d", status)
	}
	if status := get(st, "/audit/openapi.json"); status != http.StatusOK {
		t.Fatalf("new prefix status = %d", status)
	}
}

func testState(t *testing.T) *serverState {
	t.Helper()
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
		TokenTTL:   time.Hour,
	}
	st, err := newState(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.close)
	return st
}

func get(st *serverState, path string) int {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rr := httptest.NewRecorder()
	st.handler.ServeHTTP(rr, req)
	return rr.Code
}
