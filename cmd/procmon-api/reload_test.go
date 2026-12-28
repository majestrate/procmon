//go:build linux && (amd64 || arm64 || riscv64)

package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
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
	handler := st.handler.current()
	for name, body := range cases {
		path := filepath.Join(dir, name)
		if body != "" {
			if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		st.reload(path)
		if st.cfg != before || st.handler.current() != handler {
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

func TestReloadWaitsForInFlightBeforeClosingDB(t *testing.T) {
	st := testState(t)
	oldDB := st.db

	// Hold an in-flight request open inside the original handler generation.
	entered := make(chan struct{})
	release := make(chan struct{})
	oldGen := st.handler.swap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		_, err := oldDB.Flushes(r.Context(), time.Time{}, time.Time{}, 1)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	_ = oldGen

	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		st.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/procmon/v1/flushes", nil))
	}()
	<-entered

	// Swap to a fresh metrics DB and clients DB while the request is in flight.
	dir2 := t.TempDir()
	metrics2 := filepath.Join(dir2, "metrics2.db")
	w, err := store.Open(metrics2, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	next := st.cfg
	next.DB = metrics2
	next.ClientsDB = filepath.Join(dir2, "oauth2.db")
	if err := st.apply(next); err != nil {
		t.Fatal(err)
	}
	// Query should still succeed against oldDB because apply waits for in-flight requests.
	close(release)
	<-done
	if rec.Code != http.StatusOK {
		t.Fatalf("in-flight request failed after reload: status=%d body=%s", rec.Code, rec.Body.String())
	}
	st.retiring.Wait()
	if _, err := oldDB.Flushes(context.Background(), time.Time{}, time.Time{}, 1); err == nil {
		t.Fatal("old DB was not closed after in-flight request completed")
	}
}

func TestSetSocketGroupEmptyPreservesOwner(t *testing.T) {
	st := testState(t)
	before, err := os.Stat(st.cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	if err := setSocketGroup(st.cfg.Listen, ""); err != nil {
		t.Fatalf("setSocketGroup empty failed: %v", err)
	}
	after, err := os.Stat(st.cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	bstat := before.Sys().(*syscall.Stat_t)
	astat := after.Sys().(*syscall.Stat_t)
	if astat.Uid != bstat.Uid || astat.Gid != uint32(os.Getegid()) {
		t.Fatalf("socket uid:gid = %d:%d, want %d:%d", astat.Uid, astat.Gid, bstat.Uid, os.Getegid())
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
		APISecret:  filepath.Join(dir, "api-secret.key"),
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

func TestNewStateErrors(t *testing.T) {
	dir := t.TempDir()
	metrics := filepath.Join(dir, "metrics.db")
	opened, err := store.Open(metrics, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	base := api.Settings{
		BaseURL:    "https://procmon.example/procmon",
		Listen:     filepath.Join(dir, "api.sock"),
		ListenMode: 0o660,
		DB:         metrics,
		ClientsDB:  filepath.Join(dir, "oauth.db"),
		SigningKey: filepath.Join(dir, "key.pem"),
		APISecret:  filepath.Join(dir, "api-secret.key"),
		TokenTTL:   time.Hour,
	}

	// Missing metrics DB.
	c1 := base
	c1.DB = filepath.Join(dir, "missing.db")
	if _, err := newState(c1); err == nil {
		t.Fatal("newState accepted missing DB")
	}

	// Unwritable ClientsDB.
	c2 := base
	c2.ClientsDB = filepath.Join(blocker, "oauth.db")
	if _, err := newState(c2); err == nil {
		t.Fatal("newState accepted bad ClientsDB")
	}

	// Unreadable SigningKey (directory).
	c3 := base
	c3.SigningKey = dir
	if _, err := newState(c3); err == nil {
		t.Fatal("newState accepted directory SigningKey")
	}

	// Unreadable APISecret (directory).
	c3b := base
	c3b.APISecret = dir
	if _, err := newState(c3b); err == nil {
		t.Fatal("newState accepted directory APISecret")
	}

	// Invalid TokenTTL fails newHandler.
	c4 := base
	c4.TokenTTL = 0
	if _, err := newState(c4); err == nil {
		t.Fatal("newState accepted 0 TokenTTL")
	}

	// Relative Listen fails listen.
	c5 := base
	c5.Listen = "relative.sock"
	if _, err := newState(c5); err == nil {
		t.Fatal("newState accepted relative Listen")
	}
}

func TestReloadSuccessSocketSwapKeySwapAndErrors(t *testing.T) {
	st := testState(t)
	dir := t.TempDir()

	// Successful st.reload via TOML file changing socket path, mode, signing key, and base_url.
	newSock := filepath.Join(dir, "new.sock")
	oldSock := st.cfg.Listen
	newKey := filepath.Join(dir, "key2.pem")
	cfgPath := filepath.Join(dir, "api.toml")
	body := "base_url = \"https://procmon.example/v2\"\n" +
		"listen = \"" + newSock + "\"\n" +
		"listen_mode = \"0600\"\n" +
		"db = \"" + st.cfg.DB + "\"\n" +
		"clients_db = \"" + st.cfg.ClientsDB + "\"\n" +
		"signing_key = \"" + newKey + "\"\n" +
		"token_ttl = \"30m\"\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	st.reload(cfgPath)
	if st.cfg.Listen != newSock || st.cfg.BaseURL != "https://procmon.example/v2" || st.cfg.SigningKey != newKey {
		t.Fatalf("reload did not apply config: %+v", st.cfg)
	}
	if _, err := os.Stat(oldSock); !os.IsNotExist(err) {
		t.Fatalf("old socket %s was not removed (err=%v)", oldSock, err)
	}
	if status := get(st, "/v2/openapi.json"); status != http.StatusOK {
		t.Fatalf("reloaded prefix status = %d", status)
	}

	// Mode-only restageSocket succeeds.
	modeOnly := st.cfg
	modeOnly.ListenMode = 0o660
	if err := st.apply(modeOnly); err != nil {
		t.Fatalf("mode-only apply failed: %v", err)
	}
	fi, err := os.Stat(newSock)
	if err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("restaged mode = %v, err = %v", fi.Mode().Perm(), err)
	}

	// apply error paths: bad ClientsDB, bad SigningKey, bad TokenTTL (newHandler error), bad new Listen.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badClients := st.cfg
	badClients.ClientsDB = filepath.Join(blocker, "oauth.db")
	if err := st.apply(badClients); err == nil {
		t.Fatal("apply accepted bad ClientsDB")
	}

	badKey := st.cfg
	badKey.SigningKey = dir
	if err := st.apply(badKey); err == nil {
		t.Fatal("apply accepted directory SigningKey")
	}

	badSecret := st.cfg
	badSecret.APISecret = dir
	if err := st.apply(badSecret); err == nil {
		t.Fatal("apply accepted directory APISecret")
	}

	rotatedSecret := st.cfg
	rotatedSecret.APISecret = filepath.Join(dir, "rotated-api-secret.key")
	if err := st.apply(rotatedSecret); err != nil {
		t.Fatalf("apply rotated APISecret failed: %v", err)
	}
	if _, err := os.Stat(rotatedSecret.APISecret); err != nil {
		t.Fatalf("rotated api secret file not created: %v", err)
	}

	badTTL := st.cfg
	badTTL.TokenTTL = 0
	if err := st.apply(badTTL); err == nil {
		t.Fatal("apply accepted 0 TokenTTL")
	}

	badListen := st.cfg
	badListen.Listen = "relative.sock"
	if err := st.apply(badListen); err == nil {
		t.Fatal("apply accepted relative Listen")
	}

	// restageSocket fails when socket path does not exist.
	missingSock := st.cfg
	missingSock.Listen = filepath.Join(dir, "gone.sock")
	missingSock.ListenMode = 0o600
	if err := restageSocket(st.cfg, missingSock); err == nil {
		t.Fatal("restageSocket accepted missing socket")
	}
}

func TestReloadRotatesKeyAndSecretInPlaceAndRestagesGroup(t *testing.T) {
	st := testState(t)
	oldKeyN := st.key.N
	oldSecret := append([]byte(nil), st.secret...)

	// Replace signing key and api secret in place at the exact same paths.
	if err := os.Remove(st.cfg.SigningKey); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(st.cfg.APISecret); err != nil {
		t.Fatal(err)
	}
	if err := st.apply(st.cfg); err != nil {
		t.Fatalf("in-place reload failed: %v", err)
	}
	if st.key.N.Cmp(oldKeyN) == 0 {
		t.Fatal("in-place signing key rotation did not load new key")
	}
	if bytes.Equal(st.secret, oldSecret) {
		t.Fatal("in-place api secret rotation did not load new secret")
	}

	// Restage changing both mode and group succeeds cleanly.
	grp, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}
	next := st.cfg
	next.ListenMode = 0o600
	next.ListenGroup = grp.Name
	if err := st.apply(next); err != nil {
		t.Fatalf("restage mode+group failed: %v", err)
	}
	fi, err := os.Stat(next.Listen)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("restaged mode = %v, err = %v", fi.Mode().Perm(), err)
	}
}
