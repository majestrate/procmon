//go:build linux && (amd64 || arm64 || riscv64)

package api

import (
	"os"
	"testing"
	"time"
)

func TestLoadConfigBaseURL(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/api.toml"
	body := []byte(`
base_url = "https://procmon.example/procmon/"
listen_group = "www-data"
token_ttl = "30m"
debug = true
`)
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BaseURL != "https://procmon.example/procmon" {
		t.Fatalf("base_url = %s", cfg.BaseURL)
	}
	if cfg.Listen != "/run/procmon/api.sock" || cfg.ListenMode != 0o660 {
		t.Fatalf("listen = %s mode %o", cfg.Listen, cfg.ListenMode)
	}
	if cfg.DB != "/var/lib/procmon/metrics.db" || cfg.ClientsDB != "/var/lib/procmon/oauth.db" {
		t.Fatalf("defaults = %+v", cfg)
	}
	if cfg.SigningKey != "/var/lib/procmon/oauth-signing.pem" || cfg.APISecret != "/var/lib/procmon/api-secret.key" {
		t.Fatalf("key paths = %+v", cfg)
	}
	if cfg.TokenTTL != 30*time.Minute || !cfg.Debug || cfg.ListenGroup != "www-data" {
		t.Fatalf("cfg = %+v", cfg)
	}

	bad := dir + "/bad.toml"
	if err := os.WriteFile(bad, []byte("base_url = \"http://procmon.example\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(bad); err == nil {
		t.Fatal("http base_url was accepted")
	}
	if err := os.WriteFile(bad, []byte("base_url = \"https://procmon.example\"\nissuer = \"x\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(bad); err == nil {
		t.Fatal("unknown field was accepted")
	}
	if err := os.WriteFile(bad, []byte("base_url = \"https://procmon.example\"\nclient_id = \"procmon\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(bad); err == nil {
		t.Fatal("client_id field was accepted")
	}

	explicit := dir + "/explicit.toml"
	if err := os.WriteFile(explicit, []byte("base_url = \"https://procmon.example\"\nclients_db = \"/var/lib/procmon/clients.db\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadConfig(explicit)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientsDB != "/var/lib/procmon/clients.db" {
		t.Fatalf("clients_db = %s", cfg.ClientsDB)
	}
}

func TestLoadConfigValidationErrorsAndExplicitPaths(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadConfig(dir + "/missing.toml"); err == nil {
		t.Fatal("missing file was accepted")
	}

	cases := []struct {
		name string
		body string
	}{
		{"missing_base_url", "debug = true\n"},
		{"relative_listen", "base_url = \"https://procmon.example\"\nlisten = \"api.sock\"\n"},
		{"bad_mode_non_octal", "base_url = \"https://procmon.example\"\nlisten_mode = \"999\"\n"},
		{"bad_mode_no_owner_rw", "base_url = \"https://procmon.example\"\nlisten_mode = \"0440\"\n"},
		{"bad_mode_special_bit", "base_url = \"https://procmon.example\"\nlisten_mode = \"1660\"\n"},
		{"bad_ttl_syntax", "base_url = \"https://procmon.example\"\ntoken_ttl = \"forever\"\n"},
		{"bad_ttl_too_short", "base_url = \"https://procmon.example\"\ntoken_ttl = \"500ms\"\n"},
		{"bad_ttl_too_long", "base_url = \"https://procmon.example\"\ntoken_ttl = \"25h\"\n"},
	}
	for _, tc := range cases {
		p := dir + "/" + tc.name + ".toml"
		if err := os.WriteFile(p, []byte(tc.body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(p); err == nil {
			t.Fatalf("%s: LoadConfig unexpectedly succeeded", tc.name)
		}
	}

	fullPath := dir + "/full.toml"
	full := `
base_url = "https://procmon.example"
listen = "/tmp/procmon.sock"
listen_mode = "0600"
db = "/tmp/m.db"
clients_db = "/tmp/c.db"
signing_key = "/tmp/k.pem"
api_secret = "/tmp/api.key"
token_ttl = "2h"
`
	if err := os.WriteFile(fullPath, []byte(full), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(fullPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "/tmp/procmon.sock" || cfg.ListenMode != 0o600 || cfg.DB != "/tmp/m.db" || cfg.ClientsDB != "/tmp/c.db" || cfg.SigningKey != "/tmp/k.pem" || cfg.APISecret != "/tmp/api.key" || cfg.TokenTTL != 2*time.Hour {
		t.Fatalf("explicit cfg = %+v", cfg)
	}
}
