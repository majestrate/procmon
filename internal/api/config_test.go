//go:build linux && (amd64 || arm64)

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
	if cfg.SigningKey != "/var/lib/procmon/oauth-signing.pem" {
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
