//go:build linux && (amd64 || arm64 || riscv64)

package config

import (
	"os"
	"testing"
	"time"

	"github.com/majestrate/procmon/internal/lxc"
)

func TestLoadConfigDefaults(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/procmon.toml"
	if err := os.WriteFile(path, []byte("debug = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DB != "/var/lib/procmon/metrics.db" || cfg.CgroupRoot != "/sys/fs/cgroup" {
		t.Fatalf("paths = %+v", cfg)
	}
	if cfg.PayloadPrefix != lxc.DefaultPrefix {
		t.Fatalf("prefix = %q", cfg.PayloadPrefix)
	}
	if cfg.FlushInterval != 30*time.Second || cfg.DiscoverInterval != 2*time.Second {
		t.Fatalf("intervals = %+v", cfg)
	}
	if cfg.Retain != 7*24*time.Hour || cfg.VacuumInterval != 0 || cfg.VacuumOnStart || !cfg.Debug {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestVacuumInterval(t *testing.T) {
	dir := t.TempDir()
	for _, body := range []string{
		"vacuum_interval = \"0\"\n",
		"vacuum_interval = \"0s\"\n",
		"vacuum_interval = 0\n",
	} {
		path := dir + "/procmon.toml"
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(path)
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if cfg.VacuumInterval != 0 {
			t.Fatalf("%q vacuum_interval = %v", body, cfg.VacuumInterval)
		}
	}
	path := dir + "/procmon.toml"
	if err := os.WriteFile(path, []byte("vacuum_interval = \"24h\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.VacuumInterval != 24*time.Hour || cfg.VacuumOnStart {
		t.Fatalf("vacuum = %+v", cfg)
	}
	if err := os.WriteFile(path, []byte("vacuum_on_start = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.VacuumOnStart || cfg.VacuumInterval != 0 {
		t.Fatalf("vacuum_on_start = %+v", cfg)
	}
}

func TestRetainZero(t *testing.T) {
	dir := t.TempDir()
	for _, body := range []string{
		"retain = \"0\"\n",
		"retain = \"0s\"\n",
		"retain = 0\n",
	} {
		path := dir + "/procmon.toml"
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(path)
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if cfg.Retain != 0 {
			t.Fatalf("%q retain = %v", body, cfg.Retain)
		}
	}
}

func TestLoadConfigRejects(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/procmon.toml"
	cases := []string{
		"flush_interval = \"0\"\n",
		"flush_interval = \"notaduration\"\n",
		"flush_interval = true\n",
		"flush_interval = 1.5\n",
		"discover_interval = \"-1s\"\n",
		"retain = \"-1s\"\n",
		"vacuum_interval = \"-1s\"\n",
		"flush_interval = 30\n",
		"vacuum_interval = 24\n",
		"vacuum_on_start = \"true\"\n",
		"db = [\n",
		"db = \"/var/lib/procmon/metrics.db\"\nflush-interval = \"30s\"\n",
	}
	for _, body := range cases {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err == nil {
			t.Fatalf("accepted %q", body)
		}
	}
	if _, err := LoadConfig(dir + "/missing.toml"); err == nil {
		t.Fatal("missing config file was accepted")
	}
}

func TestLoadConfigExplicitValues(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/procmon.toml"
	body := `
db = "/tmp/custom.db"
cgroup_root = "/sys/fs/cgroup/unified"
payload_prefix = "custom.payload."
flush_interval = "15s"
discover_interval = "5s"
retain = "48h"
vacuum_interval = "12h"
vacuum_on_start = true
debug = true
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DB != "/tmp/custom.db" || cfg.CgroupRoot != "/sys/fs/cgroup/unified" || cfg.PayloadPrefix != "custom.payload." {
		t.Fatalf("paths = %+v", cfg)
	}
	if cfg.FlushInterval != 15*time.Second || cfg.DiscoverInterval != 5*time.Second || cfg.Retain != 48*time.Hour || cfg.VacuumInterval != 12*time.Hour || !cfg.VacuumOnStart || !cfg.Debug {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestExampleConfig(t *testing.T) {
	cfg, err := LoadConfig("../../contrib/procmon.toml")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DB != "/var/lib/procmon/metrics.db" || cfg.Retain != 0 || cfg.VacuumInterval != 0 || cfg.VacuumOnStart {
		t.Fatalf("example = %+v", cfg)
	}
	if cfg.FlushInterval != 30*time.Second || cfg.DiscoverInterval != 2*time.Second {
		t.Fatalf("example intervals = %+v", cfg)
	}
	if cfg.PayloadPrefix != lxc.DefaultPrefix || cfg.Debug {
		t.Fatalf("example = %+v", cfg)
	}
}
