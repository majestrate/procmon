//go:build linux && (amd64 || arm64 || riscv64)

// Package config loads the procmon daemon's TOML configuration.
package config

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/majestrate/procmon/internal/lxc"
	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
)

// Settings is the procmon configuration loaded from TOML.
type Settings struct {
	DB               string
	FlushInterval    time.Duration
	DiscoverInterval time.Duration
	CgroupRoot       string
	PayloadPrefix    string
	Retain           time.Duration
	VacuumInterval   time.Duration
	VacuumOnStart    bool
	Debug            bool
}

type fileConfig struct {
	DB               string       `toml:"db"`
	FlushInterval    tomlDuration `toml:"flush_interval"`
	DiscoverInterval tomlDuration `toml:"discover_interval"`
	CgroupRoot       string       `toml:"cgroup_root"`
	PayloadPrefix    string       `toml:"payload_prefix"`
	Retain           tomlDuration `toml:"retain"`
	VacuumInterval   tomlDuration `toml:"vacuum_interval"`
	VacuumOnStart    bool         `toml:"vacuum_on_start"`
	Debug            bool         `toml:"debug"`
}

// tomlDuration is a Go duration string. An unquoted 0 is also accepted.
// The set flag distinguishes an omitted key from an explicit zero.
type tomlDuration struct {
	set bool
	d   time.Duration
}

func (d *tomlDuration) UnmarshalTOML(value *unstable.Node) error {
	d.set = true
	switch value.Kind {
	case unstable.String:
		parsed, err := time.ParseDuration(string(value.Data))
		if err != nil {
			return err
		}
		d.d = parsed
		return nil
	case unstable.Integer:
		n, err := strconv.ParseInt(string(value.Data), 10, 64)
		if err != nil {
			return err
		}
		if n != 0 {
			return fmt.Errorf("use a duration string such as \"30s\"")
		}
		d.d = 0
		return nil
	default:
		return fmt.Errorf("must be a duration string")
	}
}

// LoadConfig reads a TOML file. Omitted keys use the defaults.
func LoadConfig(path string) (Settings, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return Settings{}, err
	}
	dec := toml.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	dec.EnableUnmarshalerInterface()
	var raw fileConfig
	if err := dec.Decode(&raw); err != nil {
		return Settings{}, fmt.Errorf("%s: %w", path, err)
	}
	return raw.settings()
}

func (raw fileConfig) settings() (Settings, error) {
	s := Settings{
		DB:               raw.DB,
		CgroupRoot:       raw.CgroupRoot,
		PayloadPrefix:    raw.PayloadPrefix,
		FlushInterval:    30 * time.Second,
		DiscoverInterval: 2 * time.Second,
		Retain:           7 * 24 * time.Hour,
		VacuumInterval:   0,
		VacuumOnStart:    raw.VacuumOnStart,
		Debug:            raw.Debug,
	}
	if s.DB == "" {
		s.DB = "/var/lib/procmon/metrics.db"
	}
	if s.CgroupRoot == "" {
		s.CgroupRoot = "/sys/fs/cgroup"
	}
	if s.PayloadPrefix == "" {
		s.PayloadPrefix = lxc.DefaultPrefix
	}
	if raw.FlushInterval.set {
		s.FlushInterval = raw.FlushInterval.d
	}
	if raw.DiscoverInterval.set {
		s.DiscoverInterval = raw.DiscoverInterval.d
	}
	if raw.Retain.set {
		s.Retain = raw.Retain.d
	}
	if raw.VacuumInterval.set {
		s.VacuumInterval = raw.VacuumInterval.d
	}
	if s.FlushInterval <= 0 || s.DiscoverInterval <= 0 {
		return Settings{}, fmt.Errorf("flush_interval and discover_interval must be positive")
	}
	if s.Retain < 0 {
		return Settings{}, fmt.Errorf("retain must be zero or positive")
	}
	if s.VacuumInterval < 0 {
		return Settings{}, fmt.Errorf("vacuum_interval must be zero or positive")
	}
	return s, nil
}
