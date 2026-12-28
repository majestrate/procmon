//go:build linux && (amd64 || arm64 || riscv64)

package api

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/majestrate/procmon/internal/oauth"
	"github.com/pelletier/go-toml/v2"
)

// Settings is the procmon-api configuration loaded from TOML.
type Settings struct {
	BaseURL     string
	Listen      string
	ListenMode  os.FileMode
	ListenGroup string
	DB          string
	ClientsDB   string
	SigningKey  string
	APISecret   string
	TokenTTL    time.Duration
	Debug       bool
}

type fileConfig struct {
	BaseURL     string `toml:"base_url"`
	Listen      string `toml:"listen"`
	ListenMode  string `toml:"listen_mode"`
	ListenGroup string `toml:"listen_group"`
	DB          string `toml:"db"`
	ClientsDB   string `toml:"clients_db"`
	SigningKey  string `toml:"signing_key"`
	APISecret   string `toml:"api_secret"`
	TokenTTL    string `toml:"token_ttl"`
	Debug       bool   `toml:"debug"`
}

// LoadConfig reads a TOML file. Omitted optional fields use the defaults.
// base_url is required and is the public https URL of this API, with an optional path.
func LoadConfig(path string) (Settings, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return Settings{}, err
	}
	dec := toml.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var raw fileConfig
	if err := dec.Decode(&raw); err != nil {
		return Settings{}, fmt.Errorf("%s: %w", path, err)
	}
	return raw.settings()
}

func (raw fileConfig) settings() (Settings, error) {
	if raw.BaseURL == "" {
		return Settings{}, fmt.Errorf("base_url is required")
	}
	base, err := oauth.ParseBaseURL(raw.BaseURL)
	if err != nil {
		return Settings{}, err
	}
	s := Settings{
		BaseURL:     base.URL,
		Listen:      raw.Listen,
		ListenGroup: raw.ListenGroup,
		DB:          raw.DB,
		TokenTTL:    time.Hour,
		Debug:       raw.Debug,
	}
	if s.Listen == "" {
		s.Listen = "/run/procmon/api.sock"
	}
	if !filepath.IsAbs(s.Listen) {
		return Settings{}, fmt.Errorf("listen must be an absolute unix socket path")
	}
	modeText := raw.ListenMode
	if modeText == "" {
		modeText = "0660"
	}
	s.ListenMode, err = parseMode(modeText)
	if err != nil {
		return Settings{}, err
	}
	if s.DB == "" {
		s.DB = "/var/lib/procmon/metrics.db"
	}
	stateDir := filepath.Dir(s.DB)
	s.ClientsDB = raw.ClientsDB
	if s.ClientsDB == "" {
		s.ClientsDB = filepath.Join(stateDir, "oauth.db")
	}
	s.SigningKey = raw.SigningKey
	if s.SigningKey == "" {
		s.SigningKey = filepath.Join(stateDir, "oauth-signing.pem")
	}
	s.APISecret = raw.APISecret
	if s.APISecret == "" {
		s.APISecret = filepath.Join(stateDir, "api-secret.key")
	}
	if raw.TokenTTL != "" {
		s.TokenTTL, err = time.ParseDuration(raw.TokenTTL)
		if err != nil {
			return Settings{}, fmt.Errorf("token_ttl: %w", err)
		}
	}
	if s.TokenTTL < time.Second || s.TokenTTL > 24*time.Hour {
		return Settings{}, fmt.Errorf("token_ttl must be from 1s to 24h")
	}
	return s, nil
}

func parseMode(raw string) (os.FileMode, error) {
	n, err := strconv.ParseUint(raw, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("listen_mode: %w", err)
	}
	mode := os.FileMode(n)
	if mode&^0o777 != 0 || mode&0o600 != 0o600 {
		return 0, fmt.Errorf("listen_mode must include owner read and write")
	}
	return mode, nil
}
