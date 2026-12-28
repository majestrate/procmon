//go:build linux && (amd64 || arm64 || riscv64)

package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/majestrate/procmon/internal/oauth"
)

func TestClientCommands(t *testing.T) {
	dir := t.TempDir()
	cfgPath := dir + "/api.toml"
	clientsPath := dir + "/oauth.db"
	body := "base_url = \"https://procmon.example\"\n" +
		"db = \"/no/such/procmon-metrics.db\"\n" +
		"clients_db = \"" + clientsPath + "\"\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := captureRun(t, []string{"-config", cfgPath, "client", "add", "procmon"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/no/such/procmon-metrics.db"); !os.IsNotExist(err) {
		t.Fatalf("metrics database was touched: %v", err)
	}
	id, secret, ok := parseAdded(out)
	if !ok || id != "procmon" || secret == "" {
		t.Fatalf("add output = %q", out)
	}

	clients, err := oauth.OpenClients(clientsPath)
	if err != nil {
		t.Fatal(err)
	}
	defer clients.Close()
	valid, err := clients.Valid("procmon", secret)
	if err != nil || !valid {
		t.Fatalf("stored client valid = %v %v", valid, err)
	}
	clients.Close()

	listed, err := captureRun(t, []string{"-config", cfgPath, "client", "list"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(listed, "procmon\t") || strings.Contains(listed, secret) {
		t.Fatalf("list = %q", listed)
	}

	again, err := captureRun(t, []string{"-config", cfgPath, "client", "add", "procmon"})
	if err == nil {
		t.Fatalf("duplicate add succeeded: %s", again)
	}

	generated, err := captureRun(t, []string{"-config", cfgPath, "client", "add"})
	if err != nil {
		t.Fatal(err)
	}
	genID, genSecret, ok := parseAdded(generated)
	if !ok || genID == "" || genID == "procmon" || genSecret == "" {
		t.Fatalf("generated add = %q", generated)
	}

	if _, err := captureRun(t, []string{"-config", cfgPath, "client", "remove", "procmon"}); err != nil {
		t.Fatal(err)
	}
	if _, err := captureRun(t, []string{"-config", cfgPath, "client", "remove", "procmon"}); err == nil {
		t.Fatal("second remove succeeded")
	}
	if _, err := captureRun(t, []string{"-config", cfgPath, "client", "add", "has space"}); err == nil {
		t.Fatal("invalid client id was accepted")
	}
	if _, err := captureRun(t, []string{"-config", cfgPath, "nope"}); err == nil {
		t.Fatal("unknown command was accepted")
	}
	if _, err := captureRun(t, []string{"-config", cfgPath, "client", "add", "a", "b"}); err == nil {
		t.Fatal("client add with extra arg was accepted")
	}
	if _, err := captureRun(t, []string{"-config", cfgPath, "client", "remove"}); err == nil {
		t.Fatal("client remove without id was accepted")
	}
	if _, err := captureRun(t, []string{"-config", cfgPath, "client", "list", "extra"}); err == nil {
		t.Fatal("client list with extra arg was accepted")
	}
	if _, err := captureRun(t, []string{"-config", cfgPath, "client", "unknown"}); err == nil {
		t.Fatal("unknown client subcommand was accepted")
	}

	// Help flag returns nil; invalid flag and missing config fail.
	if _, err := captureRun(t, []string{"-h"}); err != nil {
		t.Fatalf("run(-h) = %v", err)
	}
	if _, err := captureRun(t, []string{"-nope"}); err == nil {
		t.Fatal("unknown flag was accepted")
	}
	if _, err := captureRun(t, []string{"-config", dir + "/missing.toml"}); err == nil {
		t.Fatal("missing config was accepted")
	}

	// Debug config and OpenClients failure in runClient.
	blocker := dir + "/blocker"
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badClientCfg := dir + "/badclient.toml"
	if err := os.WriteFile(badClientCfg, []byte(
		"base_url = \"https://procmon.example\"\n"+
			"clients_db = \""+blocker+"/oauth.db\"\n"+
			"debug = true\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := captureRun(t, []string{"-config", badClientCfg, "client", "list"}); err == nil {
		t.Fatal("runClient succeeded with unwritable clients_db")
	}
}

func parseAdded(out string) (id, secret string, ok bool) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		return "", "", false
	}
	id, ok = strings.CutPrefix(lines[0], "client_id=")
	if !ok || id == "" {
		return "", "", false
	}
	secret, ok = strings.CutPrefix(lines[1], "client_secret=")
	if !ok || secret == "" {
		return "", "", false
	}
	return id, secret, true
}

func captureRun(t *testing.T, args []string) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	runErr := run(args)
	if err := w.Close(); err != nil {
		os.Stdout = old
		t.Fatal(err)
	}
	os.Stdout = old
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	return buf.String(), runErr
}
