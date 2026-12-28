//go:build linux && (amd64 || arm64 || riscv64)

// procmon-api serves procmon's SQLite stats on a unix socket.
// A TLS terminator proxies to that socket. Configuration is a TOML file.
// OAuth clients live in a separate SQLite database.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/majestrate/procmon/internal/api"
	"github.com/majestrate/procmon/internal/oauth"
)

const usage = "Usage: procmon-api [-config path] [client add [id] | client remove <id> | client list]"

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("procmon-api stopped", "err", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("procmon-api", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), usage)
		fs.PrintDefaults()
	}
	configPath := fs.String("config", "/etc/procmon/api.toml", "TOML configuration file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	cfg, err := api.LoadConfig(*configPath)
	if err != nil {
		return err
	}

	level := slog.LevelInfo
	if cfg.Debug {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	if fs.NArg() > 0 {
		return runClient(cfg, fs.Args())
	}
	return serve(cfg, *configPath)
}

func runClient(cfg api.Settings, args []string) error {
	if len(args) < 2 || args[0] != "client" {
		return fmt.Errorf("%s", usage)
	}
	clients, err := oauth.OpenClients(cfg.ClientsDB)
	if err != nil {
		return err
	}
	defer clients.Close()

	switch args[1] {
	case "add":
		if len(args) > 3 {
			return fmt.Errorf("usage: procmon-api client add [id]")
		}
		id := ""
		if len(args) == 3 {
			id = args[2]
		}
		id, secret, err := clients.Add(id)
		if err != nil {
			return err
		}
		fmt.Printf("client_id=%s\nclient_secret=%s\n", id, secret)
		return nil
	case "remove":
		if len(args) != 3 {
			return fmt.Errorf("usage: procmon-api client remove <id>")
		}
		return clients.Remove(args[2])
	case "list":
		if len(args) != 2 {
			return fmt.Errorf("usage: procmon-api client list")
		}
		listed, err := clients.List()
		if err != nil {
			return err
		}
		for _, cl := range listed {
			fmt.Printf("%s\t%s\n", cl.ID, cl.Created.Format(time.RFC3339))
		}
		return nil
	default:
		return fmt.Errorf("%s", usage)
	}
}
