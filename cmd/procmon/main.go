//go:build linux && (amd64 || arm64 || riscv64)

// procmon monitors system calls from processes inside LXC containers for
// audit purposes and periodically writes the totals to SQLite.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/majestrate/procmon/internal/agent"
	"github.com/majestrate/procmon/internal/bpf"
	"github.com/majestrate/procmon/internal/config"
	"github.com/majestrate/procmon/internal/lxc"
	"github.com/majestrate/procmon/internal/store"
)

type collector interface {
	agent.Collector
	Validate() error
	Close() error
}

var loadCollector = func() (collector, error) {
	return bpf.Load()
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("procmon stopped", "err", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("procmon", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: procmon [-config path]")
		fs.PrintDefaults()
	}
	configPath := fs.String("config", "/etc/procmon/procmon.toml", "TOML configuration file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments %q", fs.Args())
	}
	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		return err
	}

	level := slog.LevelInfo
	if cfg.Debug {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	coll, err := loadCollector()
	if err != nil {
		return fmt.Errorf("ebpf startup check failed: %w", err)
	}
	defer coll.Close()
	if err := coll.Validate(); err != nil {
		return fmt.Errorf("ebpf startup check failed: %w", err)
	}

	root, err := lxc.ResolveRoot(cfg.CgroupRoot)
	if err != nil {
		return err
	}

	db, err := store.Open(cfg.DB, cfg.Retain)
	if err != nil {
		return err
	}
	defer db.Close()
	if cfg.VacuumOnStart {
		slog.Info("vacuuming database", "db", cfg.DB)
		if err := db.Vacuum(); err != nil {
			return err
		}
	}

	slog.Info("procmon starting",
		"db", cfg.DB,
		"cgroup_root", root,
		"payload_prefix", cfg.PayloadPrefix,
		"flush_interval", cfg.FlushInterval.String(),
		"vacuum_interval", cfg.VacuumInterval.String(),
		"vacuum_on_start", cfg.VacuumOnStart,
		"retain", cfg.Retain.String(),
	)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	app := &agent.Agent{
		Collector: coll,
		Store:     db,
		Discover:  lxc.Discoverer{Root: root, Prefix: cfg.PayloadPrefix},
		OnReady:   notifyReady,
	}
	return app.Run(ctx, cfg, hup, func() (config.Settings, error) {
		return config.LoadConfig(*configPath)
	})
}

func notifyReady() {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return
	}
	if strings.HasPrefix(sock, "@") {
		sock = "\x00" + sock[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		slog.Warn("systemd notify dial failed", "err", err)
		return
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte("READY=1")); err != nil {
		slog.Warn("systemd notify write failed", "err", err)
	}
}
