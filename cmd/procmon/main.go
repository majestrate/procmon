//go:build linux && amd64

// procmon counts system calls from processes inside LXC containers and
// periodically writes the totals to SQLite.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/majestrate/procmon/internal/agent"
	"github.com/majestrate/procmon/internal/bpf"
	"github.com/majestrate/procmon/internal/lxc"
	"github.com/majestrate/procmon/internal/store"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("procmon stopped", "err", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("procmon", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dbPath := fs.String("db", "/var/lib/procmon/metrics.db", "SQLite database path")
	flushEvery := fs.Duration("flush-interval", 30*time.Second, "how often to write in-memory aggregates to SQLite")
	discoverEvery := fs.Duration("discover-interval", 2*time.Second, "how often to rescan for LXC payload cgroups")
	cgroupRoot := fs.String("cgroup-root", "/sys/fs/cgroup", "cgroup v2 mountpoint")
	prefix := fs.String("payload-prefix", lxc.DefaultPrefix, "directory name prefix of an LXC payload cgroup")
	retain := fs.Duration("retain", 7*24*time.Hour, "delete samples older than this; 0 keeps every row")
	debug := fs.Bool("debug", false, "log cgroup paths and cache details")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments %q", fs.Args())
	}
	if *flushEvery <= 0 || *discoverEvery <= 0 {
		return fmt.Errorf("flush-interval and discover-interval must be positive")
	}
	if *retain < 0 {
		return fmt.Errorf("retain must be zero or positive")
	}

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	root, err := lxc.ResolveRoot(*cgroupRoot)
	if err != nil {
		return err
	}

	db, err := store.Open(*dbPath, *retain)
	if err != nil {
		return err
	}
	defer db.Close()

	coll, err := bpf.Load()
	if err != nil {
		return err
	}
	defer coll.Close()

	slog.Info("procmon starting",
		"db", *dbPath,
		"cgroup_root", root,
		"payload_prefix", *prefix,
		"flush_interval", flushEvery.String(),
		"retain", retain.String(),
	)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	app := &agent.Agent{
		Collector: coll,
		Store:     db,
		Discover:  lxc.Discoverer{Root: root, Prefix: *prefix},
	}
	return app.Run(ctx, *flushEvery, *discoverEvery, hup)
}
