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
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `procmon counts system calls made by processes inside LXC containers and writes the totals to SQLite.

The eBPF program attaches to the raw syscall tracepoint, which fires for userland entries. A task is counted when a cgroup v2 ancestor is a directory named lxc.payload.<name> (LXC's payload cgroup). The innermost matching payload wins, so nested LXC is attributed to the inner container. Docker containers are omitted. lxc.monitor.* holds the host-side monitor and is omitted. This build is x86-64 and expects Debian Trixie with cgroup v2.

Aggregates live in a per-CPU kernel hash keyed by container cgroup, process comm, and syscall number. Each flush moves that hash into SQLite and starts a new window. calls is the number of entries, errors counts returns in [-4095, -1], and total_ns is the sum of time spent in the call.

Times in the database are unix nanoseconds.

  syscall_stats(window_start, window_end, container, cgroup_id, comm,
                syscall_nr, syscall_name, calls, errors, total_ns)
  collector_flushes(window_start, window_end, container_count, row_count,
                    calls, errors, dropped, walks)

dropped counts aggregates that did not fit in the kernel map. walks counts cgroup-ancestor walks after a cache miss.

Example, totals for the last hour:

  sqlite3 /var/lib/procmon/metrics.db \
    "SELECT container, syscall_name, SUM(calls) AS calls, SUM(errors) AS errors
     FROM syscall_stats
     WHERE window_end > (strftime('%%s','now') - 3600) * 1000000000
     GROUP BY container, syscall_name
     ORDER BY calls DESC;"

Build (Debian Trixie packages: golang-go, clang, libbpf-dev, linux-libc-dev):

  go generate ./internal/bpf/
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o procmon ./cmd/procmon

The daemon needs CAP_BPF, CAP_PERFMON, and permission to read cgroupfs.
The systemd unit grants those to root.

  sudo make install
  make deb    # dist/procmon_0.1.0-1_amd64.deb, requires nfpm

`)
		fs.PrintDefaults()
	}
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
