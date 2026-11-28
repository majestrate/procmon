# procmon

procmon counts system calls made by processes inside LXC containers and writes the totals to SQLite.

The eBPF program attaches to the raw syscall tracepoint, which fires for userland entries. A task is counted when a cgroup v2 ancestor is a directory named `lxc.payload.<name>` (LXC's payload cgroup). The innermost matching payload wins, so nested LXC is attributed to the inner container. Docker containers are omitted. `lxc.monitor.*` holds the host-side monitor and is omitted. This build is x86-64 and expects Debian Trixie with cgroup v2.

Aggregates live in a per-CPU kernel hash keyed by container cgroup, process comm, and syscall number. Each flush moves that hash into SQLite and starts a new window. `calls` is the number of entries, `errors` counts returns in [-4095, -1], and `total_ns` is the sum of time spent in the call.

Times in the database are unix nanoseconds.

```
syscall_stats(window_start, window_end, container, cgroup_id, comm,
              syscall_nr, syscall_name, calls, errors, total_ns)
collector_flushes(window_start, window_end, container_count, row_count,
                  calls, errors, dropped, walks)
```

`dropped` counts aggregates that did not fit in the kernel map. `walks` counts cgroup-ancestor walks after a cache miss.

Example, totals for the last hour:

```
sqlite3 /var/lib/procmon/metrics.db \
  "SELECT container, syscall_name, SUM(calls) AS calls, SUM(errors) AS errors
   FROM syscall_stats
   WHERE window_end > (strftime('%s','now') - 3600) * 1000000000
   GROUP BY container, syscall_name
   ORDER BY calls DESC;"
```

Build (Debian Trixie packages: golang-go, clang, libbpf-dev, linux-libc-dev):

```
go generate ./internal/bpf/
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o procmon ./cmd/procmon
```

The daemon needs `CAP_BPF`, `CAP_PERFMON`, and permission to read cgroupfs. The systemd unit grants those to root.

```
sudo make install
make deb    # dist/procmon_0.1.0-1_amd64.deb, requires nfpm
```
