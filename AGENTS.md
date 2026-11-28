# procmon

procmon monitors system calls made by processes inside LXC containers for audit purposes and writes the totals to SQLite.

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
make generate
go run ./cmd/build    # bin/procmon, bin/procmon-api, and dist/procmon_<version>-1_amd64.deb
make build            # generate, then go run ./cmd/build
sudo make install
```

The release version is the variable in `internal/version/version.go`. `make build VERSION=0.3.0-dev.g0123456789ab` replaces it for that build. CI branch builds set `<version>-dev.g<12-char git hash>` that way. Tag builds leave the variable alone. `.github/workflows/setup.yml` checks out the repo and installs Go, clang, and the eBPF headers. The unit-test, branch, and tag workflows call it. `.github/workflows/test.yml` runs the unit tests; the branch and tag package workflows call it and build only after it passes. Pull requests run the unit tests on their own. The man page source is the Go template `contrib/man/procmon.8.tmpl`. The daemon needs `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`, and permission to read cgroupfs. The systemd unit grants those to root. On a Debian kernel, `kernel.perf_event_paranoid` above 2 allows `perf_event_open` of a tracepoint for a process that holds `CAP_SYS_ADMIN`.

Configuration is a TOML file, by default `/etc/procmon/procmon.toml`. An example is `contrib/procmon.toml`.

```
db = "/var/lib/procmon/metrics.db"
flush_interval = "30s"
discover_interval = "2s"
retain = "0"
vacuum_interval = "0"
vacuum_on_start = false
```

`retain` of `0` keeps every row. A duration such as `168h` deletes older samples. When `retain` is omitted, the default is `168h`. The file installed with the package sets `0`. `vacuum_interval` of `0` disables periodic `VACUUM`. A duration such as `24h` rewrites the database on that interval and returns pages freed by retention to the OS. When `vacuum_interval` is omitted, the default is `0`. `vacuum_on_start` rewrites the database once, after it is opened and before cgroup discovery or tracepoint attach. The default is false. A reload does not vacuum again.

```
procmon -config /etc/procmon/procmon.toml
```

## procmon-api

`procmon-api` is a separate process. It reads the SQLite database and serves the stats over HTTP on a unix socket. It does not terminate TLS. Configuration is a TOML file, by default `/etc/procmon/api.toml`. An example is `contrib/procmon-api.toml`.

`base_url` is the public `https` URL of this API, as reached through the TLS terminator. A path on that URL is the prefix for every route. The terminator forwards that path unchanged. The normalized base URL is the token `iss` and `aud`.

```
base_url = "https://procmon.example/procmon"
listen = "/run/procmon/api.sock"
listen_mode = "0660"
listen_group = "www-data"
db = "/var/lib/procmon/metrics.db"
clients_db = "/var/lib/procmon/oauth.db"
token_ttl = "1h"
```

`listen_group` is the TLS terminator's group, so it can connect to the socket. On first start the process writes an RSA signing key beside the metrics database, mode `0600`. OAuth client ids and secret hashes live in `clients_db`, a SQLite database used only by this process. The secret is printed once, when the client is added. The database keeps an Argon2i hash of it, with a random salt. With an empty client database every token request fails until a client is added. Removing a client rejects that client's outstanding tokens.

With that `base_url`, the token endpoint is `POST /procmon/oauth/token` and the discovery document is `GET /.well-known/oauth-authorization-server/procmon`. `GET /procmon/openapi.json` and `GET /procmon/oauth/jwks` are unauthenticated. Data routes require the bearer token from the `client_credentials` grant. `GET /procmon/v1/syscalls` returns the assigned x86-64 syscall numbers and names. Numbers the ABI never assigned are omitted.

The process has to be able to read the metrics database directory and the client database directory. SQLite's WAL mode uses files next to each database.

`procmon.target` starts `procmon.service` and `procmon-api.service`. `/usr/lib/tmpfiles.d/procmon.conf` creates `/run/procmon` for the socket.

```
systemctl enable --now procmon.target
procmon-api -config /etc/procmon/api.toml client add procmon
procmon-api -config /etc/procmon/api.toml client list
procmon-api -config /etc/procmon/api.toml client remove procmon
procmon-api -config /etc/procmon/api.toml
```

`client add` prints `client_id` and `client_secret` on stdout. `client list` prints ids and creation times.

```
curl -u procmon:"$CLIENT_SECRET" \
  -d grant_type=client_credentials \
  https://procmon.example/procmon/oauth/token

curl -H "Authorization: Bearer $TOKEN" \
  'https://procmon.example/procmon/v1/syscall-stats?since=1h&container=ygg'

curl -H "Authorization: Bearer $TOKEN" \
  https://procmon.example/procmon/v1/syscalls

curl https://procmon.example/procmon/openapi.json
curl https://procmon.example/.well-known/oauth-authorization-server/procmon
```

The same paths are on the unix socket. Metadata still names `base_url`, not the socket.

`since` and `until` are RFC3339 timestamps, or a Go duration such as `1h` meaning that far before now. `until` is exclusive. `since=1h` matches the last hour.
