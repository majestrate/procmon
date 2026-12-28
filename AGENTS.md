# procmon

procmon monitors system calls made by processes inside LXC containers for audit purposes and writes the totals to SQLite.

The eBPF program attaches to the raw syscall tracepoint, which fires for userland entries. A task is counted when a cgroup v2 ancestor is a directory named `lxc.payload.<name>` (LXC's payload cgroup). The innermost matching payload wins, so nested LXC is attributed to the inner container. Docker containers are omitted. `lxc.monitor.*` holds the host-side monitor and is omitted. Packages are built for x86-64, aarch64, and riscv64 and expect Debian Trixie with cgroup v2. Go and Debian call the aarch64 machine arm64. The kernel name is aarch64. amd64 uses the x86-64 syscall table. arm64 uses the aarch64 table. riscv64 uses the riscv64 table.

Aggregates live in a per-CPU kernel hash keyed by container cgroup, leaf cgroup, process id, thread id, parent process id, user id, process name, and syscall number. The process id is the thread group id. The thread id is the task's own id. The parent process id (`ppid`) is the `real_parent` thread group id read via CO-RE. The user id (`uid`) is the host (`init_user_ns`) uid from `bpf_get_current_uid_gid`. The leaf cgroup id is resolved in userspace against cgroupfs to a container-relative `cgroup_path` (such as `/`, `/system.slice/nginx.service`, or `/user.slice/user-1000.slice/session-1.scope`). The process name is the comm captured when the call starts, and `leaf_cgroup_id`, `ppid`, `uid`, and `comm` stay in the key so a cgroup move, reparent, `setuid`, or rename does not merge two identities. Each flush moves that hash into SQLite and starts a new window. `calls` is the number of entries, `errors` counts returns in [-4095, -1], and `total_ns` is the sum of time spent in the call.

Times in the database are unix nanoseconds. Schema changes are goose migrations in `internal/store/migrations`. The daemon applies them when it opens the database. `procmon-api` does not migrate.

Runtime SQL is an embedded file, one statement per file, prepared when that database is opened. Collector statements are `internal/store/sql/write`, prepared by `store.Open` after the migrations. Reader statements are `internal/store/sql/read`: `table_exists` is prepared first, and the other statements are prepared after `syscall_stats`, `pid_comm`, and `container_users` exist. OAuth schema is `internal/oauth/sql/schema`, executed on open, and client queries are `internal/oauth/sql/query`. Connection pragmas are SQLite DSN `_pragma` parameters. Opening the database fails when the files in a directory and the names the code prepares are not the same set. Goose migrations are not prepared.

`pid_comm` is the intersection of process id, thread id, parent process id, user id, comm, and container-relative `cgroup_path` captured for that thread. One process has many threads, one thread can be observed under more than one name, user id, or cgroup path, and one name is shared by many threads. `syscall_stats` references `pid_comm` instead of storing those fields directly. A null `pid` is a row migrated from a database that did not record process ids. A null `tid` is a row migrated from a database that did not record thread ids. Null `ppid` and `uid` are rows migrated from a database that did not record parent process ids or user ids. `container_users` holds best-effort informational `(container_uid, username)` metadata resolved from `/proc/<pid>/uid_map` and `/proc/<pid>/root/etc/passwd` (confined with `os.OpenRoot`). `process_forks` is a SQL view projecting parent-to-child process relationships from `pid_comm`, `syscall_stats`, and `container_users`.

```
pid_comm(id, pid, tid, ppid, uid, comm, cgroup_path)
container_users(container, uid, container_uid, username, updated_at)
syscall_stats(window_start, window_end, container, cgroup_id, pid_comm_id,
              syscall_nr, syscall_name, calls, errors, total_ns)
collector_flushes(window_start, window_end, container_count, row_count,
                  calls, errors, dropped, walks)
process_forks(container, cgroup_id, parent_pid, parent_uid,
              parent_container_uid, parent_username, parent_comm,
              child_pid, child_uid, child_container_uid, child_username,
              child_comm, child_cgroup_path, first_seen, last_seen)  -- view
```

`dropped` counts aggregates that did not fit in the kernel map. `walks` counts cgroup-ancestor walks after a cache miss.

Example, totals for the last hour:

```
sqlite3 /var/lib/procmon/metrics.db \
  "SELECT s.container, p.pid, p.tid, p.ppid, p.uid, p.comm, s.syscall_name,
          SUM(s.calls) AS calls, SUM(s.errors) AS errors
   FROM syscall_stats AS s
   JOIN pid_comm AS p ON p.id = s.pid_comm_id
   WHERE s.window_end > (strftime('%s','now') - 3600) * 1000000000
   GROUP BY s.container, p.pid, p.tid, p.ppid, p.uid, p.comm, s.syscall_name
   ORDER BY calls DESC;"
```

Build (Debian Trixie packages: golang-go, clang, libbpf-dev, linux-libc-dev):

```
make generate
go run ./cmd/build    # bin/procmon, bin/procmon-api, and dist/procmon_<version>-1_<arch>.deb
make build            # generate, then go run ./cmd/build
sudo make install
```

The release version is the variable in `internal/version/version.go`. `make build VERSION=0.3.0-dev.g0123456789ab` replaces it for that build. A push to `dev` sets `<version>-<branch>.g<12-char git hash>` that way. Tag builds leave the variable alone. A push to `dev` also sets `RELEASE` from `GITHUB_RUN_NUMBER`. Tag builds set `RELEASE` from `GITHUB_RUN_ATTEMPT`. After committing each major unit of work, update the top `{{.DebianVersion}}` entry in `packaging/changelog.yaml.tmpl` with a summary of the changes (preserving older released entries). `.github/workflows/setup.yml` checks out the repo and installs Go, clang, and the eBPF headers on the default `ubuntu-24.04` runner. `.github/workflows/test.yml` runs the unit tests there, and `.github/workflows/dev.yml` and `.github/workflows/deb.yml` cross-compile `amd64`, `arm64`, and `riscv64` packages in that single runner. `.github/workflows/dev.yml` builds the dev package only for a push to `dev`, which is what a merge into `dev` produces. `.github/workflows/deb.yml` builds the release package only for a tag push. Other branches do not build a package. `.github/workflows/test.yml` runs the unit tests; the dev and tag package workflows call it and build only after it passes. Pull requests run the unit tests on their own. `make generate` writes `internal/bpf/monitor_bpfel.o` (shared by `amd64`, `arm64`, and `riscv64`). The package filename uses the target Debian architecture from `GOARCH` (defaulting to the host machine), `amd64`, `arm64`, or `riscv64`. The man page sources are the Go templates `contrib/man/procmon.8.tmpl`, `contrib/man/procmon-api.1.tmpl`, `contrib/man/procmon-api.8.tmpl`, `contrib/man/procmon.5.tmpl`, and `contrib/man/procmon-agents.7.tmpl`. `procmon(8)` is the collector, `procmon-api(1)` is the command, `procmon-api(8)` is the HTTP service, `procmon(5)` is the metrics database, and `procmon-agents(7)` is the agent-facing description. The daemon needs `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`, and permission to read cgroupfs. The systemd unit grants those to root. On a Debian kernel, `kernel.perf_event_paranoid` above 2 allows `perf_event_open` of a tracepoint for a process that holds `CAP_SYS_ADMIN`. Both units set `ConditionArchitecture=|x86-64`, `ConditionArchitecture=|arm64`, and `ConditionArchitecture=|riscv64`. The pipe marks those conditions as alternatives. systemd names the aarch64 machine arm64.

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

`listen_group` is the TLS terminator's group, so it can connect to the socket. On first start the process writes an RSA signing key (`oauth-signing.pem`) and a 32-byte API secret (`api-secret.key`, configurable via `api_secret`) beside the metrics database, mode `0600`. The API secret encrypts pagination cursors (`cursor` query parameter / `next_cursor` response field) using XChaCha20-Poly1305 so raw offsets and page sizes are never exposed. OAuth client ids and secret hashes live in `clients_db`, a SQLite database used only by this process. The secret is printed once, when the client is added. The database keeps an Argon2i hash of it, with a random salt. With an empty client database every token request fails until a client is added. Removing a client rejects that client's outstanding tokens.

With that `base_url`, the token endpoint is `POST /procmon/oauth/token` and the discovery document is `GET /.well-known/oauth-authorization-server/procmon`. `GET /procmon/openapi.json` and `GET /procmon/oauth/jwks` are unauthenticated. Data routes require the bearer token from the `client_credentials` grant. `GET /procmon/v1/syscalls` returns the syscall numbers and names assigned by the ABI of this process, x86-64, aarch64, or riscv64. Numbers that ABI leaves unassigned are omitted. `GET /procmon/v1/arch` returns `machine` (`x86_64`, `aarch64`, or `riscv64`) and `goarch` (`amd64`, `arm64`, or `riscv64`) for this process.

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

curl -H "Authorization: Bearer $TOKEN" \
  https://procmon.example/procmon/v1/arch

curl https://procmon.example/procmon/openapi.json
curl https://procmon.example/.well-known/oauth-authorization-server/procmon
```

The same paths are on the unix socket. Metadata still names `base_url`, not the socket.

`since` and `until` are RFC3339 timestamps, or a Go duration such as `1h` meaning that far before now. `until` is exclusive. `since=1h` matches the last hour. List endpoints (`/v1/syscall-stats`, `/v1/processes`, `/v1/uids`, `/v1/forks`, `/v1/flushes`) accept `limit` and an opaque encrypted `cursor` (returned as `next_cursor` when more rows exist; the cursor encodes offset and page size and is bound to its endpoint via AEAD additional data). `GET /v1/syscall-stats` also accepts `pid`, `tid`, `ppid`, `uid`, `comm`, and `cgroup_path`. `pid` is the thread group id, `tid` is the thread id, `ppid` is the parent thread group id, `uid` is the host user id, `comm` is the name from `pid_comm`, and `cgroup_path` is the container-relative cgroup path (such as `/system.slice/nginx.service` or `/user.slice/user-1000.slice/session-1.scope`). Responses include best-effort informational `container_uid`, `username`, and `cgroup_path` fields (null when unavailable). A row recorded before process ids were collected has a null `pid`. A row recorded before thread ids were collected has a null `tid`. A row recorded before parent process ids and user ids were collected has null `ppid` and `uid`. `GET /v1/processes` returns rolled-up per-process summaries (across threads and syscalls) and accepts `container`, `pid`, `tid`, `ppid`, `uid`, `comm`, `cgroup_path`, `since`, `until`, and `limit`. `GET /v1/uids` returns distinct host user ids observed per container (with optional `container_uid` and `username`) in a time range and accepts `container`, `since`, `until`, and `limit`. `GET /v1/forks` returns parent-to-child process relationships (matching `process_forks`) and accepts `container`, `parent_pid`, `child_pid`, `uid`, `comm`, `since`, `until`, and `limit`.

## Git Commits

Keep git commits small, atomic, and concise. Each commit must cover a single logical change—do not bundle unrelated fixes, refactors, features, or broad multi-package changes into one commit. Split multi-part work into separate, self-contained commits that each build and pass tests on their own. Write short, imperative commit subjects (one line, concise scope) without bloated commit bodies.
