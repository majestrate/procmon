//go:build linux && (amd64 || arm64 || riscv64)

package store

import (
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"net/url"

	"github.com/majestrate/procmon/internal/sqlstmt"
)

// Runtime queries are prepared when a database is opened.
// Schema changes live in migrations and are applied by goose, not prepared here.

//go:embed sql/write/*.sql
var writeSQL embed.FS

//go:embed sql/read/*.sql
var readSQL embed.FS

var writerPragmas = []string{
	"busy_timeout(5000)",
	"foreign_keys(ON)",
	"journal_mode(WAL)",
	"synchronous(NORMAL)",
	"temp_store(MEMORY)",
}

// writeQueries is the statement set prepared by Open.
var writeQueries = []string{
	"delete_container_users",
	"delete_flushes",
	"delete_pid_comm",
	"delete_syscall_stats",
	"insert_flush",
	"insert_pid_comm",
	"insert_syscall_stats",
	"select_pid_comm",
	"upsert_container_user",
	"vacuum",
	"wal_checkpoint",
}

// readQueries is the statement set prepared by OpenReadOnly.
// table_exists is prepared before the metrics tables are checked.
// Every other statement is prepared after that check.
var readQueries = []string{
	"flushes",
	"forks",
	"forks_by_container",
	"processes",
	"processes_by_container",
	"syscall_stats",
	"syscall_stats_by_container",
	"syscall_stats_by_container_syscall",
	"table_exists",
	"uids",
	"uids_by_container",
}

func openSQLite(path string, pragmas []string, extra url.Values) (*sql.DB, error) {
	q := url.Values{}
	for key, values := range extra {
		for _, value := range values {
			q.Add(key, value)
		}
	}
	for _, pragma := range pragmas {
		q.Add("_pragma", pragma)
	}
	dsn := (&url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}).String()
	return sql.Open("sqlite", dsn)
}

func prepareDir(db *sql.DB, src fs.FS, dir string, names []string) (sqlstmt.Set, error) {
	sub, err := fs.Sub(src, dir)
	if err != nil {
		return nil, err
	}
	if err := sqlstmt.EqualNames(sub, names); err != nil {
		return nil, err
	}
	return sqlstmt.Prepare(db, sub, names)
}

func readStatements(db *sql.DB) (sqlstmt.Set, error) {
	sub, err := fs.Sub(readSQL, "sql/read")
	if err != nil {
		return nil, err
	}
	if err := sqlstmt.EqualNames(sub, readQueries); err != nil {
		return nil, err
	}
	set, err := sqlstmt.Prepare(db, sub, []string{"table_exists"})
	if err != nil {
		return nil, err
	}
	exists, err := set.Get("table_exists")
	if err != nil {
		set.Close()
		return nil, err
	}
	for _, table := range []string{"syscall_stats", "pid_comm", "container_users"} {
		var n int
		if err := exists.QueryRow(table).Scan(&n); err != nil {
			set.Close()
			return nil, err
		}
		if n != 1 {
			set.Close()
			return nil, fmt.Errorf("database has no %s table", table)
		}
	}
	data := make([]string, 0, len(readQueries)-1)
	for _, name := range readQueries {
		if name != "table_exists" {
			data = append(data, name)
		}
	}
	rest, err := sqlstmt.Prepare(db, sub, data)
	if err != nil {
		set.Close()
		return nil, err
	}
	set.Merge(rest)
	return set, nil
}
