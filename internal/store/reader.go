//go:build linux && amd64

package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// Reader queries a procmon database. The daemon may keep writing it.
type Reader struct {
	db *sql.DB
}

// StatsFilter selects syscall_stats rows. Zero times are unbounded.
// Limit must be positive.
type StatsFilter struct {
	Container   string
	Comm        string
	SyscallName string
	Since       time.Time
	Until       time.Time
	Limit       int
}

// SyscallStat is syscall_stats summed across flush windows.
type SyscallStat struct {
	Container   string
	CgroupID    uint64
	Comm        string
	SyscallNr   uint32
	SyscallName string
	Calls       uint64
	Errors      uint64
	TotalNs     uint64
}

// Flush is one collector_flushes row.
type Flush struct {
	WindowStart    time.Time
	WindowEnd      time.Time
	ContainerCount int
	RowCount       int
	Calls          uint64
	Errors         uint64
	Dropped        uint64
	Walks          uint64
}

// OpenReadOnly opens an existing database without migrating or writing.
// SQLite WAL still needs this process to read the database directory.
func OpenReadOnly(path string) (*Reader, error) {
	if path == "" {
		return nil, fmt.Errorf("database path is empty")
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s is a directory", path)
	}
	dsn := (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	r := &Reader{db: db}
	if err := r.init(); err != nil {
		db.Close()
		return nil, err
	}
	return r, nil
}

func (r *Reader) init() error {
	for _, q := range []string{
		`PRAGMA query_only = ON`,
		`PRAGMA busy_timeout = 5000`,
	} {
		if _, err := r.db.Exec(q); err != nil {
			return fmt.Errorf("%s: %w", q, err)
		}
	}
	var n int
	if err := r.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'syscall_stats'`).Scan(&n); err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("database has no syscall_stats table")
	}
	return nil
}

// Close closes the database.
func (r *Reader) Close() error {
	return r.db.Close()
}

// SyscallStats returns aggregates for windows with window_end in [Since, Until).
func (r *Reader) SyscallStats(ctx context.Context, f StatsFilter) ([]SyscallStat, error) {
	if f.Limit < 1 {
		return nil, fmt.Errorf("limit must be positive")
	}
	var where []string
	var args []any
	if f.Container != "" {
		where = append(where, "container = ?")
		args = append(args, f.Container)
	}
	if f.Comm != "" {
		where = append(where, "comm = ?")
		args = append(args, f.Comm)
	}
	if f.SyscallName != "" {
		where = append(where, "syscall_name = ?")
		args = append(args, f.SyscallName)
	}
	if !f.Since.IsZero() {
		where = append(where, "window_end >= ?")
		args = append(args, f.Since.UnixNano())
	}
	if !f.Until.IsZero() {
		where = append(where, "window_end < ?")
		args = append(args, f.Until.UnixNano())
	}
	q := `
SELECT container, cgroup_id, comm, syscall_nr, syscall_name,
       SUM(calls), SUM(errors), SUM(total_ns)
FROM syscall_stats`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += `
GROUP BY container, cgroup_id, comm, syscall_nr, syscall_name
ORDER BY SUM(calls) DESC, container, comm, syscall_nr
LIMIT ?`
	args = append(args, f.Limit)

	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SyscallStat{}
	for rows.Next() {
		var s SyscallStat
		var cgroup, nr, calls, errors, total int64
		if err := rows.Scan(&s.Container, &cgroup, &s.Comm, &nr, &s.SyscallName, &calls, &errors, &total); err != nil {
			return nil, err
		}
		s.CgroupID = uint64(cgroup)
		s.SyscallNr = uint32(nr)
		s.Calls = uint64(calls)
		s.Errors = uint64(errors)
		s.TotalNs = uint64(total)
		out = append(out, s)
	}
	return out, rows.Err()
}

// Flushes returns collector_flushes rows with window_end in [Since, Until).
func (r *Reader) Flushes(ctx context.Context, since, until time.Time, limit int) ([]Flush, error) {
	if limit < 1 {
		return nil, fmt.Errorf("limit must be positive")
	}
	var where []string
	var args []any
	if !since.IsZero() {
		where = append(where, "window_end >= ?")
		args = append(args, since.UnixNano())
	}
	if !until.IsZero() {
		where = append(where, "window_end < ?")
		args = append(args, until.UnixNano())
	}
	q := `
SELECT window_start, window_end, container_count, row_count, calls, errors, dropped, walks
FROM collector_flushes`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += `
ORDER BY window_end DESC
LIMIT ?`
	args = append(args, limit)

	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Flush{}
	for rows.Next() {
		var f Flush
		var start, end, calls, errors, dropped, walks int64
		if err := rows.Scan(&start, &end, &f.ContainerCount, &f.RowCount, &calls, &errors, &dropped, &walks); err != nil {
			return nil, err
		}
		f.WindowStart = time.Unix(0, start).UTC()
		f.WindowEnd = time.Unix(0, end).UTC()
		f.Calls = uint64(calls)
		f.Errors = uint64(errors)
		f.Dropped = uint64(dropped)
		f.Walks = uint64(walks)
		out = append(out, f)
	}
	return out, rows.Err()
}
