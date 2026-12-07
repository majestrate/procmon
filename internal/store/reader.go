//go:build linux && (amd64 || arm64)

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"time"

	"github.com/majestrate/procmon/internal/sqlstmt"
)

// Reader queries a procmon database. The daemon may keep writing it.
type Reader struct {
	db    *sql.DB
	stmts sqlstmt.Set
}

// StatsFilter selects syscall_stats rows. Zero times are unbounded.
// A nil Pid or Tid does not filter. Limit must be positive.
type StatsFilter struct {
	Container   string
	Pid         *uint32
	Tid         *uint32
	Comm        string
	SyscallName string
	Since       time.Time
	Until       time.Time
	Limit       int
}

// SyscallStat is syscall_stats summed across flush windows.
// Pid is nil for rows migrated from a database that did not record process
// ids. Tid is nil when the sample predates thread ids.
type SyscallStat struct {
	Container   string
	CgroupID    uint64
	Pid         *uint32
	Tid         *uint32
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
	db, err := openSQLite(path, []string{"busy_timeout(5000)", "query_only(ON)"}, url.Values{"mode": {"ro"}})
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	stmts, err := readStatements(db)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Reader{db: db, stmts: stmts}, nil
}

// Close closes the database.
func (r *Reader) Close() error {
	return errors.Join(r.stmts.Close(), r.db.Close())
}

func u32Ptr(v sql.NullInt64, name string) (*uint32, error) {
	if !v.Valid {
		return nil, nil
	}
	if v.Int64 < 0 || v.Int64 > math.MaxUint32 {
		return nil, fmt.Errorf("%s %d out of range", name, v.Int64)
	}
	n := uint32(v.Int64)
	return &n, nil
}

// SyscallStats returns aggregates for windows with window_end in [Since, Until).
func (r *Reader) SyscallStats(ctx context.Context, f StatsFilter) ([]SyscallStat, error) {
	if f.Limit < 1 {
		return nil, fmt.Errorf("limit must be positive")
	}
	lo, hi, ok := windowBounds(f.Since, f.Until)
	if !ok {
		return []SyscallStat{}, nil
	}
	stmt, err := r.stmts.Get("syscall_stats")
	if err != nil {
		return nil, err
	}
	rows, err := stmt.QueryContext(ctx, statsArgs(f, lo, hi)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SyscallStat{}
	for rows.Next() {
		var s SyscallStat
		var cgroup, nr, calls, errors, total int64
		var pid, tid sql.NullInt64
		if err := rows.Scan(&s.Container, &cgroup, &pid, &tid, &s.Comm, &nr, &s.SyscallName, &calls, &errors, &total); err != nil {
			return nil, err
		}
		s.CgroupID = uint64(cgroup)
		s.Pid, err = u32Ptr(pid, "pid")
		if err != nil {
			return nil, err
		}
		s.Tid, err = u32Ptr(tid, "tid")
		if err != nil {
			return nil, err
		}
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
	lo, hi, ok := windowBounds(since, until)
	if !ok {
		return []Flush{}, nil
	}
	stmt, err := r.stmts.Get("flushes")
	if err != nil {
		return nil, err
	}
	rows, err := stmt.QueryContext(ctx, lo, hi, limit)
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

// windowBounds is the inclusive window_end range for [since, until).
// A zero time leaves that side open, using the full integer domain, so a
// stored timestamp of 0 still matches. ok is false when no integer is in range.
// The bounds are plain comparisons so SQLite can search the window_end index.
func windowBounds(since, until time.Time) (lo, hi int64, ok bool) {
	lo = math.MinInt64
	if !since.IsZero() {
		lo = since.UnixNano()
	}
	hi = math.MaxInt64
	if !until.IsZero() {
		end := until.UnixNano()
		if end == math.MinInt64 {
			return 0, 0, false
		}
		hi = end - 1
	}
	if lo > hi {
		return 0, 0, false
	}
	return lo, hi, true
}

// statsArgs is the flag and value for each optional equality, the inclusive
// window_end bounds, and the limit. A flag of 0 leaves that predicate unset,
// including when pid or tid is 0.
func statsArgs(f StatsFilter, lo, hi int64) []any {
	containerOn, container := 0, ""
	if f.Container != "" {
		containerOn, container = 1, f.Container
	}
	pidOn, pid := 0, int64(0)
	if f.Pid != nil {
		pidOn, pid = 1, int64(*f.Pid)
	}
	tidOn, tid := 0, int64(0)
	if f.Tid != nil {
		tidOn, tid = 1, int64(*f.Tid)
	}
	commOn, comm := 0, ""
	if f.Comm != "" {
		commOn, comm = 1, f.Comm
	}
	nameOn, name := 0, ""
	if f.SyscallName != "" {
		nameOn, name = 1, f.SyscallName
	}
	return []any{
		containerOn, container,
		pidOn, pid,
		tidOn, tid,
		commOn, comm,
		nameOn, name,
		lo, hi,
		f.Limit,
	}
}
