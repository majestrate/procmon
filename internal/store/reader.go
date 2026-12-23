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
// A nil Pid, Tid, Ppid, or Uid does not filter. Limit must be positive.
type StatsFilter struct {
	Container   string
	Pid         *uint32
	Tid         *uint32
	Ppid        *uint32
	Uid         *uint32
	Comm        string
	SyscallName string
	Since       time.Time
	Until       time.Time
	Limit       int
}

// SyscallStat is syscall_stats summed across flush windows.
// Pid is nil for rows migrated from a database that did not record process
// ids. Tid is nil when the sample predates thread ids. Ppid and Uid are nil
// when the sample predates parent pid and user id collection.
type SyscallStat struct {
	Container   string
	CgroupID    uint64
	Pid         *uint32
	Tid         *uint32
	Ppid        *uint32
	Uid         *uint32
	Comm        string
	SyscallNr   uint32
	SyscallName string
	Calls       uint64
	Errors      uint64
	TotalNs     uint64
}

// ProcessFilter selects rolled-up process rows. Zero times are unbounded.
// A nil Pid, Tid, Ppid, or Uid does not filter. Limit must be positive.
type ProcessFilter struct {
	Container string
	Pid       *uint32
	Tid       *uint32
	Ppid      *uint32
	Uid       *uint32
	Comm      string
	Since     time.Time
	Until     time.Time
	Limit     int
}

// Process is one rolled-up process summary across flush windows and threads.
// Pid, Ppid, and Uid are nil for rows migrated from older schemas.
type Process struct {
	Container string
	CgroupID  uint64
	Pid       *uint32
	Ppid      *uint32
	Uid       *uint32
	Comm      string
	Threads   uint64
	Syscalls  uint64
	Calls     uint64
	Errors    uint64
	TotalNs   uint64
	FirstSeen time.Time
	LastSeen  time.Time
}

// UIDFilter selects distinct user ids observed in [Since, Until).
// Zero times are unbounded. Limit must be positive.
type UIDFilter struct {
	Container string
	Since     time.Time
	Until     time.Time
	Limit     int
}

// ContainerUID is one distinct host user id observed inside a container.
type ContainerUID struct {
	Container string
	CgroupID  uint64
	Uid       uint32
	Processes uint64
	Calls     uint64
	Errors    uint64
	FirstSeen time.Time
	LastSeen  time.Time
}

// ForkFilter selects process_forks view rows. Zero times are unbounded.
// A nil ParentPid, ChildPid, or Uid does not filter. Limit must be positive.
type ForkFilter struct {
	Container string
	ParentPid *uint32
	ChildPid  *uint32
	Uid       *uint32
	Comm      string
	Since     time.Time
	Until     time.Time
	Limit     int
}

// ProcessFork is one row from the process_forks view.
// ParentUid and ParentComm are nil when the parent process was not observed
// inside a watched container.
type ProcessFork struct {
	Container  string
	CgroupID   uint64
	ParentPid  uint32
	ParentUid  *uint32
	ParentComm *string
	ChildPid   uint32
	ChildUid   *uint32
	ChildComm  string
	FirstSeen  time.Time
	LastSeen   time.Time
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
	queryName, args := statsQuery(f, lo, hi)
	stmt, err := r.stmts.Get(queryName)
	if err != nil {
		return nil, err
	}
	rows, err := stmt.QueryContext(ctx, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SyscallStat{}
	for rows.Next() {
		var s SyscallStat
		var cgroup, nr, calls, errors, total int64
		var pid, tid, ppid, uid sql.NullInt64
		if err := rows.Scan(&s.Container, &cgroup, &pid, &tid, &ppid, &uid, &s.Comm, &nr, &s.SyscallName, &calls, &errors, &total); err != nil {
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
		s.Ppid, err = u32Ptr(ppid, "ppid")
		if err != nil {
			return nil, err
		}
		s.Uid, err = u32Ptr(uid, "uid")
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

// Processes returns rolled-up per-process summaries for windows with
// window_end in [Since, Until).
func (r *Reader) Processes(ctx context.Context, f ProcessFilter) ([]Process, error) {
	if f.Limit < 1 {
		return nil, fmt.Errorf("limit must be positive")
	}
	lo, hi, ok := windowBounds(f.Since, f.Until)
	if !ok {
		return []Process{}, nil
	}
	queryName, args := processQuery(f, lo, hi)
	stmt, err := r.stmts.Get(queryName)
	if err != nil {
		return nil, err
	}
	rows, err := stmt.QueryContext(ctx, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Process{}
	for rows.Next() {
		var p Process
		var cgroup, threads, syscalls, calls, errors, total, firstSeen, lastSeen int64
		var pid, ppid, uid sql.NullInt64
		if err := rows.Scan(
			&p.Container, &cgroup, &pid, &ppid, &uid, &p.Comm,
			&threads, &syscalls, &calls, &errors, &total, &firstSeen, &lastSeen,
		); err != nil {
			return nil, err
		}
		p.CgroupID = uint64(cgroup)
		p.Pid, err = u32Ptr(pid, "pid")
		if err != nil {
			return nil, err
		}
		p.Ppid, err = u32Ptr(ppid, "ppid")
		if err != nil {
			return nil, err
		}
		p.Uid, err = u32Ptr(uid, "uid")
		if err != nil {
			return nil, err
		}
		p.Threads = uint64(threads)
		p.Syscalls = uint64(syscalls)
		p.Calls = uint64(calls)
		p.Errors = uint64(errors)
		p.TotalNs = uint64(total)
		p.FirstSeen = time.Unix(0, firstSeen).UTC()
		p.LastSeen = time.Unix(0, lastSeen).UTC()
		out = append(out, p)
	}
	return out, rows.Err()
}

// UIDs returns distinct host user ids observed in windows with window_end in [Since, Until).
func (r *Reader) UIDs(ctx context.Context, f UIDFilter) ([]ContainerUID, error) {
	if f.Limit < 1 {
		return nil, fmt.Errorf("limit must be positive")
	}
	lo, hi, ok := windowBounds(f.Since, f.Until)
	if !ok {
		return []ContainerUID{}, nil
	}
	queryName := "uids"
	args := []any{lo, hi, f.Limit}
	if f.Container != "" {
		queryName = "uids_by_container"
		args = []any{f.Container, lo, hi, f.Limit}
	}
	stmt, err := r.stmts.Get(queryName)
	if err != nil {
		return nil, err
	}
	rows, err := stmt.QueryContext(ctx, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ContainerUID{}
	for rows.Next() {
		var u ContainerUID
		var cgroup, uid, procs, calls, errors, firstSeen, lastSeen int64
		if err := rows.Scan(&u.Container, &cgroup, &uid, &procs, &calls, &errors, &firstSeen, &lastSeen); err != nil {
			return nil, err
		}
		if uid < 0 || uid > math.MaxUint32 {
			return nil, fmt.Errorf("uid %d out of range", uid)
		}
		u.CgroupID = uint64(cgroup)
		u.Uid = uint32(uid)
		u.Processes = uint64(procs)
		u.Calls = uint64(calls)
		u.Errors = uint64(errors)
		u.FirstSeen = time.Unix(0, firstSeen).UTC()
		u.LastSeen = time.Unix(0, lastSeen).UTC()
		out = append(out, u)
	}
	return out, rows.Err()
}

// Forks returns parent-to-child process relationships for windows with
// window_end in [Since, Until).
func (r *Reader) Forks(ctx context.Context, f ForkFilter) ([]ProcessFork, error) {
	if f.Limit < 1 {
		return nil, fmt.Errorf("limit must be positive")
	}
	lo, hi, ok := windowBounds(f.Since, f.Until)
	if !ok {
		return []ProcessFork{}, nil
	}
	queryName, args := forkQuery(f, lo, hi)
	stmt, err := r.stmts.Get(queryName)
	if err != nil {
		return nil, err
	}
	rows, err := stmt.QueryContext(ctx, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProcessFork{}
	for rows.Next() {
		var fk ProcessFork
		var cgroup, parentPid, childPid, firstSeen, lastSeen int64
		var parentUid, childUid sql.NullInt64
		var parentComm sql.NullString
		if err := rows.Scan(
			&fk.Container, &cgroup, &parentPid, &parentUid, &parentComm,
			&childPid, &childUid, &fk.ChildComm, &firstSeen, &lastSeen,
		); err != nil {
			return nil, err
		}
		if parentPid < 0 || parentPid > math.MaxUint32 {
			return nil, fmt.Errorf("parent_pid %d out of range", parentPid)
		}
		if childPid < 0 || childPid > math.MaxUint32 {
			return nil, fmt.Errorf("child_pid %d out of range", childPid)
		}
		fk.CgroupID = uint64(cgroup)
		fk.ParentPid = uint32(parentPid)
		fk.ParentUid, err = u32Ptr(parentUid, "parent_uid")
		if err != nil {
			return nil, err
		}
		if parentComm.Valid {
			c := parentComm.String
			fk.ParentComm = &c
		}
		fk.ChildPid = uint32(childPid)
		fk.ChildUid, err = u32Ptr(childUid, "child_uid")
		if err != nil {
			return nil, err
		}
		fk.FirstSeen = time.Unix(0, firstSeen).UTC()
		fk.LastSeen = time.Unix(0, lastSeen).UTC()
		out = append(out, fk)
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

// statsQuery selects the prepared statement whose leading index matches the
// active filter predicates, and returns its bound arguments.
// A flag of 0 leaves an optional predicate unset, including when pid, tid,
// ppid, or uid is 0.
func statsQuery(f StatsFilter, lo, hi int64) (string, []any) {
	pidOn, pid := 0, int64(0)
	if f.Pid != nil {
		pidOn, pid = 1, int64(*f.Pid)
	}
	tidOn, tid := 0, int64(0)
	if f.Tid != nil {
		tidOn, tid = 1, int64(*f.Tid)
	}
	ppidOn, ppid := 0, int64(0)
	if f.Ppid != nil {
		ppidOn, ppid = 1, int64(*f.Ppid)
	}
	uidOn, uid := 0, int64(0)
	if f.Uid != nil {
		uidOn, uid = 1, int64(*f.Uid)
	}
	commOn, comm := 0, ""
	if f.Comm != "" {
		commOn, comm = 1, f.Comm
	}
	if f.Container != "" && f.SyscallName != "" {
		return "syscall_stats_by_container_syscall", []any{
			f.Container,
			f.SyscallName,
			pidOn, pid,
			tidOn, tid,
			ppidOn, ppid,
			uidOn, uid,
			commOn, comm,
			lo, hi,
			f.Limit,
		}
	}
	if f.Container != "" {
		return "syscall_stats_by_container", []any{
			f.Container,
			pidOn, pid,
			tidOn, tid,
			ppidOn, ppid,
			uidOn, uid,
			commOn, comm,
			lo, hi,
			f.Limit,
		}
	}
	nameOn, name := 0, ""
	if f.SyscallName != "" {
		nameOn, name = 1, f.SyscallName
	}
	return "syscall_stats", []any{
		pidOn, pid,
		tidOn, tid,
		ppidOn, ppid,
		uidOn, uid,
		commOn, comm,
		nameOn, name,
		lo, hi,
		f.Limit,
	}
}

func processQuery(f ProcessFilter, lo, hi int64) (string, []any) {
	pidOn, pid := 0, int64(0)
	if f.Pid != nil {
		pidOn, pid = 1, int64(*f.Pid)
	}
	tidOn, tid := 0, int64(0)
	if f.Tid != nil {
		tidOn, tid = 1, int64(*f.Tid)
	}
	ppidOn, ppid := 0, int64(0)
	if f.Ppid != nil {
		ppidOn, ppid = 1, int64(*f.Ppid)
	}
	uidOn, uid := 0, int64(0)
	if f.Uid != nil {
		uidOn, uid = 1, int64(*f.Uid)
	}
	commOn, comm := 0, ""
	if f.Comm != "" {
		commOn, comm = 1, f.Comm
	}
	if f.Container != "" {
		return "processes_by_container", []any{
			f.Container,
			pidOn, pid,
			tidOn, tid,
			ppidOn, ppid,
			uidOn, uid,
			commOn, comm,
			lo, hi,
			f.Limit,
		}
	}
	return "processes", []any{
		pidOn, pid,
		tidOn, tid,
		ppidOn, ppid,
		uidOn, uid,
		commOn, comm,
		lo, hi,
		f.Limit,
	}
}

func forkQuery(f ForkFilter, lo, hi int64) (string, []any) {
	parentOn, parent := 0, int64(0)
	if f.ParentPid != nil {
		parentOn, parent = 1, int64(*f.ParentPid)
	}
	childOn, child := 0, int64(0)
	if f.ChildPid != nil {
		childOn, child = 1, int64(*f.ChildPid)
	}
	uidOn, uid := 0, int64(0)
	if f.Uid != nil {
		uidOn, uid = 1, int64(*f.Uid)
	}
	commOn, comm := 0, ""
	if f.Comm != "" {
		commOn, comm = 1, f.Comm
	}
	if f.Container != "" {
		return "forks_by_container", []any{
			f.Container,
			parentOn, parent,
			childOn, child,
			uidOn, uid,
			commOn, comm,
			lo, hi,
			f.Limit,
		}
	}
	return "forks", []any{
		parentOn, parent,
		childOn, child,
		uidOn, uid,
		commOn, comm,
		lo, hi,
		f.Limit,
	}
}
