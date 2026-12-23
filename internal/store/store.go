//go:build linux && (amd64 || arm64)

// Package store writes flushed syscall aggregates to SQLite.
package store

import (
	"cmp"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/majestrate/procmon/internal/sqlstmt"
	_ "modernc.org/sqlite"
)

// Sample is one aggregate row for a flush window.
// Pid is the thread group id, Tid is the thread id, Ppid is the parent thread
// group id, Uid is the host user id, and Comm is the name captured for that
// thread. All five are stored in pid_comm; syscall_stats holds that row's id.
// Window bounds are unix nanoseconds.
type Sample struct {
	Container   string
	CgroupID    uint64
	Pid         uint32
	Tid         uint32
	Ppid        uint32
	Uid         uint32
	Comm        string
	SyscallNr   uint32
	SyscallName string
	Calls       uint64
	Errors      uint64
	TotalNs     uint64
}

// FlushMeta is one row in collector_flushes.
type FlushMeta struct {
	ContainerCount int
	Dropped        uint64
	Walks          uint64
}

// Store is a single-writer SQLite database.
type Store struct {
	db     *sql.DB
	retain time.Duration
	stmts  sqlstmt.Set
}

// Open creates the database and its parent directory.
// retain deletes rows whose window ended before now-retain. Zero keeps every row.
func Open(path string, retain time.Duration) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("database path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	db, err := openSQLite(path, writerPragmas, nil)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	if err := applyMigrations(db); err != nil {
		db.Close()
		return nil, err
	}
	stmts, err := prepareDir(db, writeSQL, "sql/write", writeQueries)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, retain: retain, stmts: stmts}, nil
}

// Write stores one flush window and applies retention against windowEnd.
func (s *Store) Write(windowStart, windowEnd time.Time, samples []Sample, meta FlushMeta) error {
	slices.SortFunc(samples, func(a, b Sample) int {
		if c := strings.Compare(a.Container, b.Container); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Pid, b.Pid); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Tid, b.Tid); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Ppid, b.Ppid); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Uid, b.Uid); c != 0 {
			return c
		}
		if c := strings.Compare(a.Comm, b.Comm); c != 0 {
			return c
		}
		return cmp.Compare(a.SyscallNr, b.SyscallNr)
	})

	var calls, errors uint64
	for _, sm := range samples {
		calls += sm.Calls
		errors += sm.Errors
	}

	insertStats, err := s.stmts.Get("insert_syscall_stats")
	if err != nil {
		return err
	}
	insertFlush, err := s.stmts.Get("insert_flush")
	if err != nil {
		return err
	}
	insertName, err := s.stmts.Get("insert_pid_comm")
	if err != nil {
		return err
	}
	selectName, err := s.stmts.Get("select_pid_comm")
	if err != nil {
		return err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	statsStmt := tx.Stmt(insertStats)
	flushStmt := tx.Stmt(insertFlush)
	insertNameStmt := tx.Stmt(insertName)
	selectNameStmt := tx.Stmt(selectName)

	start := windowStart.UnixNano()
	end := windowEnd.UnixNano()
	names := make(map[pidCommKey]int64, len(samples))
	for _, sm := range samples {
		nameID, err := pidCommID(selectNameStmt, insertNameStmt, names, sm.Pid, sm.Tid, sm.Ppid, sm.Uid, sm.Comm)
		if err != nil {
			return err
		}
		if _, err := statsStmt.Exec(
			start, end, sm.Container, int64(sm.CgroupID), nameID,
			sm.SyscallNr, sm.SyscallName, int64(sm.Calls), int64(sm.Errors), int64(sm.TotalNs),
		); err != nil {
			return err
		}
	}
	if _, err := flushStmt.Exec(
		start, end, meta.ContainerCount, len(samples), int64(calls), int64(errors), int64(meta.Dropped), int64(meta.Walks),
	); err != nil {
		return err
	}

	if s.retain > 0 {
		cutoff := windowEnd.Add(-s.retain).UnixNano()
		if err := s.execRetention(tx, cutoff); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) execRetention(tx *sql.Tx, cutoff int64) error {
	deleteStats, err := s.stmts.Get("delete_syscall_stats")
	if err != nil {
		return err
	}
	deleteNames, err := s.stmts.Get("delete_pid_comm")
	if err != nil {
		return err
	}
	deleteFlushes, err := s.stmts.Get("delete_flushes")
	if err != nil {
		return err
	}
	res, err := tx.Stmt(deleteStats).Exec(cutoff)
	if err != nil {
		return err
	}
	// Only scan pid_comm for orphans when syscall_stats actually shed rows.
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		if _, err := tx.Stmt(deleteNames).Exec(); err != nil {
			return err
		}
	}
	_, err = tx.Stmt(deleteFlushes).Exec(cutoff)
	return err
}

type pidCommKey struct {
	pid  uint32
	tid  uint32
	ppid uint32
	uid  uint32
	comm string
}

// pidCommID returns the intersection row for this process id, thread id,
// parent process id, user id, and name, inserting it when unseen.
// Existing threads hit the covering index via lookup first so steady-state
// flushes avoid write-path conflict checks on every sample.
func pidCommID(lookup, insert *sql.Stmt, seen map[pidCommKey]int64, pid, tid, ppid, uid uint32, comm string) (int64, error) {
	key := pidCommKey{pid: pid, tid: tid, ppid: ppid, uid: uid, comm: comm}
	if id, ok := seen[key]; ok {
		return id, nil
	}
	var id int64
	err := lookup.QueryRow(int64(pid), int64(tid), int64(ppid), int64(uid), comm).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = insert.QueryRow(int64(pid), int64(tid), int64(ppid), int64(uid), comm).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			err = lookup.QueryRow(int64(pid), int64(tid), int64(ppid), int64(uid), comm).Scan(&id)
		}
	}
	if err != nil {
		return 0, fmt.Errorf("pid %d tid %d ppid %d uid %d comm %q: %w", pid, tid, ppid, uid, comm, err)
	}
	seen[key] = id
	return id, nil
}

// SetRetain changes how long flushed rows are kept. Zero keeps every row.
// The next successful write applies it.
func (s *Store) SetRetain(retain time.Duration) {
	s.retain = retain
}

// Vacuum rewrites the database so pages freed by retention are returned to
// the OS. It holds the write lock until it finishes.
func (s *Store) Vacuum() error {
	stmt, err := s.stmts.Get("vacuum")
	if err != nil {
		return err
	}
	_, err = stmt.Exec()
	return err
}

// Close checkpoints the WAL and closes the database.
func (s *Store) Close() error {
	if stmt, err := s.stmts.Get("wal_checkpoint"); err == nil {
		_, _ = stmt.Exec()
	}
	return errors.Join(s.stmts.Close(), s.db.Close())
}
