//go:build linux && amd64

// Package store writes flushed syscall aggregates to SQLite.
package store

import (
	"cmp"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Sample is one aggregate row for a flush window.
// Window bounds and RecordedAt are unix nanoseconds.
type Sample struct {
	Container   string
	CgroupID    uint64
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
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, retain: retain}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	pragmas := []string{
		`PRAGMA journal_mode = WAL`,
		`PRAGMA synchronous = NORMAL`,
		`PRAGMA busy_timeout = 5000`,
		`PRAGMA foreign_keys = ON`,
		`PRAGMA temp_store = MEMORY`,
	}
	for _, q := range pragmas {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("%s: %w", q, err)
		}
	}
	schema := `
CREATE TABLE IF NOT EXISTS syscall_stats (
    id INTEGER PRIMARY KEY,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL,
    container TEXT NOT NULL,
    cgroup_id INTEGER NOT NULL,
    comm TEXT NOT NULL,
    syscall_nr INTEGER NOT NULL,
    syscall_name TEXT NOT NULL,
    calls INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    total_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_syscall_stats_window_end
    ON syscall_stats(window_end);
CREATE INDEX IF NOT EXISTS idx_syscall_stats_container
    ON syscall_stats(container, syscall_name, window_end);

CREATE TABLE IF NOT EXISTS collector_flushes (
    id INTEGER PRIMARY KEY,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL,
    container_count INTEGER NOT NULL,
    row_count INTEGER NOT NULL,
    calls INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    dropped INTEGER NOT NULL,
    walks INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_collector_flushes_window_end
    ON collector_flushes(window_end);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	return nil
}

// Write stores one flush window and applies retention against windowEnd.
func (s *Store) Write(windowStart, windowEnd time.Time, samples []Sample, meta FlushMeta) error {
	slices.SortFunc(samples, func(a, b Sample) int {
		if c := strings.Compare(a.Container, b.Container); c != 0 {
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

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`
INSERT INTO syscall_stats (
    window_start, window_end, container, cgroup_id, comm,
    syscall_nr, syscall_name, calls, errors, total_ns
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	start := windowStart.UnixNano()
	end := windowEnd.UnixNano()
	for _, sm := range samples {
		if _, err := stmt.Exec(
			start, end, sm.Container, int64(sm.CgroupID), sm.Comm,
			sm.SyscallNr, sm.SyscallName, int64(sm.Calls), int64(sm.Errors), int64(sm.TotalNs),
		); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`
INSERT INTO collector_flushes (
    window_start, window_end, container_count, row_count, calls, errors, dropped, walks
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		start, end, meta.ContainerCount, len(samples), int64(calls), int64(errors), int64(meta.Dropped), int64(meta.Walks),
	); err != nil {
		return err
	}

	if s.retain > 0 {
		cutoff := windowEnd.Add(-s.retain).UnixNano()
		if _, err := tx.Exec(`DELETE FROM syscall_stats WHERE window_end < ?`, cutoff); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM collector_flushes WHERE window_end < ?`, cutoff); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SetRetain changes how long flushed rows are kept. Zero keeps every row.
// The next successful write applies it.
func (s *Store) SetRetain(retain time.Duration) {
	s.retain = retain
}

// Vacuum rewrites the database so pages freed by retention are returned to
// the OS. It holds the write lock until it finishes.
func (s *Store) Vacuum() error {
	_, err := s.db.Exec(`VACUUM`)
	return err
}

// Close checkpoints the WAL and closes the database.
func (s *Store) Close() error {
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return s.db.Close()
}
