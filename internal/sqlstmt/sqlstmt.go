// Package sqlstmt prepares SQL statements stored as files in an fs.FS.
package sqlstmt

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
)

// Set is the prepared form of a directory of SQL files.
// The map key is the file name without the .sql suffix.
type Set map[string]*sql.Stmt

// Prepare prepares each name in order. name names the file name.sql.
// A failure closes every statement prepared so far.
func Prepare(db *sql.DB, fsys fs.FS, names []string) (Set, error) {
	if len(names) == 0 {
		return nil, fmt.Errorf("no sql statements to prepare")
	}
	out := Set{}
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if name == "" || seen[name] {
			out.Close()
			return nil, fmt.Errorf("duplicate sql statement %q", name)
		}
		seen[name] = true
		body, err := fs.ReadFile(fsys, name+".sql")
		if err != nil {
			out.Close()
			return nil, fmt.Errorf("sql %s: %w", name, err)
		}
		query := strings.TrimSpace(string(body))
		if query == "" {
			out.Close()
			return nil, fmt.Errorf("sql %s is empty", name)
		}
		stmt, err := db.Prepare(query)
		if err != nil {
			out.Close()
			return nil, fmt.Errorf("prepare %s: %w", name, err)
		}
		out[name] = stmt
	}
	return out, nil
}

// EqualNames reports whether fsys contains exactly the .sql files named by names.
func EqualNames(fsys fs.FS, names []string) error {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return err
	}
	got := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			return fmt.Errorf("embedded sql contains %s", entry.Name())
		}
		got = append(got, strings.TrimSuffix(entry.Name(), ".sql"))
	}
	want := slices.Clone(names)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return fmt.Errorf("embedded sql files %v, code lists %v", got, want)
	}
	return nil
}

// Get returns a prepared statement.
func (s Set) Get(name string) (*sql.Stmt, error) {
	stmt := s[name]
	if stmt == nil {
		return nil, fmt.Errorf("sql statement %s is not prepared", name)
	}
	return stmt, nil
}

// Merge copies other's statements into s.
func (s Set) Merge(other Set) {
	for name, stmt := range other {
		s[name] = stmt
	}
}

// Close closes every statement.
func (s Set) Close() error {
	var errs []error
	for name, stmt := range s {
		if stmt == nil {
			continue
		}
		if err := stmt.Close(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
		s[name] = nil
	}
	return errors.Join(errs...)
}
