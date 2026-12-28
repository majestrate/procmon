package sqlstmt

import (
	"database/sql"
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"

	_ "modernc.org/sqlite"
)

type errFS struct{ err error }

func (e errFS) Open(string) (fs.File, error) { return nil, e.err }

func TestEqualNames(t *testing.T) {
	fsys := fstest.MapFS{
		"a.sql": &fstest.MapFile{Data: []byte("SELECT 1")},
		"b.sql": &fstest.MapFile{Data: []byte("SELECT 2")},
	}
	if err := EqualNames(fsys, []string{"b", "a"}); err != nil {
		t.Fatal(err)
	}
	if err := EqualNames(fsys, []string{"a"}); err == nil {
		t.Fatal("missing file was accepted")
	}
	extra := fstest.MapFS{
		"a.sql":    &fstest.MapFile{Data: []byte("SELECT 1")},
		"note.txt": &fstest.MapFile{Data: []byte("x")},
	}
	if err := EqualNames(extra, []string{"a"}); err == nil {
		t.Fatal("non-sql file was accepted")
	}
	withDir := fstest.MapFS{
		"a.sql":     &fstest.MapFile{Data: []byte("SELECT 1")},
		"sub/b.sql": &fstest.MapFile{Data: []byte("SELECT 2")},
	}
	if err := EqualNames(withDir, []string{"a"}); err == nil {
		t.Fatal("subdirectory was accepted")
	}
	if err := EqualNames(errFS{err: errors.New("boom")}, []string{"a"}); err == nil {
		t.Fatal("ReadDir error was ignored")
	}
}

func TestPrepare(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	fsys := fstest.MapFS{
		"one.sql":   &fstest.MapFile{Data: []byte("  SELECT 1  ")},
		"two.sql":   &fstest.MapFile{Data: []byte("SELECT 2")},
		"empty.sql": &fstest.MapFile{Data: []byte("   \n\t  ")},
		"bad.sql":   &fstest.MapFile{Data: []byte("SELECT FROM WHERE")},
	}
	set, err := Prepare(db, fsys, []string{"one"})
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := set.Get("one")
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := stmt.QueryRow().Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("select = %d", n)
	}
	if _, err := set.Get("missing"); err == nil {
		t.Fatal("missing statement was returned")
	}

	other, err := Prepare(db, fsys, []string{"two"})
	if err != nil {
		t.Fatal(err)
	}
	set.Merge(other)
	stmt2, err := set.Get("two")
	if err != nil {
		t.Fatal(err)
	}
	if err := stmt2.QueryRow().Scan(&n); err != nil || n != 2 {
		t.Fatalf("merged select = %d, err = %v", n, err)
	}
	if err := set.Close(); err != nil {
		t.Fatal(err)
	}
	// Second Close is a no-op because entries were nil'd out.
	if err := set.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareErrors(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	fsys := fstest.MapFS{
		"ok.sql":    &fstest.MapFile{Data: []byte("SELECT 1")},
		"empty.sql": &fstest.MapFile{Data: []byte("   \n")},
		"bad.sql":   &fstest.MapFile{Data: []byte("NOT VALID SQL")},
	}
	cases := []struct {
		name  string
		names []string
	}{
		{"empty_names", nil},
		{"blank_name", []string{"ok", ""}},
		{"duplicate_name", []string{"ok", "ok"}},
		{"missing_file", []string{"ok", "missing"}},
		{"empty_sql", []string{"ok", "empty"}},
		{"invalid_sql", []string{"ok", "bad"}},
	}
	for _, tc := range cases {
		if _, err := Prepare(db, fsys, tc.names); err == nil {
			t.Fatalf("%s: Prepare unexpectedly succeeded", tc.name)
		}
	}
}
