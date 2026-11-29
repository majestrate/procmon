package sqlstmt

import (
	"database/sql"
	"testing"
	"testing/fstest"

	_ "modernc.org/sqlite"
)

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
}

func TestPrepare(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	fsys := fstest.MapFS{
		"one.sql": &fstest.MapFile{Data: []byte("  SELECT 1  ")},
	}
	set, err := Prepare(db, fsys, []string{"one"})
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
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
}
