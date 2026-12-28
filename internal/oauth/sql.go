//go:build linux && (amd64 || arm64 || riscv64)

package oauth

import (
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"net/url"

	"github.com/majestrate/procmon/internal/sqlstmt"
)

// Client SQL is prepared when the client database is opened.
// Schema files are executed, in the listed order, before the queries are prepared.

//go:embed sql/schema/*.sql
var schemaSQL embed.FS

//go:embed sql/query/*.sql
var querySQL embed.FS

var clientPragmas = []string{
	"busy_timeout(5000)",
	"journal_mode(WAL)",
	"synchronous(NORMAL)",
}

var schemaQueries = []string{
	"create_clients",
}

var clientQueries = []string{
	"count_client",
	"delete_client",
	"insert_client",
	"list_clients",
	"select_secret",
}

func clientDSN(path string) string {
	q := url.Values{}
	for _, pragma := range clientPragmas {
		q.Add("_pragma", pragma)
	}
	return (&url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}).String()
}

func prepareClientDir(db *sql.DB, src fs.FS, dir string, names []string) (sqlstmt.Set, error) {
	sub, err := fs.Sub(src, dir)
	if err != nil {
		return nil, err
	}
	if err := sqlstmt.EqualNames(sub, names); err != nil {
		return nil, err
	}
	return sqlstmt.Prepare(db, sub, names)
}

func prepareClients(db *sql.DB) (sqlstmt.Set, error) {
	schema, err := prepareClientDir(db, schemaSQL, "sql/schema", schemaQueries)
	if err != nil {
		return nil, err
	}
	for _, name := range schemaQueries {
		stmt, err := schema.Get(name)
		if err != nil {
			schema.Close()
			return nil, err
		}
		if _, err := stmt.Exec(); err != nil {
			schema.Close()
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	queries, err := prepareClientDir(db, querySQL, "sql/query", clientQueries)
	if err != nil {
		schema.Close()
		return nil, err
	}
	schema.Merge(queries)
	return schema, nil
}
