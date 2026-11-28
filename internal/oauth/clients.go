//go:build linux && amd64

package oauth

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	_ "modernc.org/sqlite"
)

// Argon2i cost. Three passes is the Argon2i setting from RFC 9106 section 7.3.
// 64 MiB and 4 lanes are the memory-constrained setting, with a 128-bit salt and a 256-bit tag.
const (
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024
	argonThreads uint8  = 4
	argonSaltLen        = 16
	argonKeyLen         = 32

	argonTimeMin    uint32 = 3
	argonTimeMax    uint32 = 8
	argonMemoryMin  uint32 = 32 * 1024
	argonMemoryMax  uint32 = 256 * 1024
	argonThreadsMax uint8  = 8
)

// Client is an OAuth client id stored in the API's client database.
// The secret itself is not kept.
type Client struct {
	ID      string
	Created time.Time
}

// Clients is the SQLite database of OAuth client ids and secret hashes.
// It is separate from the metrics database.
type Clients struct {
	path string
	db   *sql.DB
}

// OpenClients opens or creates the client database at path.
func OpenClients(path string) (*Clients, error) {
	if path == "" {
		return nil, fmt.Errorf("clients database path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	dsn := (&url.URL{Scheme: "file", Path: path}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	c := &Clients{path: path, db: db}
	if err := c.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return c, nil
}

func (c *Clients) migrate() error {
	for _, q := range []string{
		`PRAGMA journal_mode = WAL`,
		`PRAGMA synchronous = NORMAL`,
		`PRAGMA busy_timeout = 5000`,
	} {
		if _, err := c.db.Exec(q); err != nil {
			return fmt.Errorf("%s: %w", q, err)
		}
	}
	_, err := c.db.Exec(`
CREATE TABLE IF NOT EXISTS clients (
    client_id TEXT PRIMARY KEY,
    secret_hash TEXT NOT NULL,
    created_unix INTEGER NOT NULL
)`)
	if err != nil {
		return err
	}
	c.chmod()
	return nil
}

// Close closes the database.
func (c *Clients) Close() error { return c.db.Close() }

// Add inserts a client and returns a new secret. The secret is not stored.
// An empty id is replaced with a generated one.
func (c *Clients) Add(id string) (clientID, secret string, err error) {
	if id == "" {
		id, err = randomID()
		if err != nil {
			return "", "", err
		}
	} else if err := validClientID(id); err != nil {
		return "", "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	secret = hex.EncodeToString(raw)
	sum, err := hashSecret(secret)
	if err != nil {
		return "", "", err
	}
	_, err = c.db.Exec(
		`INSERT INTO clients (client_id, secret_hash, created_unix) VALUES (?, ?, ?)`,
		id, sum, time.Now().Unix(),
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return "", "", fmt.Errorf("client %q already exists", id)
		}
		return "", "", err
	}
	c.chmod()
	return id, secret, nil
}

// Remove deletes a client. Existing access tokens for it stop working.
func (c *Clients) Remove(id string) error {
	res, err := c.db.Exec(`DELETE FROM clients WHERE client_id = ?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("client %q not found", id)
	}
	c.chmod()
	return nil
}

// List returns client ids and creation times. Secrets are not included.
func (c *Clients) List() ([]Client, error) {
	rows, err := c.db.Query(`SELECT client_id, created_unix FROM clients ORDER BY client_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Client{}
	for rows.Next() {
		var cl Client
		var created int64
		if err := rows.Scan(&cl.ID, &created); err != nil {
			return nil, err
		}
		cl.Created = time.Unix(created, 0).UTC()
		out = append(out, cl)
	}
	return out, rows.Err()
}

// Valid reports whether id and secret match a stored client.
func (c *Clients) Valid(id, secret string) (bool, error) {
	var stored string
	err := c.db.QueryRow(`SELECT secret_hash FROM clients WHERE client_id = ?`, id).Scan(&stored)
	if err == sql.ErrNoRows {
		// A missing client runs Argon2i at the same cost as a stored client.
		verifyArgon2i(secret, "")
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return verifyArgon2i(secret, stored), nil
}

// Exists reports whether id is a current client.
func (c *Clients) Exists(id string) (bool, error) {
	var n int
	err := c.db.QueryRow(`SELECT COUNT(*) FROM clients WHERE client_id = ?`, id).Scan(&n)
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (c *Clients) chmod() {
	for _, name := range []string{c.path, c.path + "-wal", c.path + "-shm"} {
		if _, err := os.Stat(name); err == nil {
			_ = os.Chmod(name, 0o600)
		}
	}
}

func hashSecret(secret string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.Key([]byte(secret), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return encodeArgon2i(argonTime, argonMemory, argonThreads, salt, key), nil
}

func verifyArgon2i(secret, encoded string) bool {
	timeCost, memory, threads, salt, key, err := decodeArgon2i(encoded)
	if err != nil {
		salt = make([]byte, argonSaltLen)
		key = make([]byte, argonKeyLen)
		timeCost, memory, threads = argonTime, argonMemory, argonThreads
		sum := argon2.Key([]byte(secret), salt, timeCost, memory, threads, argonKeyLen)
		subtle.ConstantTimeCompare(sum, key)
		return false
	}
	sum := argon2.Key([]byte(secret), salt, timeCost, memory, threads, argonKeyLen)
	if len(sum) != len(key) {
		return false
	}
	return subtle.ConstantTimeCompare(sum, key) == 1
}

func encodeArgon2i(timeCost, memory uint32, threads uint8, salt, key []byte) string {
	return fmt.Sprintf("$argon2i$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memory, timeCost, threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	)
}

func decodeArgon2i(encoded string) (timeCost, memory uint32, threads uint8, salt, key []byte, err error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2i" || parts[2] != "v=19" {
		return 0, 0, 0, nil, nil, fmt.Errorf("malformed argon2i hash")
	}
	var mem, passes uint32
	var lanes uint8
	seen := map[string]bool{}
	for _, field := range strings.Split(parts[3], ",") {
		name, raw, ok := strings.Cut(field, "=")
		if !ok || seen[name] {
			return 0, 0, 0, nil, nil, fmt.Errorf("malformed argon2i parameters")
		}
		seen[name] = true
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return 0, 0, 0, nil, nil, fmt.Errorf("malformed argon2i parameters")
		}
		switch name {
		case "m":
			mem = uint32(n)
		case "t":
			passes = uint32(n)
		case "p":
			if n == 0 || n > uint64(argonThreadsMax) {
				return 0, 0, 0, nil, nil, fmt.Errorf("argon2i parallelism out of range")
			}
			lanes = uint8(n)
		default:
			return 0, 0, 0, nil, nil, fmt.Errorf("unknown argon2i parameter %q", name)
		}
	}
	if !seen["m"] || !seen["t"] || !seen["p"] {
		return 0, 0, 0, nil, nil, fmt.Errorf("malformed argon2i parameters")
	}
	if passes < argonTimeMin || passes > argonTimeMax || mem < argonMemoryMin || mem > argonMemoryMax || uint32(lanes) > mem/8 {
		return 0, 0, 0, nil, nil, fmt.Errorf("argon2i cost out of range")
	}
	salt, err = base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) != argonSaltLen {
		return 0, 0, 0, nil, nil, fmt.Errorf("malformed argon2i salt")
	}
	key, err = base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) != argonKeyLen {
		return 0, 0, 0, nil, nil, fmt.Errorf("malformed argon2i tag")
	}
	return passes, mem, lanes, salt, key, nil
}

func randomID() (string, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func validClientID(id string) error {
	if id == "" || len(id) > 128 {
		return fmt.Errorf("client id must be 1 to 128 characters")
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return fmt.Errorf("client id %q contains a character other than letters, digits, '.', '_' or '-'", id)
		}
	}
	return nil
}
