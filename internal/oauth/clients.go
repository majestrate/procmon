//go:build linux && (amd64 || arm64 || riscv64)

package oauth

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/majestrate/procmon/internal/sqlstmt"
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
	path  string
	db    *sql.DB
	stmts sqlstmt.Set
}

// OpenClients opens or creates the client database at path.
func OpenClients(path string) (*Clients, error) {
	if path == "" {
		return nil, fmt.Errorf("clients database path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	// Create the database file with 0600 before SQLite opens it so it is never
	// briefly world- or group-readable under a permissive process umask.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", clientDSN(path))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	stmts, err := prepareClients(db)
	if err != nil {
		db.Close()
		return nil, err
	}
	c := &Clients{path: path, db: db, stmts: stmts}
	if err := c.chmod(); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// Close closes the database.
func (c *Clients) Close() error {
	return errors.Join(c.stmts.Close(), c.db.Close())
}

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
	stmt, err := c.stmts.Get("insert_client")
	if err != nil {
		return "", "", err
	}
	_, err = stmt.Exec(id, sum, time.Now().Unix())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return "", "", fmt.Errorf("client %q already exists", id)
		}
		return "", "", err
	}
	if err := c.chmod(); err != nil {
		slog.Warn("chmod clients database", "err", err)
	}
	return id, secret, nil
}

// Remove deletes a client. Existing access tokens for it stop working.
func (c *Clients) Remove(id string) error {
	stmt, err := c.stmts.Get("delete_client")
	if err != nil {
		return err
	}
	res, err := stmt.Exec(id)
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
	if err := c.chmod(); err != nil {
		slog.Warn("chmod clients database", "err", err)
	}
	return nil
}

// List returns client ids and creation times. Secrets are not included.
func (c *Clients) List() ([]Client, error) {
	stmt, err := c.stmts.Get("list_clients")
	if err != nil {
		return nil, err
	}
	rows, err := stmt.Query()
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
// A pair already accepted for the client's current hash is answered from
// a decaying set, and that use extends the entry's lifetime. errHashBusy means
// Argon2i concurrency is exhausted.
func (c *Clients) Valid(id, secret string) (bool, error) {
	stmt, err := c.stmts.Get("select_secret")
	if err != nil {
		return false, err
	}
	var stored string
	err = stmt.QueryRow(id).Scan(&stored)
	if err == sql.ErrNoRows {
		// A missing client runs Argon2i at the same cost as a stored client.
		_, err = verifyArgon2i(secret, "")
		return false, err
	}
	if err != nil {
		return false, err
	}
	return verifyArgon2i(secret, stored)
}

// Exists reports whether id is a current client.
func (c *Clients) Exists(id string) (bool, error) {
	stmt, err := c.stmts.Get("count_client")
	if err != nil {
		return false, err
	}
	var n int
	err = stmt.QueryRow(id).Scan(&n)
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (c *Clients) chmod() error {
	var errs []error
	for _, name := range []string{c.path, c.path + "-wal", c.path + "-shm"} {
		if _, err := os.Stat(name); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			errs = append(errs, err)
			continue
		}
		if err := os.Chmod(name, 0o600); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// argon2Key is replaceable so tests can avoid the real memory-hard work.
var argon2Key = argon2.Key

func hashSecret(secret string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2Key([]byte(secret), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return encodeArgon2i(argonTime, argonMemory, argonThreads, salt, key), nil
}

func verifyArgon2i(secret, encoded string) (bool, error) {
	timeCost, memory, threads, salt, key, err := decodeArgon2i(encoded)
	if err != nil {
		if err := acquireHash(); err != nil {
			return false, err
		}
		defer releaseHash()
		salt = make([]byte, argonSaltLen)
		key = make([]byte, argonKeyLen)
		sum := argon2Key([]byte(secret), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
		subtle.ConstantTimeCompare(sum, key)
		return false, nil
	}
	// Only a matching secret is recorded. The next check of the same secret
	// and stored hash skips Argon2i and extends that entry's lifetime.
	id := argonCacheKey(secret, encoded)
	if argonCache.has(id) {
		argonCache.keepalive(id, argonCacheTTL)
		return true, nil
	}
	if err := acquireHash(); err != nil {
		return false, err
	}
	defer releaseHash()
	sum := argon2Key([]byte(secret), salt, timeCost, memory, threads, argonKeyLen)
	if len(sum) != len(key) || subtle.ConstantTimeCompare(sum, key) != 1 {
		return false, nil
	}
	argonCache.add(id)
	return true, nil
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
