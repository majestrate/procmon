//go:build linux && (amd64 || arm64 || riscv64)

package api

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// CursorSecretSize is the required key length in bytes for XChaCha20-Poly1305.
	CursorSecretSize = chacha20poly1305.KeySize

	cursorVersion   = 1
	maxCursorLen    = 512
	maxCursorOffset = math.MaxInt - maxLimit - 1
)

var errInvalidCursor = errors.New("invalid cursor")

type cursorPayload struct {
	Version  int        `json:"v"`
	Offset   int        `json:"o"`
	PageSize int        `json:"s"`
	Since    *time.Time `json:"f,omitempty"`
	Until    *time.Time `json:"u,omitempty"`
}

type cursorState struct {
	offset   int
	pageSize int
	since    time.Time
	until    time.Time
}

type cursorCodec struct {
	aead cipher.AEAD
}

func newCursorCodec(secret []byte) (*cursorCodec, error) {
	if len(secret) != CursorSecretSize {
		return nil, fmt.Errorf("api secret must be %d bytes", CursorSecretSize)
	}
	aead, err := chacha20poly1305.NewX(secret)
	if err != nil {
		return nil, err
	}
	return &cursorCodec{aead: aead}, nil
}

func cursorAAD(endpoint, filterKey string) []byte {
	if filterKey == "" {
		return []byte(endpoint)
	}
	return []byte(endpoint + "\x00" + filterKey)
}

func (c *cursorCodec) encode(endpoint, filterKey string, st cursorState) (string, error) {
	if st.offset < 1 || st.offset > maxCursorOffset {
		return "", fmt.Errorf("cursor offset %d out of range", st.offset)
	}
	if st.pageSize < 1 || st.pageSize > maxLimit {
		return "", fmt.Errorf("cursor page size %d out of range", st.pageSize)
	}
	p := cursorPayload{
		Version:  cursorVersion,
		Offset:   st.offset,
		PageSize: st.pageSize,
	}
	if !st.since.IsZero() {
		t := st.since.UTC()
		p.Since = &t
	}
	if !st.until.IsZero() {
		t := st.until.UTC()
		p.Until = &t
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := c.aead.Seal(nonce, nonce, plain, cursorAAD(endpoint, filterKey))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (c *cursorCodec) decode(endpoint, filterKey, token string) (cursorState, error) {
	if token == "" || len(token) > maxCursorLen {
		return cursorState{}, errInvalidCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return cursorState{}, errInvalidCursor
	}
	minLen := chacha20poly1305.NonceSizeX + c.aead.Overhead()
	if len(raw) < minLen {
		return cursorState{}, errInvalidCursor
	}
	nonce := raw[:chacha20poly1305.NonceSizeX]
	ciphertext := raw[chacha20poly1305.NonceSizeX:]
	plain, err := c.aead.Open(nil, nonce, ciphertext, cursorAAD(endpoint, filterKey))
	if err != nil {
		return cursorState{}, errInvalidCursor
	}
	var p cursorPayload
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return cursorState{}, errInvalidCursor
	}
	if p.Version != cursorVersion || p.Offset < 1 || p.Offset > maxCursorOffset || p.PageSize < 1 || p.PageSize > maxLimit {
		return cursorState{}, errInvalidCursor
	}
	st := cursorState{offset: p.Offset, pageSize: p.PageSize}
	if p.Since != nil {
		st.since = p.Since.UTC()
	}
	if p.Until != nil {
		st.until = p.Until.UTC()
	}
	return st, nil
}

// LoadOrCreateSecret reads a 32-byte API secret from path (either 32 raw bytes
// or 64 hex characters) or creates a new random secret at path with mode 0600.
// Pre-existing files with group or world permission bits are tightened.
func LoadOrCreateSecret(path string) ([]byte, bool, error) {
	if path == "" {
		return nil, false, fmt.Errorf("api secret path is empty")
	}
	b, err := os.ReadFile(path)
	if err == nil {
		key, err := parseSecret(b)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", path, err)
		}
		if fi, statErr := os.Stat(path); statErr == nil {
			if perm := fi.Mode().Perm(); perm&0o077 != 0 {
				if err := os.Chmod(path, perm&0o600); err != nil {
					return nil, false, err
				}
			}
		}
		return key, false, nil
	}
	if !os.IsNotExist(err) {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, false, err
	}
	key := make([]byte, CursorSecretSize)
	if _, err := rand.Read(key); err != nil {
		return nil, false, err
	}
	body := []byte(hex.EncodeToString(key) + "\n")
	if err := writeNewSecretFile(path, body); err != nil {
		if !os.IsExist(err) {
			return nil, false, err
		}
		b, err = os.ReadFile(path)
		if err != nil {
			return nil, false, err
		}
		key, err = parseSecret(b)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", path, err)
		}
		return key, false, nil
	}
	return key, true, nil
}

func parseSecret(b []byte) ([]byte, error) {
	if len(b) == CursorSecretSize {
		out := make([]byte, CursorSecretSize)
		copy(out, b)
		return out, nil
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == hex.EncodedLen(CursorSecretSize) {
		out := make([]byte, CursorSecretSize)
		if _, err := hex.Decode(out, trimmed); err == nil {
			return out, nil
		}
	}
	return nil, fmt.Errorf("api secret must be %d raw bytes or %d hex characters", CursorSecretSize, hex.EncodedLen(CursorSecretSize))
}

func writeNewSecretFile(path string, body []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".api-secret-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	_, werr := f.Write(body)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	if serr != nil {
		return serr
	}
	if cerr != nil {
		return cerr
	}
	return os.Link(tmp, path)
}
