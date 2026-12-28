//go:build linux && (amd64 || arm64 || riscv64)

package api

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

func TestLoadOrCreateSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "api-secret.key")

	sec1, created, err := LoadOrCreateSecret(path)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("expected created=true on first call")
	}
	if len(sec1) != CursorSecretSize {
		t.Fatalf("secret length = %d, want %d", len(sec1), CursorSecretSize)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("secret file mode = %o, want 0600", info.Mode().Perm())
	}

	// Second call reloads the exact same secret without recreating, and tightens permissive modes.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	sec2, created, err := LoadOrCreateSecret(path)
	if err != nil {
		t.Fatal(err)
	}
	if created {
		t.Fatal("expected created=false on reload")
	}
	if !bytes.Equal(sec1, sec2) {
		t.Fatal("reloaded secret differs from created secret")
	}
	info, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("reloaded permissive secret mode = %o, want 0600", info.Mode().Perm())
	}

	// Raw 32-byte secret file is accepted.
	rawPath := filepath.Join(dir, "raw.key")
	rawBytes := bytes.Repeat([]byte{0x42}, CursorSecretSize)
	if err := os.WriteFile(rawPath, rawBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	loadedRaw, created, err := LoadOrCreateSecret(rawPath)
	if err != nil || created || !bytes.Equal(loadedRaw, rawBytes) {
		t.Fatalf("raw load = (%x, %v, %v)", loadedRaw, created, err)
	}

	// Hex secret without trailing newline is accepted.
	hexPath := filepath.Join(dir, "hex.key")
	if err := os.WriteFile(hexPath, []byte(hex.EncodeToString(rawBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedHex, created, err := LoadOrCreateSecret(hexPath)
	if err != nil || created || !bytes.Equal(loadedHex, rawBytes) {
		t.Fatalf("hex load = (%x, %v, %v)", loadedHex, created, err)
	}

	// Error cases.
	if _, _, err := LoadOrCreateSecret(""); err == nil {
		t.Fatal("empty path succeeded")
	}
	if _, _, err := LoadOrCreateSecret(dir); err == nil {
		t.Fatal("directory path succeeded")
	}
	for name, content := range map[string]string{
		"empty":     "",
		"short":     "abcd",
		"bad_hex":   strings.Repeat("z", 64),
		"wrong_len": strings.Repeat("a", 40),
	} {
		bad := filepath.Join(dir, name+".key")
		if err := os.WriteFile(bad, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadOrCreateSecret(bad); err == nil {
			t.Fatalf("%s secret was accepted", name)
		}
	}
}

func TestCursorCodec(t *testing.T) {
	if _, err := newCursorCodec([]byte("short")); err == nil {
		t.Fatal("short secret was accepted")
	}
	secret1 := bytes.Repeat([]byte{0x11}, CursorSecretSize)
	secret2 := bytes.Repeat([]byte{0x22}, CursorSecretSize)
	c1, err := newCursorCodec(secret1)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := newCursorCodec(secret2)
	if err != nil {
		t.Fatal(err)
	}

	tok1, err := c1.encode("/v1/syscall-stats", "", cursorState{offset: 25, pageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	tok2, err := c1.encode("/v1/syscall-stats", "", cursorState{offset: 25, pageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	if tok1 == tok2 {
		t.Fatal("expected random nonce to produce distinct ciphertexts")
	}

	// Verify plaintext decrypted directly with XChaCha20-Poly1305 contains v, o, s.
	raw, err := base64.RawURLEncoding.DecodeString(tok1)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.NewX(secret1)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := aead.Open(nil, raw[:chacha20poly1305.NonceSizeX], raw[chacha20poly1305.NonceSizeX:], []byte("/v1/syscall-stats"))
	if err != nil {
		t.Fatalf("direct XChaCha20-Poly1305 open failed: %v", err)
	}
	var payload map[string]int
	if err := json.Unmarshal(plain, &payload); err != nil {
		t.Fatalf("plaintext json: %v (%q)", err, plain)
	}
	if payload["v"] != cursorVersion || payload["o"] != 25 || payload["s"] != 10 {
		t.Fatalf("plaintext payload = %+v, want v=%d o=25 s=10", payload, cursorVersion)
	}

	// Normal decode succeeds.
	st, err := c1.decode("/v1/syscall-stats", "", tok1)
	if err != nil || st.offset != 25 || st.pageSize != 10 {
		t.Fatalf("decode = (%+v, %v), want offset=25 pageSize=10", st, err)
	}

	// Filter-bound cursor with frozen since/until bounds round-trips and rejects mismatched filters.
	tSince := time.Unix(1_800_000_000, 123).UTC()
	tUntil := tSince.Add(time.Hour)
	boundTok, err := c1.encode("/v1/syscall-stats", "container=web&since=1h", cursorState{
		offset:   50,
		pageSize: 25,
		since:    tSince,
		until:    tUntil,
	})
	if err != nil {
		t.Fatal(err)
	}
	boundSt, err := c1.decode("/v1/syscall-stats", "container=web&since=1h", boundTok)
	if err != nil || boundSt.offset != 50 || boundSt.pageSize != 25 || !boundSt.since.Equal(tSince) || !boundSt.until.Equal(tUntil) {
		t.Fatalf("bound decode = (%+v, %v)", boundSt, err)
	}
	if _, err := c1.decode("/v1/syscall-stats", "container=db&since=1h", boundTok); err == nil {
		t.Fatal("cursor decoded under mismatched filter key")
	}

	// Cross-endpoint replay fails AAD verification.
	if _, err := c1.decode("/v1/processes", "", tok1); err == nil {
		t.Fatal("cursor decoded under wrong endpoint")
	}

	// Wrong secret fails decryption.
	if _, err := c2.decode("/v1/syscall-stats", "", tok1); err == nil {
		t.Fatal("cursor decoded with wrong secret")
	}

	// Bit-flipped ciphertext fails authentication.
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := c1.decode("/v1/syscall-stats", "", base64.RawURLEncoding.EncodeToString(tampered)); err == nil {
		t.Fatal("tampered cursor decoded")
	}

	// Raw values, invalid base64, short, and oversized cursors are rejected.
	rawJSON := base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"o":10,"s":5}`))
	for _, bad := range []string{
		"",
		"10",
		"not!base64",
		rawJSON,
		base64.RawURLEncoding.EncodeToString([]byte("short")),
		strings.Repeat("a", maxCursorLen+1),
	} {
		if _, err := c1.decode("/v1/syscall-stats", "", bad); err == nil {
			t.Fatalf("invalid cursor %q was accepted", bad)
		}
	}

	// Out-of-range encode arguments are rejected.
	if _, err := c1.encode("/v1/syscall-stats", "", cursorState{offset: 0, pageSize: 10}); err == nil {
		t.Fatal("zero offset encoded")
	}
	if _, err := c1.encode("/v1/syscall-stats", "", cursorState{offset: 10, pageSize: 0}); err == nil {
		t.Fatal("zero page size encoded")
	}
	if _, err := c1.encode("/v1/syscall-stats", "", cursorState{offset: 10, pageSize: maxLimit + 1}); err == nil {
		t.Fatal("oversized page size encoded")
	}
}
