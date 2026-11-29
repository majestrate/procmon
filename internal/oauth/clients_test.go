//go:build linux && (amd64 || arm64)

package oauth

import (
	"os"
	"strings"
	"testing"
)

func TestClientsStoreHashes(t *testing.T) {
	path := t.TempDir() + "/oauth.db"
	c, err := OpenClients(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if len(c.stmts) != len(schemaQueries)+len(clientQueries) {
		t.Fatalf("prepared %d statements, want %d", len(c.stmts), len(schemaQueries)+len(clientQueries))
	}
	for _, name := range append(append([]string{}, schemaQueries...), clientQueries...) {
		if _, err := c.stmts.Get(name); err != nil {
			t.Fatal(err)
		}
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o", fi.Mode().Perm())
	}

	id, secret, err := c.Add("procmon")
	if err != nil || id != "procmon" || secret == "" {
		t.Fatalf("add = %s %s %v", id, secret, err)
	}
	ok, err := c.Valid("procmon", secret)
	if err != nil || !ok {
		t.Fatalf("valid = %v %v", ok, err)
	}
	ok, err = c.Valid("procmon", "wrong")
	if err != nil || ok {
		t.Fatalf("wrong secret valid = %v %v", ok, err)
	}
	ok, err = c.Valid("missing", secret)
	if err != nil || ok {
		t.Fatalf("missing client valid = %v %v", ok, err)
	}

	var stored string
	if err := c.db.QueryRow(`SELECT secret_hash FROM clients WHERE client_id = ?`, "procmon").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, "$argon2i$v=19$m=65536,t=3,p=4$") || strings.Contains(stored, secret) {
		t.Fatalf("stored hash = %q", stored)
	}

	other, otherSecret, err := c.Add("")
	if err != nil || other == "" || other == "procmon" || otherSecret == secret {
		t.Fatalf("generated client = %s %s %v", other, otherSecret, err)
	}
	listed, err := c.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 || listed[0].ID == "" || listed[0].Created.IsZero() {
		t.Fatalf("list = %+v", listed)
	}

	if _, _, err := c.Add("procmon"); err == nil {
		t.Fatal("duplicate client was accepted")
	}
	if err := c.Remove("procmon"); err != nil {
		t.Fatal(err)
	}
	exists, err := c.Exists("procmon")
	if err != nil || exists {
		t.Fatalf("exists after remove = %v %v", exists, err)
	}
	if err := c.Remove("procmon"); err == nil {
		t.Fatal("second remove succeeded")
	}

	var n int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = 'syscall_stats'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("clients database has %d syscall_stats tables", n)
	}
}

func TestArgon2iHash(t *testing.T) {
	first, err := hashSecret("secret")
	if err != nil {
		t.Fatal(err)
	}
	second, err := hashSecret("secret")
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("two hashes of the same secret reused a salt")
	}
	if !verifyArgon2i("secret", first) || verifyArgon2i("other", first) {
		t.Fatal("verify mismatch")
	}
	swapped := strings.Replace(first, "$argon2i$", "$argon2id$", 1)
	if verifyArgon2i("secret", swapped) {
		t.Fatal("argon2id encoding was accepted")
	}
	if _, _, _, _, _, err := decodeArgon2i(strings.Replace(first, "t=3", "t=1", 1)); err == nil {
		t.Fatal("one-pass argon2i was accepted")
	}
}
