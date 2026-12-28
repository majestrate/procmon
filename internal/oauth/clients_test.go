//go:build linux && (amd64 || arm64 || riscv64)

package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
	// Pre-existing permissive database file is tightened on OpenClients.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c, err = OpenClients(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fi, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("reopened mode = %o, want 0600", fi.Mode().Perm())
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
	if ok, err := verifyArgon2i("secret", first); err != nil || !ok {
		t.Fatalf("verify = %v %v", ok, err)
	}
	if ok, err := verifyArgon2i("other", first); err != nil || ok {
		t.Fatalf("verify other = %v %v", ok, err)
	}
	swapped := strings.Replace(first, "$argon2i$", "$argon2id$", 1)
	if ok, err := verifyArgon2i("secret", swapped); err != nil || ok {
		t.Fatalf("argon2id encoding was accepted: %v %v", ok, err)
	}
	if _, _, _, _, _, err := decodeArgon2i(strings.Replace(first, "t=3", "t=1", 1)); err == nil {
		t.Fatal("one-pass argon2i was accepted")
	}
}

func TestArgonCacheRemembersSuccess(t *testing.T) {
	calls := stubArgon2(t)
	encoded, err := hashSecret("secret")
	if err != nil {
		t.Fatal(err)
	}
	other, err := hashSecret("secret")
	if err != nil {
		t.Fatal(err)
	}
	before := calls.Load()
	if ok, err := verifyArgon2i("secret", encoded); err != nil || !ok {
		t.Fatalf("first verify = %v %v", ok, err)
	}
	if calls.Load() != before+1 {
		t.Fatalf("first verify calls = %d, want %d", calls.Load(), before+1)
	}
	if ok, err := verifyArgon2i("secret", encoded); err != nil || !ok {
		t.Fatalf("cached verify = %v %v", ok, err)
	}
	if calls.Load() != before+1 {
		t.Fatalf("cached verify recomputed argon2i: calls = %d", calls.Load())
	}
	if ok, err := verifyArgon2i("secret", other); err != nil || !ok {
		t.Fatalf("other salt = %v %v", ok, err)
	}
	if calls.Load() != before+2 {
		t.Fatalf("a new hash reused the cache: calls = %d", calls.Load())
	}
	if ok, err := verifyArgon2i("nope", encoded); err != nil || ok {
		t.Fatalf("wrong secret = %v %v", ok, err)
	}
	if ok, err := verifyArgon2i("nope", encoded); err != nil || ok {
		t.Fatalf("repeated wrong secret = %v %v", ok, err)
	}
	if calls.Load() != before+4 {
		t.Fatalf("a failure was cached: calls = %d, want %d", calls.Load(), before+4)
	}
}

func TestArgonCacheDecaysUnlessKeptAlive(t *testing.T) {
	calls := stubArgon2(t)
	start := time.Unix(1_700_000_000, 0)
	set := useArgonSet(t, time.Hour, 0)
	set.setClock(start)

	encoded, err := hashSecret("secret")
	if err != nil {
		t.Fatal(err)
	}
	before := calls.Load()
	if ok, err := verifyArgon2i("secret", encoded); err != nil || !ok {
		t.Fatalf("first verify = %v %v", ok, err)
	}
	if calls.Load() != before+1 {
		t.Fatalf("first verify calls = %d, want %d", calls.Load(), before+1)
	}

	// Inside the original deadline. This use slides expiry to now+1h.
	set.setClock(start.Add(time.Hour - time.Nanosecond))
	if ok, err := verifyArgon2i("secret", encoded); err != nil || !ok {
		t.Fatalf("kept alive = %v %v", ok, err)
	}
	if calls.Load() != before+1 {
		t.Fatalf("live entry recomputed: calls = %d", calls.Load())
	}

	set.setClock(start.Add(time.Hour + time.Nanosecond))
	if ok, err := verifyArgon2i("secret", encoded); err != nil || !ok {
		t.Fatalf("after original deadline = %v %v", ok, err)
	}
	if calls.Load() != before+1 {
		t.Fatalf("keepalive did not extend the entry: calls = %d", calls.Load())
	}

	// Sliding keepalive caps expiry at now+ttl (start+2h+1ns), not start+3h.
	set.setClock(start.Add(2*time.Hour + time.Nanosecond))
	if ok, err := verifyArgon2i("secret", encoded); err != nil || !ok {
		t.Fatalf("expired = %v %v", ok, err)
	}
	if calls.Load() != before+2 {
		t.Fatalf("expired entry calls = %d, want %d", calls.Load(), before+2)
	}
}

func TestArgonSetPurgesStale(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	set := newArgonSet(time.Hour, 0)
	t.Cleanup(set.stop)
	set.setClock(start)
	var older, newer [32]byte
	older[0] = 1
	newer[0] = 2
	set.add(older)
	// Shorter keepalive at start does not shrink the existing start+1h deadline.
	set.keepalive(older, time.Minute)
	exp, ok := set.expiry(older)
	if !ok || !exp.Equal(start.Add(time.Hour)) {
		t.Fatalf("shorter keepalive moved expiry = %v %v", exp, ok)
	}
	// Advancing clock by 1m and keeping alive by 1h slides expiry to start+61m.
	set.setClock(start.Add(time.Minute))
	set.keepalive(older, time.Hour)
	set.keepalive(older, time.Hour)
	exp, ok = set.expiry(older)
	if !ok || !exp.Equal(start.Add(time.Hour+time.Minute)) {
		t.Fatalf("slid expiry = %v %v, want %v", exp, ok, start.Add(time.Hour+time.Minute))
	}
	set.keepalive(older, 0)
	set.keepalive(older, -time.Second)
	exp, ok = set.expiry(older)
	if !ok || !exp.Equal(start.Add(time.Hour+time.Minute)) {
		t.Fatalf("non-positive keepalive moved expiry to %v %v", exp, ok)
	}
	set.setClock(start.Add(30 * time.Minute))
	set.add(newer)

	// older now expires at start+61m. newer lasts until start+90m.
	set.setClock(start.Add(time.Hour + time.Minute))
	set.purge()
	if _, ok := set.expiry(older); ok {
		t.Fatal("stale entry survived purge")
	}
	exp, ok = set.expiry(newer)
	if !ok || !exp.Equal(start.Add(90*time.Minute)) {
		t.Fatalf("fresh expiry = %v %v", exp, ok)
	}

	set.keepalive(older, time.Hour)
	if _, ok := set.expiry(older); ok {
		t.Fatal("keepalive revived an expired entry")
	}
	var missing [32]byte
	missing[0] = 9
	set.keepalive(missing, time.Hour)
	if set.len() != 1 {
		t.Fatalf("keepalive inserted an entry: len = %d", set.len())
	}
}

func TestArgonSetBoundsMaxEntries(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	set := newArgonSet(time.Hour, 0)
	t.Cleanup(set.stop)
	set.maxEntries = 2
	set.setClock(start)

	var k1, k2, k3 [32]byte
	k1[0], k2[0], k3[0] = 1, 2, 3
	set.add(k1)
	set.setClock(start.Add(time.Minute))
	set.add(k2)
	set.setClock(start.Add(2 * time.Minute))
	set.add(k3)

	if set.len() != 2 {
		t.Fatalf("len = %d, want 2", set.len())
	}
	if _, ok := set.expiry(k1); ok {
		t.Fatal("expected oldest entry k1 to be evicted")
	}
	if _, ok := set.expiry(k2); !ok {
		t.Fatal("expected k2 to remain")
	}
	if _, ok := set.expiry(k3); !ok {
		t.Fatal("expected k3 to remain")
	}
}

func TestArgonSetPurgeTimer(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	set := newArgonSet(time.Hour, 20*time.Millisecond)
	t.Cleanup(set.stop)
	set.setClock(start)
	var older, newer [32]byte
	older[0] = 1
	newer[0] = 2
	set.add(older)
	set.setClock(start.Add(30 * time.Minute))
	set.add(newer)
	set.setClock(start.Add(time.Hour))

	deadline := time.Now().Add(2 * time.Second)
	for {
		_, oldOK := set.expiry(older)
		exp, newOK := set.expiry(newer)
		if !oldOK && newOK && exp.Equal(start.Add(90*time.Minute)) && set.len() == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timer left len=%d older=%v newer=%v exp=%v", set.len(), oldOK, newOK, exp)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestArgonSetStopJoinsPurge(t *testing.T) {
	set := newArgonSet(time.Hour, time.Hour)
	set.stop()
	select {
	case <-set.stopped:
	default:
		t.Fatal("purge loop still running")
	}
	set.stop()

	idle := newArgonSet(time.Hour, 0)
	idle.stop()
	idle.stop()
}

func useArgonSet(t *testing.T, ttl, purgeEvery time.Duration) *argonSet {
	t.Helper()
	set := newArgonSet(ttl, purgeEvery)
	prev := argonCache
	argonCache = set
	t.Cleanup(func() {
		set.stop()
		argonCache = prev
	})
	return set
}

func TestArgonCacheDropsReplacedClient(t *testing.T) {
	stubArgon2(t)
	c, err := OpenClients(t.TempDir() + "/oauth.db")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	id, secret, err := c.Add("procmon")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := c.Valid(id, secret); err != nil || !ok {
		t.Fatalf("valid = %v %v", ok, err)
	}
	if ok, err := c.Valid(id, secret); err != nil || !ok {
		t.Fatalf("cached valid = %v %v", ok, err)
	}
	if err := c.Remove(id); err != nil {
		t.Fatal(err)
	}
	if ok, err := c.Valid(id, secret); err != nil || ok {
		t.Fatalf("removed client valid = %v %v", ok, err)
	}
	_, next, err := c.Add(id)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := c.Valid(id, secret); err != nil || ok {
		t.Fatalf("old secret valid after replace = %v %v", ok, err)
	}
	if ok, err := c.Valid(id, next); err != nil || !ok {
		t.Fatalf("new secret valid = %v %v", ok, err)
	}
}

func TestArgonCacheConcurrentHits(t *testing.T) {
	stubArgon2(t)
	encoded, err := hashSecret("secret")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := verifyArgon2i("secret", encoded); err != nil || !ok {
		t.Fatalf("prime = %v %v", ok, err)
	}
	var wg sync.WaitGroup
	var failed atomic.Bool
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				ok, err := verifyArgon2i("secret", encoded)
				if err != nil || !ok {
					failed.Store(true)
					return
				}
			}
		}()
	}
	wg.Wait()
	if failed.Load() {
		t.Fatal("cached verify failed")
	}
}

func stubArgon2(t *testing.T) *atomic.Int32 {
	t.Helper()
	real := argon2Key
	var calls atomic.Int32
	argon2Key = func(password, salt []byte, timeCost, memory uint32, threads uint8, keyLen uint32) []byte {
		calls.Add(1)
		h := sha256.New()
		h.Write(password)
		h.Write(salt)
		var params [9]byte
		binary.BigEndian.PutUint32(params[:4], timeCost)
		binary.BigEndian.PutUint32(params[4:8], memory)
		params[8] = threads
		h.Write(params[:])
		sum := h.Sum(nil)
		out := make([]byte, keyLen)
		copy(out, sum)
		return out
	}
	t.Cleanup(func() { argon2Key = real })
	return &calls
}

func TestOpenClientsErrorsAndClosedDB(t *testing.T) {
	if _, err := OpenClients(""); err == nil {
		t.Fatal("OpenClients empty path succeeded")
	}
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenClients(filepath.Join(blocker, "oauth.db")); err == nil {
		t.Fatal("OpenClients under regular file succeeded")
	}
	if _, err := OpenClients(dir); err == nil {
		t.Fatal("OpenClients on directory succeeded")
	}

	c, err := OpenClients(filepath.Join(dir, "oauth.db"))
	if err != nil {
		t.Fatal(err)
	}
	// Invalid client IDs.
	if _, _, err := c.Add("bad/id"); err == nil {
		t.Fatal("Add accepted invalid character")
	}
	if _, _, err := c.Add(strings.Repeat("a", 129)); err == nil {
		t.Fatal("Add accepted 129-char client id")
	}
	if err := validClientID(""); err == nil {
		t.Fatal("validClientID accepted empty string")
	}
	if err := validClientID("Az09._-"); err != nil {
		t.Fatalf("validClientID rejected valid chars: %v", err)
	}

	// Operations on closed Clients fail cleanly.
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Add("after-close"); err == nil {
		t.Fatal("Add succeeded after Close")
	}
	if err := c.Remove("after-close"); err == nil {
		t.Fatal("Remove succeeded after Close")
	}
	if _, err := c.List(); err == nil {
		t.Fatal("List succeeded after Close")
	}
	if _, err := c.Valid("after-close", "secret"); err == nil {
		t.Fatal("Valid succeeded after Close")
	}
	if _, err := c.Exists("after-close"); err == nil {
		t.Fatal("Exists succeeded after Close")
	}
}

func TestDecodeArgon2iRejectsMalformed(t *testing.T) {
	goodSalt := base64.RawStdEncoding.EncodeToString(make([]byte, argonSaltLen))
	goodKey := base64.RawStdEncoding.EncodeToString(make([]byte, argonKeyLen))
	cases := []string{
		"",
		"$argon2i$v=18$m=65536,t=3,p=4$" + goodSalt + "$" + goodKey,
		"$argon2i$v=19$m65536,t=3,p=4$" + goodSalt + "$" + goodKey,
		"$argon2i$v=19$m=65536,m=65536,t=3,p=4$" + goodSalt + "$" + goodKey,
		"$argon2i$v=19$m=abc,t=3,p=4$" + goodSalt + "$" + goodKey,
		"$argon2i$v=19$m=65536,t=3,p=0$" + goodSalt + "$" + goodKey,
		"$argon2i$v=19$m=65536,t=3,p=9$" + goodSalt + "$" + goodKey,
		"$argon2i$v=19$x=1,m=65536,t=3,p=4$" + goodSalt + "$" + goodKey,
		"$argon2i$v=19$m=65536,t=3$" + goodSalt + "$" + goodKey,
		"$argon2i$v=19$m=1024,t=3,p=4$" + goodSalt + "$" + goodKey,
		"$argon2i$v=19$m=524288,t=3,p=4$" + goodSalt + "$" + goodKey,
		"$argon2i$v=19$m=65536,t=9,p=4$" + goodSalt + "$" + goodKey,
		"$argon2i$v=19$m=65536,t=3,p=4$!!!$" + goodKey,
		"$argon2i$v=19$m=65536,t=3,p=4$AAAA$" + goodKey,
		"$argon2i$v=19$m=65536,t=3,p=4$" + goodSalt + "$!!!",
		"$argon2i$v=19$m=65536,t=3,p=4$" + goodSalt + "$AAAA",
	}
	for _, encoded := range cases {
		if _, _, _, _, _, err := decodeArgon2i(encoded); err == nil {
			t.Fatalf("decodeArgon2i accepted %q", encoded)
		}
	}
}

func TestArgonCacheSweepsExpiredBeforeEvicting(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	set := useArgonSet(t, time.Hour, 0)
	set.maxEntries = 2
	set.setClock(start)

	var k1, k2, k3 [32]byte
	k1[0], k2[0], k3[0] = 1, 2, 3
	set.add(k1)
	set.setClock(start.Add(30 * time.Minute))
	set.add(k2)
	// Advance past k1's expiry while k2 is still valid.
	set.setClock(start.Add(time.Hour))
	set.add(k3)

	if set.len() != 2 {
		t.Fatalf("len = %d, want 2", set.len())
	}
	if _, ok := set.expiry(k1); ok {
		t.Fatal("expired k1 should have been swept on add")
	}
	if _, ok := set.expiry(k2); !ok {
		t.Fatal("live k2 should remain")
	}
	if _, ok := set.expiry(k3); !ok {
		t.Fatal("new k3 should be present")
	}

	// StopArgonCache stops the currently installed argonCache cleanly.
	StopArgonCache()
}
