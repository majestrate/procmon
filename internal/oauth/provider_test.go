//go:build linux && (amd64 || arm64)

package oauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestClientCredentialsAndExpiry(t *testing.T) {
	dir := t.TempDir()
	key, created, err := LoadOrCreateKey(dir + "/oauth-signing.pem")
	if err != nil || !created {
		t.Fatalf("create key: created=%v err=%v", created, err)
	}
	again, created, err := LoadOrCreateKey(dir + "/oauth-signing.pem")
	if err != nil || created || again.N.Cmp(key.N) != 0 {
		t.Fatalf("reload key: created=%v err=%v", created, err)
	}
	clients, err := OpenClients(dir + "/oauth.db")
	if err != nil {
		t.Fatal(err)
	}
	defer clients.Close()
	_, secret, err := clients.Add("procmon")
	if err != nil || secret == "" {
		t.Fatalf("add client: %v", err)
	}

	frozen := time.Unix(1_800_000_000, 0).UTC()
	p, err := New(Config{
		BaseURL:  "https://procmon.example/",
		Clients:  clients,
		Key:      key,
		TokenTTL: time.Hour,
		Now:      func() time.Time { return frozen },
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.Issuer() != "https://procmon.example" {
		t.Fatalf("issuer = %s", p.Issuer())
	}
	mux := http.NewServeMux()
	p.Register(mux)

	meta := httptest.NewRecorder()
	mux.ServeHTTP(meta, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
	if meta.Code != http.StatusOK {
		t.Fatalf("metadata status = %d", meta.Code)
	}
	var doc map[string]any
	if err := json.Unmarshal(meta.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["issuer"] != "https://procmon.example" || doc["token_endpoint"] != "https://procmon.example/oauth/token" {
		t.Fatalf("metadata = %s", meta.Body.Bytes())
	}
	if rts, ok := doc["response_types_supported"].([]any); !ok || len(rts) != 0 {
		t.Fatalf("response_types_supported = %#v, want empty array", doc["response_types_supported"])
	}

	bad := tokenRequest(t, mux, "procmon", "nope")
	if bad.Code != http.StatusUnauthorized {
		t.Fatalf("bad secret status = %d body %s", bad.Code, bad.Body.Bytes())
	}

	other := tokenForm(t, mux, "grant_type=client_credentials&client_id=procmon&client_secret="+secret)
	if other.Code != http.StatusOK {
		t.Fatalf("form secret status = %d body %s", other.Code, other.Body.Bytes())
	}

	ok := tokenRequest(t, mux, "procmon", secret)
	if ok.Code != http.StatusOK {
		t.Fatalf("token status = %d body %s", ok.Code, ok.Body.Bytes())
	}
	var issued struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(ok.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	if issued.TokenType != "Bearer" || issued.ExpiresIn != 3600 {
		t.Fatalf("issued = %+v", issued)
	}
	if err := p.Verify(issued.AccessToken); err != nil {
		t.Fatal(err)
	}
	unsupported := tokenForm(t, mux, "grant_type=password&client_id=procmon&client_secret="+secret)
	if unsupported.Code != http.StatusBadRequest {
		t.Fatalf("unsupported grant status = %d", unsupported.Code)
	}
	p.SetNow(func() time.Time { return frozen.Add(time.Hour) })
	if err := p.Verify(issued.AccessToken); err == nil {
		t.Fatal("expired token was accepted")
	}
	p.SetNow(func() time.Time { return frozen })
	if err := clients.Remove("procmon"); err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(issued.AccessToken); err == nil {
		t.Fatal("token for a removed client was accepted")
	}
}

func TestTokenHashingLimitSharedAcrossProviders(t *testing.T) {
	if got, want := cap(hashing), min(runtime.GOMAXPROCS(0), hashMemoryBudget/int(argonMemoryMax)); got != want || got < 1 {
		t.Fatalf("hashing capacity = %d, want %d", got, want)
	}
	real := argon2Key
	argon2Key = func(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
		return make([]byte, keyLen)
	}
	defer func() { argon2Key = real }()
	dir := t.TempDir()
	key, _, err := LoadOrCreateKey(dir + "/key.pem")
	if err != nil {
		t.Fatal(err)
	}
	clients1, err := OpenClients(dir + "/first.db")
	if err != nil {
		t.Fatal(err)
	}
	defer clients1.Close()
	clients2, err := OpenClients(dir + "/second.db")
	if err != nil {
		t.Fatal(err)
	}
	defer clients2.Close()
	cfg := Config{BaseURL: "https://procmon.example", Clients: clients1, Key: key, TokenTTL: time.Hour}
	first, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Clients = clients2
	second, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	firstMux, secondMux := http.NewServeMux(), http.NewServeMux()
	first.Register(firstMux)
	second.Register(secondMux)

	for i := 0; i < cap(hashing); i++ {
		hashing <- struct{}{}
	}
	defer func() {
		for len(hashing) > 0 {
			<-hashing
		}
	}()
	for _, mux := range []*http.ServeMux{firstMux, secondMux} {
		rec := tokenRequest(t, mux, "missing", "secret")
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("saturated request: status=%d headers=%v", rec.Code, rec.Header())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != "temporarily_unavailable" {
			t.Fatalf("saturated response = %s, error = %v", rec.Body, err)
		}
		malformed := tokenForm(t, mux, "client_id=%zz")
		if malformed.Code != http.StatusBadRequest {
			t.Fatalf("malformed request status = %d", malformed.Code)
		}
	}
	<-hashing
	rec := tokenRequest(t, secondMux, "missing", "secret")
	if rec.Code != http.StatusUnauthorized || len(hashing) != cap(hashing)-1 {
		t.Fatalf("available slot: status=%d occupied=%d", rec.Code, len(hashing))
	}
}

func TestCachedAuthSkipsHashSlot(t *testing.T) {
	stubArgon2(t)
	t.Cleanup(func() {
		for len(hashing) > 0 {
			<-hashing
		}
	})
	dir := t.TempDir()
	key, _, err := LoadOrCreateKey(dir + "/key.pem")
	if err != nil {
		t.Fatal(err)
	}
	clients, err := OpenClients(dir + "/oauth.db")
	if err != nil {
		t.Fatal(err)
	}
	defer clients.Close()
	_, secret, err := clients.Add("procmon")
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(Config{
		BaseURL:  "https://procmon.example",
		Clients:  clients,
		Key:      key,
		TokenTTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	p.Register(mux)

	first := tokenRequest(t, mux, "procmon", secret)
	if first.Code != http.StatusOK {
		t.Fatalf("first token status = %d body %s", first.Code, first.Body.Bytes())
	}
	for i := 0; i < cap(hashing); i++ {
		hashing <- struct{}{}
	}
	cached := tokenRequest(t, mux, "procmon", secret)
	if cached.Code != http.StatusOK || len(hashing) != cap(hashing) {
		t.Fatalf("cached token status=%d occupied=%d body %s", cached.Code, len(hashing), cached.Body.Bytes())
	}
	wrong := tokenRequest(t, mux, "procmon", "nope")
	if wrong.Code != http.StatusServiceUnavailable || wrong.Header().Get("Retry-After") != "1" {
		t.Fatalf("uncached secret while saturated: status=%d headers=%v", wrong.Code, wrong.Header())
	}
	if len(hashing) != cap(hashing) {
		t.Fatalf("rejected secret took a slot: occupied=%d", len(hashing))
	}
}

func TestSuccessfulAuthFillsArgonCache(t *testing.T) {
	calls := stubArgon2(t)

	dir := t.TempDir()
	key, _, err := LoadOrCreateKey(dir + "/key.pem")
	if err != nil {
		t.Fatal(err)
	}
	clients, err := OpenClients(dir + "/oauth.db")
	if err != nil {
		t.Fatal(err)
	}
	defer clients.Close()
	id, secret, err := clients.Add("procmon")
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := clients.db.QueryRow(`SELECT secret_hash FROM clients WHERE client_id = ?`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	cacheKey := argonCacheKey(secret, stored)
	if _, ok := argonCache.expiry(cacheKey); ok {
		t.Fatal("handler cache already held this secret")
	}

	p, err := New(Config{
		BaseURL:  "https://procmon.example",
		Clients:  clients,
		Key:      key,
		TokenTTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	p.Register(mux)

	rejected := tokenRequest(t, mux, id, "nope")
	if rejected.Code != http.StatusUnauthorized {
		t.Fatalf("rejected auth status = %d body %s", rejected.Code, rejected.Body.Bytes())
	}
	if _, ok := argonCache.expiry(cacheKey); ok {
		t.Fatal("rejected auth filled the handler cache")
	}

	before := time.Now()
	issued := tokenRequest(t, mux, id, secret)
	after := time.Now()
	if issued.Code != http.StatusOK {
		t.Fatalf("token status = %d body %s", issued.Code, issued.Body.Bytes())
	}
	exp, ok := argonCache.expiry(cacheKey)
	if !ok || exp.Before(before.Add(argonCacheTTL)) || exp.After(after.Add(argonCacheTTL)) {
		t.Fatalf("handler cache expiry=%v present=%v", exp, ok)
	}
	hashed := calls.Load()

	beforeAgain := time.Now()
	again := tokenRequest(t, mux, id, secret)
	afterAgain := time.Now()
	if again.Code != http.StatusOK {
		t.Fatalf("cached token status = %d body %s", again.Code, again.Body.Bytes())
	}
	if calls.Load() != hashed {
		t.Fatalf("cached token recomputed argon2i: calls = %d, want %d", calls.Load(), hashed)
	}
	extended, ok := argonCache.expiry(cacheKey)
	if !ok || extended.Before(beforeAgain.Add(argonCacheTTL)) || extended.After(afterAgain.Add(argonCacheTTL)) {
		t.Fatalf("cached token expiry=%v present=%v, want within [%v, %v]", extended, ok, beforeAgain.Add(argonCacheTTL), afterAgain.Add(argonCacheTTL))
	}
}

func TestParseBaseURLRejectsQueryFragmentAndBraces(t *testing.T) {
	for _, raw := range []string{
		"https://procmon.example?",
		"https://procmon.example#",
		"https://procmon.example/{id}",
		"https://procmon.example/procmon/{id}",
	} {
		if _, err := ParseBaseURL(raw); err == nil {
			t.Fatalf("ParseBaseURL(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestWriteNewFileAtomicNoClobber(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "oauth-signing.pem")
	if err := writeNewFile(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := writeNewFile(path, []byte("second")); !os.IsExist(err) {
		t.Fatalf("second writeNewFile err = %v, want os.ErrExist", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "first" {
		t.Fatalf("file = %q err=%v, want first", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("leftover temp files in %s: %v (err=%v)", dir, entries, err)
	}
}

func tokenRequest(t *testing.T, h http.Handler, id, secret string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("grant_type=client_credentials"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, secret)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func tokenForm(t *testing.T, h http.Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
