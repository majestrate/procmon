//go:build linux && (amd64 || arm64 || riscv64)

package oauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func TestClientCredentialsAndExpiry(t *testing.T) {
	dir := t.TempDir()
	key, created, err := LoadOrCreateKey(dir + "/oauth-signing.pem")
	if err != nil || !created {
		t.Fatalf("create key: created=%v err=%v", created, err)
	}
	if err := os.Chmod(dir+"/oauth-signing.pem", 0o644); err != nil {
		t.Fatal(err)
	}
	again, created, err := LoadOrCreateKey(dir + "/oauth-signing.pem")
	if err != nil || created || again.N.Cmp(key.N) != 0 {
		t.Fatalf("reload key: created=%v err=%v", created, err)
	}
	if fi, err := os.Stat(dir + "/oauth-signing.pem"); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("reloaded permissive key mode = %v, err = %v", fi.Mode().Perm(), err)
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

func TestProviderConfigValidationAndAccessors(t *testing.T) {
	dir := t.TempDir()
	key, _, err := LoadOrCreateKey(filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	clients, err := OpenClients(filepath.Join(dir, "oauth.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer clients.Close()

	smallKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}

	badConfigs := []Config{
		{BaseURL: "http://example.com", Clients: clients, Key: key, TokenTTL: time.Hour},
		{BaseURL: "https://example.com", Clients: nil, Key: key, TokenTTL: time.Hour},
		{BaseURL: "https://example.com", Clients: clients, Key: nil, TokenTTL: time.Hour},
		{BaseURL: "https://example.com", Clients: clients, Key: smallKey, TokenTTL: time.Hour},
		{BaseURL: "https://example.com", Clients: clients, Key: key, TokenTTL: 500 * time.Millisecond},
		{BaseURL: "https://example.com", Clients: clients, Key: key, TokenTTL: 25 * time.Hour},
	}
	for i, cfg := range badConfigs {
		if _, err := New(cfg); err == nil {
			t.Fatalf("case %d: New unexpectedly succeeded", i)
		}
	}

	if _, err := cleanPrefix("no-slash"); err == nil {
		t.Fatal("cleanPrefix accepted missing leading slash")
	}
	for _, bad := range []string{"https://example.com/a//b", "https://example.com/./a", "https://example.com/../a"} {
		if _, err := ParseBaseURL(bad); err == nil {
			t.Fatalf("ParseBaseURL(%q) unexpectedly succeeded", bad)
		}
	}

	p, err := New(Config{
		BaseURL:  "https://procmon.example/api/",
		Clients:  clients,
		Key:      key,
		TokenTTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.Origin() != "https://procmon.example" {
		t.Fatalf("Origin = %q", p.Origin())
	}
	if p.MetadataPath() != "/.well-known/oauth-authorization-server/api" {
		t.Fatalf("MetadataPath = %q", p.MetadataPath())
	}

	mux := http.NewServeMux()
	p.Register(mux)
	jwksRec := httptest.NewRecorder()
	mux.ServeHTTP(jwksRec, httptest.NewRequest(http.MethodGet, "/api/oauth/jwks", nil))
	if jwksRec.Code != http.StatusOK {
		t.Fatalf("jwks status = %d body %s", jwksRec.Code, jwksRec.Body.Bytes())
	}
	var jwks jose.JSONWebKeySet
	if err := json.Unmarshal(jwksRec.Body.Bytes(), &jwks); err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) != 1 || jwks.Keys[0].KeyID != p.kid || jwks.Keys[0].Algorithm != string(jose.RS256) || jwks.Keys[0].Use != "sig" {
		t.Fatalf("jwks = %+v", jwks.Keys)
	}
}

func TestVerifyRejectsInvalidTokensAndAudienceJSON(t *testing.T) {
	stubArgon2(t)
	dir := t.TempDir()
	key, _, err := LoadOrCreateKey(filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		t.Fatal(err)
	}
	clients, err := OpenClients(filepath.Join(dir, "oauth.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer clients.Close()
	if _, _, err := clients.Add("procmon"); err != nil {
		t.Fatal(err)
	}
	frozen := time.Unix(1_800_000_000, 0).UTC()
	p, err := New(Config{
		BaseURL:  "https://procmon.example",
		Clients:  clients,
		Key:      key,
		TokenTTL: time.Hour,
		Now:      func() time.Time { return frozen },
	})
	if err != nil {
		t.Fatal(err)
	}

	sign := func(k *rsa.PrivateKey, kid string, payload []byte) string {
		t.Helper()
		opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid)
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k}, opts)
		if err != nil {
			t.Fatal(err)
		}
		obj, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := obj.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	// Malformed token.
	if err := p.Verify("not-a-jwt"); err == nil {
		t.Fatal("malformed token accepted")
	}
	// Wrong kid.
	if err := p.Verify(sign(key, "wrong-kid", []byte(`{}`))); err == nil {
		t.Fatal("wrong kid accepted")
	}
	// Right kid, wrong signing key.
	if err := p.Verify(sign(otherKey, p.kid, []byte(`{}`))); err == nil {
		t.Fatal("bad signature accepted")
	}
	// Invalid JSON payload.
	if err := p.Verify(sign(key, p.kid, []byte(`not-json`))); err == nil {
		t.Fatal("invalid json claims accepted")
	}
	// Wrong audience (multi-element array exercises audience.MarshalJSON/UnmarshalJSON).
	wrongAud, err := json.Marshal(claims{
		Iss: p.issuer, Sub: "procmon", Aud: audience{"https://other.example", "https://third.example"},
		Iat: frozen.Unix(), Nbf: frozen.Unix(), Exp: frozen.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(sign(key, p.kid, wrongAud)); err == nil {
		t.Fatal("wrong audience accepted")
	}
	// Valid multi-element audience array succeeds.
	multiAud, err := json.Marshal(claims{
		Iss: p.issuer, Sub: "procmon", Aud: audience{"https://other.example", p.issuer},
		Iat: frozen.Unix(), Nbf: frozen.Unix(), Exp: frozen.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(sign(key, p.kid, multiAud)); err != nil {
		t.Fatalf("multi-element audience rejected: %v", err)
	}
	// Future nbf rejected.
	futureNbf, err := json.Marshal(claims{
		Iss: p.issuer, Sub: "procmon", Aud: audience{p.issuer},
		Iat: frozen.Unix(), Nbf: frozen.Add(time.Minute).Unix(), Exp: frozen.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(sign(key, p.kid, futureNbf)); err == nil {
		t.Fatal("future nbf accepted")
	}
	// Invalid audience JSON type rejected.
	var a audience
	if err := json.Unmarshal([]byte(`123`), &a); err == nil {
		t.Fatal("audience accepted integer JSON")
	}
}

func TestTokenEndpointAuthErrorsAndWriteJSON(t *testing.T) {
	stubArgon2(t)
	dir := t.TempDir()
	key, _, err := LoadOrCreateKey(filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	clients, err := OpenClients(filepath.Join(dir, "oauth.db"))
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

	send := func(authHeader, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	if rec := send("Bearer tok", "grant_type=client_credentials"); rec.Code != http.StatusBadRequest {
		t.Fatalf("non-Basic auth status = %d", rec.Code)
	}
	if rec := send("Basic !!!", "grant_type=client_credentials"); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed Basic auth status = %d", rec.Code)
	}
	// Bad percent-encoding in Basic id and secret.
	reqBadID := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("grant_type=client_credentials"))
	reqBadID.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBadID.SetBasicAuth("%zz", "ok")
	recBadID := httptest.NewRecorder()
	mux.ServeHTTP(recBadID, reqBadID)
	if recBadID.Code != http.StatusBadRequest {
		t.Fatalf("bad Basic id escape status = %d", recBadID.Code)
	}

	reqBadSec := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("grant_type=client_credentials"))
	reqBadSec.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBadSec.SetBasicAuth("ok", "%zz")
	recBadSec := httptest.NewRecorder()
	mux.ServeHTTP(recBadSec, reqBadSec)
	if recBadSec.Code != http.StatusBadRequest {
		t.Fatalf("bad Basic secret escape status = %d", recBadSec.Code)
	}

	// Both Basic and form credentials.
	reqBoth := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("grant_type=client_credentials&client_id=a&client_secret=b"))
	reqBoth.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBoth.SetBasicAuth("a", "b")
	recBoth := httptest.NewRecorder()
	mux.ServeHTTP(recBoth, reqBoth)
	if recBoth.Code != http.StatusBadRequest {
		t.Fatalf("both auth methods status = %d", recBoth.Code)
	}

	// Closed clients DB triggers 500 server_error.
	if err := clients.Close(); err != nil {
		t.Fatal(err)
	}
	if rec := tokenRequest(t, mux, "procmon", "secret"); rec.Code != http.StatusInternalServerError {
		t.Fatalf("closed db status = %d", rec.Code)
	}

	// writeJSON handles marshal error cleanly.
	rec := httptest.NewRecorder()
	writeJSON(rec, http.StatusOK, make(chan int))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("unmarshalable writeJSON status = %d", rec.Code)
	}
}

func TestLoadOrCreateKeyFormatsAndErrors(t *testing.T) {
	dir := t.TempDir()

	// Directory path fails to read.
	if _, _, err := LoadOrCreateKey(dir); err == nil {
		t.Fatal("LoadOrCreateKey on directory succeeded")
	}

	// Blocked parent directory fails MkdirAll.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateKey(filepath.Join(blocker, "key.pem")); err == nil {
		t.Fatal("LoadOrCreateKey under file succeeded")
	}

	// Valid PKCS#1 2048-bit RSA key loads cleanly.
	rsaKey, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1Path := filepath.Join(dir, "pkcs1.pem")
	pkcs1PEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})
	if err := os.WriteFile(pkcs1Path, pkcs1PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, created, err := LoadOrCreateKey(pkcs1Path)
	if err != nil || created || loaded.N.Cmp(rsaKey.N) != 0 {
		t.Fatalf("PKCS#1 load = created:%v err:%v", created, err)
	}

	// Reject malformed PEM, short PKCS#1, corrupt PKCS#1, non-RSA PKCS#8, short PKCS#8, corrupt PKCS#8, unknown PEM type.
	smallRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	smallPKCS8, err := x509.MarshalPKCS8PrivateKey(smallRSA)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPKCS8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}

	badPEMs := [][]byte{
		[]byte("not pem data"),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(smallRSA)}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte("corrupt")}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: smallPKCS8}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecPKCS8}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("corrupt")}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("cert")}),
	}
	for i, body := range badPEMs {
		p := filepath.Join(dir, "bad.pem")
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadOrCreateKey(p); err == nil {
			t.Fatalf("bad PEM case %d unexpectedly loaded", i)
		}
	}
}
