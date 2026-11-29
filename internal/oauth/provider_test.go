//go:build linux && (amd64 || arm64)

package oauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
