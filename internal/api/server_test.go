//go:build linux && amd64

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/majestrate/procmon/internal/oauth"
	"github.com/majestrate/procmon/internal/store"
)

func TestAPIIssuesItsOwnTokens(t *testing.T) {
	frozen := time.Unix(1_800_000_000, 0).UTC()
	dir := t.TempDir()
	path := dir + "/metrics.db"
	w, err := store.Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	oldEnd := frozen.Add(-48 * time.Hour)
	if err := w.Write(oldEnd.Add(-time.Minute), oldEnd, []store.Sample{{
		Container: "web", CgroupID: 7, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 9,
	}}, store.FlushMeta{ContainerCount: 1}); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(frozen.Add(-time.Minute), frozen, []store.Sample{{
		Container: "web", CgroupID: 7, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 4, Errors: 1, TotalNs: 20,
	}}, store.FlushMeta{ContainerCount: 1, Walks: 2}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	rd, err := store.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()

	key, _, err := oauth.LoadOrCreateKey(dir + "/oauth-signing.pem")
	if err != nil {
		t.Fatal(err)
	}
	clients, err := oauth.OpenClients(dir + "/oauth.db")
	if err != nil {
		t.Fatal(err)
	}
	defer clients.Close()
	_, secret, err := clients.Add("procmon")
	if err != nil {
		t.Fatal(err)
	}
	provider, err := oauth.New(oauth.Config{
		BaseURL:  "https://procmon.example/stats",
		Clients:  clients,
		Key:      key,
		TokenTTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(rd, provider)
	if err != nil {
		t.Fatal(err)
	}
	srv.WithNow(func() time.Time { return frozen })
	h := srv.Handler()

	spec := httptest.NewRecorder()
	h.ServeHTTP(spec, httptest.NewRequest(http.MethodGet, "/stats/openapi.json", nil))
	if spec.Code != http.StatusOK {
		t.Fatalf("openapi status = %d", spec.Code)
	}
	var doc map[string]any
	if err := json.Unmarshal(spec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	comps := doc["components"].(map[string]any)
	schemes := comps["securitySchemes"].(map[string]any)
	flow := schemes["oauth2"].(map[string]any)["flows"].(map[string]any)["clientCredentials"].(map[string]any)
	if flow["tokenUrl"] != "https://procmon.example/stats/oauth/token" {
		t.Fatalf("tokenUrl = %#v", flow["tokenUrl"])
	}
	paths := doc["paths"].(map[string]any)
	if _, ok := paths["/stats/v1/syscall-stats"]; !ok {
		t.Fatalf("openapi paths = %v", paths)
	}
	servers := doc["servers"].([]any)
	if servers[0].(map[string]any)["url"] != "https://procmon.example" {
		t.Fatalf("servers = %#v", servers)
	}

	meta := httptest.NewRecorder()
	h.ServeHTTP(meta, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server/stats", nil))
	if meta.Code != http.StatusOK {
		t.Fatalf("metadata status = %d body %s", meta.Code, meta.Body.Bytes())
	}

	noAuth := httptest.NewRecorder()
	h.ServeHTTP(noAuth, httptest.NewRequest(http.MethodGet, "/stats/v1/syscall-stats", nil))
	if noAuth.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d", noAuth.Code)
	}

	tokenReq := httptest.NewRequest(http.MethodPost, "/stats/oauth/token", strings.NewReader("grant_type=client_credentials"))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenReq.SetBasicAuth("procmon", secret)
	tokenRec := httptest.NewRecorder()
	h.ServeHTTP(tokenRec, tokenReq)
	if tokenRec.Code != http.StatusOK {
		t.Fatalf("token status = %d body %s", tokenRec.Code, tokenRec.Body.Bytes())
	}
	var issued struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(tokenRec.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}

	okReq := httptest.NewRequest(http.MethodGet, "/stats/v1/syscall-stats?since=1h&container=web", nil)
	okReq.Header.Set("Authorization", "Bearer "+issued.AccessToken)
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("stats status = %d body %s", okRec.Code, okRec.Body.Bytes())
	}
	var body struct {
		SyscallStats []struct {
			Calls  uint64 `json:"calls"`
			Errors uint64 `json:"errors"`
		} `json:"syscall_stats"`
	}
	if err := json.Unmarshal(okRec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.SyscallStats) != 1 || body.SyscallStats[0].Calls != 4 || body.SyscallStats[0].Errors != 1 {
		t.Fatalf("stats = %+v, want the window inside the last hour", body.SyscallStats)
	}
}

func TestListenUnixOnly(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/api.sock"
	if err := os.WriteFile(path, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := ListenUnix(path, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	defer os.Remove(path)
	if ln.Addr().Network() != "unix" {
		t.Fatalf("network = %s", ln.Addr().Network())
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o660 {
		t.Fatalf("mode = %o", fi.Mode().Perm())
	}
	if _, err := ListenUnix(path, 0o660); err == nil {
		t.Fatal("second listen succeeded while the socket is in use")
	}
	for _, bad := range []string{"api.sock", ":8080", "127.0.0.1:8080"} {
		if _, err := ListenUnix(bad, 0o660); err == nil {
			t.Fatalf("ListenUnix(%q) succeeded", bad)
		}
	}
	if _, err := ListenUnix(dir+"/other.sock", 0o400); err == nil {
		t.Fatal("mode without owner write succeeded")
	}
}
