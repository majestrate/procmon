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
	"github.com/majestrate/procmon/internal/version"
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
		Container: "web", CgroupID: 7, Pid: 111, Tid: 8, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 9,
	}}, store.FlushMeta{ContainerCount: 1}); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(frozen.Add(-time.Minute), frozen, []store.Sample{{
		Container: "web", CgroupID: 7, Pid: 4242, Tid: 4243, Comm: "nginx", SyscallNr: 0, SyscallName: "read", Calls: 4, Errors: 1, TotalNs: 20,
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
	if doc["info"].(map[string]any)["version"] != version.Version {
		t.Fatalf("openapi version = %#v, want %s", doc["info"], version.Version)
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
	statProps := comps["schemas"].(map[string]any)["SyscallStat"].(map[string]any)["properties"].(map[string]any)
	if _, ok := statProps["pid"]; !ok {
		t.Fatal("openapi SyscallStat has no pid")
	}
	if _, ok := statProps["tid"]; !ok {
		t.Fatal("openapi SyscallStat has no tid")
	}
	statsOp := paths["/stats/v1/syscall-stats"].(map[string]any)["get"].(map[string]any)
	foundPidParam, foundTidParam := false, false
	for _, p := range statsOp["parameters"].([]any) {
		switch p.(map[string]any)["name"] {
		case "pid":
			foundPidParam = true
		case "tid":
			foundTidParam = true
		}
	}
	if !foundPidParam || !foundTidParam {
		t.Fatal("openapi syscall-stats is missing pid or tid")
	}
	syscallOp := paths["/stats/v1/syscalls"].(map[string]any)["get"].(map[string]any)
	if syscallOp["operationId"] != "listSyscalls" {
		t.Fatalf("syscalls operation = %#v", syscallOp)
	}
	if sec, _ := syscallOp["security"].([]any); len(sec) != 1 {
		t.Fatalf("syscalls security = %#v", syscallOp["security"])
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
			Pid    *uint32 `json:"pid"`
			Tid    *uint32 `json:"tid"`
			Comm   string  `json:"comm"`
			Calls  uint64  `json:"calls"`
			Errors uint64  `json:"errors"`
		} `json:"syscall_stats"`
	}
	if err := json.Unmarshal(okRec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	row := body.SyscallStats
	if len(row) != 1 || row[0].Calls != 4 || row[0].Errors != 1 || row[0].Comm != "nginx" || row[0].Pid == nil || *row[0].Pid != 4242 || row[0].Tid == nil || *row[0].Tid != 4243 {
		t.Fatalf("stats = %+v, want the window inside the last hour", row)
	}

	oldReq := httptest.NewRequest(http.MethodGet, "/stats/v1/syscall-stats?pid=111&comm=nginx", nil)
	oldReq.Header.Set("Authorization", "Bearer "+issued.AccessToken)
	oldRec := httptest.NewRecorder()
	h.ServeHTTP(oldRec, oldReq)
	if oldRec.Code != http.StatusOK {
		t.Fatalf("pid filter status = %d body %s", oldRec.Code, oldRec.Body.Bytes())
	}
	var oldBody struct {
		SyscallStats []struct {
			Calls uint64 `json:"calls"`
		} `json:"syscall_stats"`
	}
	if err := json.Unmarshal(oldRec.Body.Bytes(), &oldBody); err != nil {
		t.Fatal(err)
	}
	if len(oldBody.SyscallStats) != 1 || oldBody.SyscallStats[0].Calls != 9 {
		t.Fatalf("pid filter = %+v, want the older nginx process", oldBody.SyscallStats)
	}

	byTid := httptest.NewRequest(http.MethodGet, "/stats/v1/syscall-stats?tid=8", nil)
	byTid.Header.Set("Authorization", "Bearer "+issued.AccessToken)
	byTidRec := httptest.NewRecorder()
	h.ServeHTTP(byTidRec, byTid)
	if byTidRec.Code != http.StatusOK {
		t.Fatalf("tid filter status = %d body %s", byTidRec.Code, byTidRec.Body.Bytes())
	}
	var tidBody struct {
		SyscallStats []struct {
			Calls uint64 `json:"calls"`
		} `json:"syscall_stats"`
	}
	if err := json.Unmarshal(byTidRec.Body.Bytes(), &tidBody); err != nil {
		t.Fatal(err)
	}
	if len(tidBody.SyscallStats) != 1 || tidBody.SyscallStats[0].Calls != 9 {
		t.Fatalf("tid filter = %+v, want the older thread", tidBody.SyscallStats)
	}

	badPid := httptest.NewRequest(http.MethodGet, "/stats/v1/syscall-stats?pid=-1", nil)
	badPid.Header.Set("Authorization", "Bearer "+issued.AccessToken)
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badPid)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("pid -1 status = %d", badRec.Code)
	}

	noTable := httptest.NewRecorder()
	h.ServeHTTP(noTable, httptest.NewRequest(http.MethodGet, "/stats/v1/syscalls", nil))
	if noTable.Code != http.StatusUnauthorized {
		t.Fatalf("syscalls missing token status = %d", noTable.Code)
	}
	tableReq := httptest.NewRequest(http.MethodGet, "/stats/v1/syscalls", nil)
	tableReq.Header.Set("Authorization", "Bearer "+issued.AccessToken)
	tableRec := httptest.NewRecorder()
	h.ServeHTTP(tableRec, tableReq)
	if tableRec.Code != http.StatusOK {
		t.Fatalf("syscalls status = %d body %s", tableRec.Code, tableRec.Body.Bytes())
	}
	var table struct {
		Syscalls []struct {
			Nr   uint32 `json:"syscall_nr"`
			Name string `json:"syscall_name"`
		} `json:"syscalls"`
	}
	if err := json.Unmarshal(tableRec.Body.Bytes(), &table); err != nil {
		t.Fatal(err)
	}
	if len(table.Syscalls) == 0 || table.Syscalls[0].Nr != 0 || table.Syscalls[0].Name != "read" {
		t.Fatalf("syscalls start = %+v", table.Syscalls[:1])
	}
	foundGetpid := false
	for _, e := range table.Syscalls {
		if e.Nr == 39 && e.Name == "getpid" {
			foundGetpid = true
		}
		if e.Nr == 337 {
			t.Fatal("unassigned number 337 is in the response")
		}
	}
	if !foundGetpid {
		t.Fatal("getpid missing from syscalls")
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
