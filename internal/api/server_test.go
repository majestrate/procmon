//go:build linux && (amd64 || arm64 || riscv64)

package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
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
		Container: "web", CgroupID: 7, Pid: 111, Tid: 8, Ppid: 1, Uid: 0, Comm: "nginx", CgroupPath: "/system.slice/nginx.service", SyscallNr: 0, SyscallName: "read", Calls: 9,
	}}, store.FlushMeta{ContainerCount: 1}); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(frozen.Add(-time.Minute), frozen, []store.Sample{{
		Container: "web", CgroupID: 7, Pid: 4242, Tid: 4243, Ppid: 111, Uid: 33, Comm: "nginx", CgroupPath: "/system.slice/nginx.service", SyscallNr: 0, SyscallName: "read", Calls: 4, Errors: 1, TotalNs: 20,
	}}, store.FlushMeta{ContainerCount: 1, Walks: 2}); err != nil {
		t.Fatal(err)
	}
	cid0, cid33 := uint32(0), uint32(33)
	rootName, wwwName := "root", "www-data"
	if err := w.UpsertContainerUsers([]store.ContainerUser{
		{Container: "web", Uid: 0, ContainerUid: &cid0, Username: &rootName},
		{Container: "web", Uid: 33, ContainerUid: &cid33, Username: &wwwName},
	}, frozen); err != nil {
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
	apiSecret, _, err := LoadOrCreateSecret(dir + "/api-secret.key")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(rd, provider, apiSecret)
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
	for _, field := range []string{"pid", "tid", "ppid", "uid"} {
		if _, ok := statProps[field]; !ok {
			t.Fatalf("openapi SyscallStat has no %s", field)
		}
	}
	statsOp := paths["/stats/v1/syscall-stats"].(map[string]any)["get"].(map[string]any)
	wantParams := map[string]string{"pid": "integer", "tid": "integer", "ppid": "integer", "uid": "integer", "limit": "integer"}
	for _, p := range statsOp["parameters"].([]any) {
		pm := p.(map[string]any)
		name, _ := pm["name"].(string)
		if wantType, ok := wantParams[name]; ok {
			gotType, _ := pm["schema"].(map[string]any)["type"].(string)
			if gotType != wantType {
				t.Fatalf("openapi syscall-stats param %s type = %q, want %q", name, gotType, wantType)
			}
			delete(wantParams, name)
		}
	}
	for name := range wantParams {
		t.Fatalf("openapi syscall-stats is missing %s", name)
	}
	statsResps := statsOp["responses"].(map[string]any)
	for _, code := range []string{"200", "400", "401", "500"} {
		if _, ok := statsResps[code]; !ok {
			t.Fatalf("openapi syscall-stats missing response %s", code)
		}
	}
	forksOp := paths["/stats/v1/forks"].(map[string]any)["get"].(map[string]any)
	if forksOp["operationId"] != "listForks" {
		t.Fatalf("forks operation = %#v", forksOp)
	}
	if sec, _ := forksOp["security"].([]any); len(sec) != 1 {
		t.Fatalf("forks security = %#v", forksOp["security"])
	}
	forkProps := comps["schemas"].(map[string]any)["ProcessFork"].(map[string]any)["properties"].(map[string]any)
	for _, field := range []string{"parent_pid", "parent_uid", "parent_comm", "child_pid", "child_uid", "child_comm", "first_seen", "last_seen"} {
		if _, ok := forkProps[field]; !ok {
			t.Fatalf("openapi ProcessFork has no %s", field)
		}
	}
	procsOp := paths["/stats/v1/processes"].(map[string]any)["get"].(map[string]any)
	if procsOp["operationId"] != "listProcesses" {
		t.Fatalf("processes operation = %#v", procsOp)
	}
	if sec, _ := procsOp["security"].([]any); len(sec) != 1 {
		t.Fatalf("processes security = %#v", procsOp["security"])
	}
	procProps := comps["schemas"].(map[string]any)["Process"].(map[string]any)["properties"].(map[string]any)
	for _, field := range []string{"container", "pid", "ppid", "uid", "comm", "threads", "syscalls", "calls", "errors", "total_ns", "first_seen", "last_seen"} {
		if _, ok := procProps[field]; !ok {
			t.Fatalf("openapi Process has no %s", field)
		}
	}
	uidsOp := paths["/stats/v1/uids"].(map[string]any)["get"].(map[string]any)
	if uidsOp["operationId"] != "listUIDs" {
		t.Fatalf("uids operation = %#v", uidsOp)
	}
	if sec, _ := uidsOp["security"].([]any); len(sec) != 1 {
		t.Fatalf("uids security = %#v", uidsOp["security"])
	}
	uidProps := comps["schemas"].(map[string]any)["ContainerUID"].(map[string]any)["properties"].(map[string]any)
	for _, field := range []string{"container", "cgroup_id", "uid", "processes", "calls", "errors", "first_seen", "last_seen"} {
		if _, ok := uidProps[field]; !ok {
			t.Fatalf("openapi ContainerUID has no %s", field)
		}
	}
	syscallOp := paths["/stats/v1/syscalls"].(map[string]any)["get"].(map[string]any)
	if syscallOp["operationId"] != "listSyscalls" {
		t.Fatalf("syscalls operation = %#v", syscallOp)
	}
	if sec, _ := syscallOp["security"].([]any); len(sec) != 1 {
		t.Fatalf("syscalls security = %#v", syscallOp["security"])
	}
	archOp := paths["/stats/v1/arch"].(map[string]any)["get"].(map[string]any)
	if archOp["operationId"] != "getHostArch" {
		t.Fatalf("arch operation = %#v", archOp)
	}
	if sec, _ := archOp["security"].([]any); len(sec) != 1 {
		t.Fatalf("arch security = %#v", archOp["security"])
	}
	hostArch := comps["schemas"].(map[string]any)["HostArch"].(map[string]any)["properties"].(map[string]any)
	if _, ok := hostArch["machine"]; !ok {
		t.Fatal("openapi HostArch has no machine")
	}
	if _, ok := hostArch["goarch"]; !ok {
		t.Fatal("openapi HostArch has no goarch")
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
			Ppid   *uint32 `json:"ppid"`
			Uid    *uint32 `json:"uid"`
			Comm   string  `json:"comm"`
			Calls  uint64  `json:"calls"`
			Errors uint64  `json:"errors"`
		} `json:"syscall_stats"`
	}
	if err := json.Unmarshal(okRec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	row := body.SyscallStats
	if len(row) != 1 || row[0].Calls != 4 || row[0].Errors != 1 || row[0].Comm != "nginx" ||
		row[0].Pid == nil || *row[0].Pid != 4242 || row[0].Tid == nil || *row[0].Tid != 4243 ||
		row[0].Ppid == nil || *row[0].Ppid != 111 || row[0].Uid == nil || *row[0].Uid != 33 {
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

	byPpid := httptest.NewRequest(http.MethodGet, "/stats/v1/syscall-stats?ppid=111&uid=33", nil)
	byPpid.Header.Set("Authorization", "Bearer "+issued.AccessToken)
	byPpidRec := httptest.NewRecorder()
	h.ServeHTTP(byPpidRec, byPpid)
	if byPpidRec.Code != http.StatusOK {
		t.Fatalf("ppid/uid filter status = %d body %s", byPpidRec.Code, byPpidRec.Body.Bytes())
	}
	var ppidBody struct {
		SyscallStats []struct {
			Calls uint64 `json:"calls"`
		} `json:"syscall_stats"`
	}
	if err := json.Unmarshal(byPpidRec.Body.Bytes(), &ppidBody); err != nil {
		t.Fatal(err)
	}
	if len(ppidBody.SyscallStats) != 1 || ppidBody.SyscallStats[0].Calls != 4 {
		t.Fatalf("ppid/uid filter = %+v, want child pid 4242", ppidBody.SyscallStats)
	}

	for _, bad := range []string{
		"/stats/v1/syscall-stats?pid=-1",
		"/stats/v1/syscall-stats?ppid=-1",
		"/stats/v1/syscall-stats?uid=-1",
		"/stats/v1/processes?pid=-1",
		"/stats/v1/processes?tid=-1",
		"/stats/v1/processes?ppid=-1",
		"/stats/v1/processes?uid=-1",
		"/stats/v1/uids?since=bad",
		"/stats/v1/forks?parent_pid=-1",
		"/stats/v1/forks?child_pid=-1",
		"/stats/v1/forks?uid=-1",
	} {
		req := httptest.NewRequest(http.MethodGet, bad, nil)
		req.Header.Set("Authorization", "Bearer "+issued.AccessToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s status = %d, want 400", bad, rec.Code)
		}
	}

	noForks := httptest.NewRecorder()
	h.ServeHTTP(noForks, httptest.NewRequest(http.MethodGet, "/stats/v1/forks", nil))
	if noForks.Code != http.StatusUnauthorized {
		t.Fatalf("forks missing token status = %d", noForks.Code)
	}
	forksReq := httptest.NewRequest(http.MethodGet, "/stats/v1/forks?parent_pid=111&uid=33", nil)
	forksReq.Header.Set("Authorization", "Bearer "+issued.AccessToken)
	forksRec := httptest.NewRecorder()
	h.ServeHTTP(forksRec, forksReq)
	if forksRec.Code != http.StatusOK {
		t.Fatalf("forks status = %d body %s", forksRec.Code, forksRec.Body.Bytes())
	}
	var forksBody struct {
		Forks []struct {
			Container          string  `json:"container"`
			ParentPid          uint32  `json:"parent_pid"`
			ParentUid          *uint32 `json:"parent_uid"`
			ParentContainerUid *uint32 `json:"parent_container_uid"`
			ParentUsername     *string `json:"parent_username"`
			ParentComm         *string `json:"parent_comm"`
			ChildPid           uint32  `json:"child_pid"`
			ChildUid           *uint32 `json:"child_uid"`
			ChildContainerUid  *uint32 `json:"child_container_uid"`
			ChildUsername      *string `json:"child_username"`
			ChildComm          string  `json:"child_comm"`
			ChildCgroupPath    *string `json:"child_cgroup_path"`
			FirstSeen          string  `json:"first_seen"`
			LastSeen           string  `json:"last_seen"`
		} `json:"forks"`
	}
	if err := json.Unmarshal(forksRec.Body.Bytes(), &forksBody); err != nil {
		t.Fatal(err)
	}
	if len(forksBody.Forks) != 1 || forksBody.Forks[0].ParentPid != 111 ||
		forksBody.Forks[0].ParentUid == nil || *forksBody.Forks[0].ParentUid != 0 ||
		forksBody.Forks[0].ParentContainerUid == nil || *forksBody.Forks[0].ParentContainerUid != 0 ||
		forksBody.Forks[0].ParentUsername == nil || *forksBody.Forks[0].ParentUsername != "root" ||
		forksBody.Forks[0].ParentComm == nil || *forksBody.Forks[0].ParentComm != "nginx" ||
		forksBody.Forks[0].ChildPid != 4242 || forksBody.Forks[0].ChildUid == nil || *forksBody.Forks[0].ChildUid != 33 ||
		forksBody.Forks[0].ChildContainerUid == nil || *forksBody.Forks[0].ChildContainerUid != 33 ||
		forksBody.Forks[0].ChildUsername == nil || *forksBody.Forks[0].ChildUsername != "www-data" ||
		forksBody.Forks[0].ChildCgroupPath == nil || *forksBody.Forks[0].ChildCgroupPath != "/system.slice/nginx.service" ||
		forksBody.Forks[0].ChildComm != "nginx" {
		t.Fatalf("forks = %+v", forksBody.Forks)
	}

	noProcs := httptest.NewRecorder()
	h.ServeHTTP(noProcs, httptest.NewRequest(http.MethodGet, "/stats/v1/processes", nil))
	if noProcs.Code != http.StatusUnauthorized {
		t.Fatalf("processes missing token status = %d", noProcs.Code)
	}
	procsReq := httptest.NewRequest(http.MethodGet, "/stats/v1/processes?container=web&ppid=111&uid=33&cgroup_path=/system.slice/nginx.service&since=1h", nil)
	procsReq.Header.Set("Authorization", "Bearer "+issued.AccessToken)
	procsRec := httptest.NewRecorder()
	h.ServeHTTP(procsRec, procsReq)
	if procsRec.Code != http.StatusOK {
		t.Fatalf("processes status = %d body %s", procsRec.Code, procsRec.Body.Bytes())
	}
	var procsBody struct {
		Processes []struct {
			Container    string  `json:"container"`
			Pid          *uint32 `json:"pid"`
			Ppid         *uint32 `json:"ppid"`
			Uid          *uint32 `json:"uid"`
			ContainerUid *uint32 `json:"container_uid"`
			Username     *string `json:"username"`
			Comm         string  `json:"comm"`
			CgroupPath   *string `json:"cgroup_path"`
			Threads      uint64  `json:"threads"`
			Syscalls     uint64  `json:"syscalls"`
			Calls        uint64  `json:"calls"`
			Errors       uint64  `json:"errors"`
			TotalNs      uint64  `json:"total_ns"`
		} `json:"processes"`
	}
	if err := json.Unmarshal(procsRec.Body.Bytes(), &procsBody); err != nil {
		t.Fatal(err)
	}
	if len(procsBody.Processes) != 1 || procsBody.Processes[0].Pid == nil || *procsBody.Processes[0].Pid != 4242 ||
		procsBody.Processes[0].Ppid == nil || *procsBody.Processes[0].Ppid != 111 ||
		procsBody.Processes[0].Uid == nil || *procsBody.Processes[0].Uid != 33 ||
		procsBody.Processes[0].ContainerUid == nil || *procsBody.Processes[0].ContainerUid != 33 ||
		procsBody.Processes[0].Username == nil || *procsBody.Processes[0].Username != "www-data" ||
		procsBody.Processes[0].CgroupPath == nil || *procsBody.Processes[0].CgroupPath != "/system.slice/nginx.service" ||
		procsBody.Processes[0].Threads != 1 || procsBody.Processes[0].Syscalls != 1 || procsBody.Processes[0].Calls != 4 {
		t.Fatalf("processes = %+v", procsBody.Processes)
	}

	noUIDs := httptest.NewRecorder()
	h.ServeHTTP(noUIDs, httptest.NewRequest(http.MethodGet, "/stats/v1/uids", nil))
	if noUIDs.Code != http.StatusUnauthorized {
		t.Fatalf("uids missing token status = %d", noUIDs.Code)
	}
	uidsReq := httptest.NewRequest(http.MethodGet, "/stats/v1/uids?container=web&since=1h", nil)
	uidsReq.Header.Set("Authorization", "Bearer "+issued.AccessToken)
	uidsRec := httptest.NewRecorder()
	h.ServeHTTP(uidsRec, uidsReq)
	if uidsRec.Code != http.StatusOK {
		t.Fatalf("uids status = %d body %s", uidsRec.Code, uidsRec.Body.Bytes())
	}
	var uidsBody struct {
		UIDs []struct {
			Container    string  `json:"container"`
			Uid          uint32  `json:"uid"`
			ContainerUid *uint32 `json:"container_uid"`
			Username     *string `json:"username"`
			Processes    uint64  `json:"processes"`
			Calls        uint64  `json:"calls"`
		} `json:"uids"`
	}
	if err := json.Unmarshal(uidsRec.Body.Bytes(), &uidsBody); err != nil {
		t.Fatal(err)
	}
	if len(uidsBody.UIDs) != 1 || uidsBody.UIDs[0].Container != "web" || uidsBody.UIDs[0].Uid != 33 ||
		uidsBody.UIDs[0].ContainerUid == nil || *uidsBody.UIDs[0].ContainerUid != 33 ||
		uidsBody.UIDs[0].Username == nil || *uidsBody.UIDs[0].Username != "www-data" ||
		uidsBody.UIDs[0].Processes != 1 || uidsBody.UIDs[0].Calls != 4 {
		t.Fatalf("uids = %+v", uidsBody.UIDs)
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
	wantFirst, wantGetpid, gap := hostSyscallChecks()
	if len(table.Syscalls) == 0 || table.Syscalls[0].Nr != 0 || table.Syscalls[0].Name != wantFirst {
		t.Fatalf("syscalls start = %+v", table.Syscalls[:1])
	}
	foundGetpid := false
	for _, e := range table.Syscalls {
		if e.Nr == wantGetpid && e.Name == "getpid" {
			foundGetpid = true
		}
		if e.Nr == gap {
			t.Fatalf("unassigned number %d is in the response", gap)
		}
	}
	if !foundGetpid {
		t.Fatal("getpid missing from syscalls")
	}

	noArch := httptest.NewRecorder()
	h.ServeHTTP(noArch, httptest.NewRequest(http.MethodGet, "/stats/v1/arch", nil))
	if noArch.Code != http.StatusUnauthorized {
		t.Fatalf("arch missing token status = %d", noArch.Code)
	}
	archReq := httptest.NewRequest(http.MethodGet, "/stats/v1/arch", nil)
	archReq.Header.Set("Authorization", "Bearer "+issued.AccessToken)
	archRec := httptest.NewRecorder()
	h.ServeHTTP(archRec, archReq)
	if archRec.Code != http.StatusOK {
		t.Fatalf("arch status = %d body %s", archRec.Code, archRec.Body.Bytes())
	}
	var host struct {
		Machine string `json:"machine"`
		GoArch  string `json:"goarch"`
	}
	if err := json.Unmarshal(archRec.Body.Bytes(), &host); err != nil {
		t.Fatal(err)
	}
	wantMachine := "x86_64"
	switch runtime.GOARCH {
	case "arm64":
		wantMachine = "aarch64"
	case "riscv64":
		wantMachine = "riscv64"
	}
	if host.Machine != wantMachine || host.GoArch != runtime.GOARCH {
		t.Fatalf("arch = %+v, want machine %s goarch %s", host, wantMachine, runtime.GOARCH)
	}
}

// hostSyscallChecks is the ABI of this process: the first assigned name,
// the getpid number, and one number that ABI leaves unassigned.
func hostSyscallChecks() (first string, getpid, gap uint32) {
	switch runtime.GOARCH {
	case "arm64", "riscv64":
		return "io_setup", 172, 295
	default:
		return "read", 39, 337
	}
}

func TestListenUnixOnly(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/api.sock"
	// Create a genuine stale unix socket (closed listener without unlinking).
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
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
	// Regular files must never be unlinked by ListenUnix.
	reg := dir + "/keep.txt"
	if err := os.WriteFile(reg, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenUnix(reg, 0o660); err == nil {
		t.Fatal("ListenUnix succeeded on a regular file")
	}
	if got, err := os.ReadFile(reg); err != nil || string(got) != "keep" {
		t.Fatalf("regular file was modified/deleted: %q err=%v", got, err)
	}
	for _, bad := range []string{"api.sock", ":8080", "127.0.0.1:8080"} {
		if _, err := ListenUnix(bad, 0o660); err == nil {
			t.Fatalf("ListenUnix(%q) succeeded", bad)
		}
	}
	if _, err := ListenUnix(dir+"/other.sock", 0o400); err == nil {
		t.Fatal("mode without owner write succeeded")
	}

	// ListenUnixWithGroup with current user's effective group succeeds.
	grp, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}
	grpSock := filepath.Join(dir, "group.sock")
	gln, err := ListenUnixWithGroup(grpSock, 0o660, grp.Name)
	if err != nil {
		t.Fatalf("ListenUnixWithGroup(%q) failed: %v", grp.Name, err)
	}
	gln.Close()
	os.Remove(grpSock)

	// ListenUnixWithGroup with unknown group fails cleanly.
	if _, err := ListenUnixWithGroup(filepath.Join(dir, "badgroup.sock"), 0o660, "procmon-nonexistent-group"); err == nil {
		t.Fatal("ListenUnixWithGroup accepted unknown group")
	}

	// Blocked parent directory fails MkdirAll.
	if _, err := ListenUnix(filepath.Join(reg, "api.sock"), 0o660); err == nil {
		t.Fatal("ListenUnix under regular file succeeded")
	}
}

func TestServerErrorsFlushesAndQueryBounds(t *testing.T) {
	if _, err := New(nil, nil, nil); err == nil {
		t.Fatal("New(nil, nil, nil) succeeded")
	}

	frozen := time.Unix(1_800_000_000, 0).UTC()
	dir := t.TempDir()
	path := filepath.Join(dir, "metrics.db")
	w, err := store.Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(frozen.Add(-time.Minute), frozen, []store.Sample{{
		Container: "web", CgroupID: 7, Pid: 42, Tid: 42, Ppid: 1, Uid: 33, Comm: "nginx",
		SyscallNr: 0, SyscallName: "read", Calls: 5, Errors: 1, TotalNs: 100,
	}}, store.FlushMeta{ContainerCount: 1, Dropped: 2, Walks: 3}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	rd, err := store.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(rd, nil, nil); err == nil {
		t.Fatal("New(rd, nil, nil) succeeded")
	}

	key, _, err := oauth.LoadOrCreateKey(filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	clients, err := oauth.OpenClients(filepath.Join(dir, "oauth.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer clients.Close()
	_, secret, err := clients.Add("procmon")
	if err != nil {
		t.Fatal(err)
	}
	provider, err := oauth.New(oauth.Config{
		BaseURL:  "https://procmon.example",
		Clients:  clients,
		Key:      key,
		TokenTTL: time.Hour,
		Now:      func() time.Time { return frozen },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(rd, provider, []byte("short")); err == nil {
		t.Fatal("New with short secret succeeded")
	}
	apiSecret, _, err := LoadOrCreateSecret(filepath.Join(dir, "api-secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(rd, provider, apiSecret)
	if err != nil {
		t.Fatal(err)
	}
	srv.WithNow(func() time.Time { return frozen })
	h := srv.Handler()

	// Issue a valid bearer token.
	tReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("grant_type=client_credentials"))
	tReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tReq.SetBasicAuth("procmon", secret)
	tRec := httptest.NewRecorder()
	h.ServeHTTP(tRec, tReq)
	if tRec.Code != http.StatusOK {
		t.Fatalf("token status = %d", tRec.Code)
	}
	var issued struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(tRec.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}

	// Malformed and invalid Authorization headers.
	for _, hdr := range []string{"Basic abc", "Bearer ", "Bearer a b"} {
		req := httptest.NewRequest(http.MethodGet, "/v1/flushes", nil)
		req.Header.Set("Authorization", hdr)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "invalid_request") {
			t.Fatalf("auth %q: status=%d hdr=%q", hdr, rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
	}
	badTokReq := httptest.NewRequest(http.MethodGet, "/v1/flushes", nil)
	badTokReq.Header.Set("Authorization", "Bearer not-a-valid-jwt")
	badTokRec := httptest.NewRecorder()
	h.ServeHTTP(badTokRec, badTokReq)
	if badTokRec.Code != http.StatusUnauthorized || !strings.Contains(badTokRec.Header().Get("WWW-Authenticate"), "invalid_token") {
		t.Fatalf("invalid token: status=%d hdr=%q", badTokRec.Code, badTokRec.Header().Get("WWW-Authenticate"))
	}

	authedGet := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Authorization", "Bearer "+issued.AccessToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Valid /v1/flushes with RFC3339 bounds and explicit limit.
	sinceRFC := frozen.Add(-2 * time.Minute).Format(time.RFC3339)
	untilRFC := frozen.Add(time.Minute).Format(time.RFC3339)
	flRec := authedGet("/v1/flushes?since=" + sinceRFC + "&until=" + untilRFC + "&limit=5")
	if flRec.Code != http.StatusOK {
		t.Fatalf("flushes status = %d body %s", flRec.Code, flRec.Body.Bytes())
	}
	var flBody struct {
		Flushes []struct {
			ContainerCount int    `json:"container_count"`
			RowCount       int    `json:"row_count"`
			Calls          uint64 `json:"calls"`
			Errors         uint64 `json:"errors"`
			Dropped        uint64 `json:"dropped"`
			Walks          uint64 `json:"walks"`
		} `json:"flushes"`
	}
	if err := json.Unmarshal(flRec.Body.Bytes(), &flBody); err != nil {
		t.Fatal(err)
	}
	if len(flBody.Flushes) != 1 || flBody.Flushes[0].ContainerCount != 1 || flBody.Flushes[0].RowCount != 1 ||
		flBody.Flushes[0].Calls != 5 || flBody.Flushes[0].Errors != 1 || flBody.Flushes[0].Dropped != 2 || flBody.Flushes[0].Walks != 3 {
		t.Fatalf("flushes = %+v", flBody.Flushes)
	}

	// Valid /v1/forks with child_pid, comm, container.
	fkRec := authedGet("/v1/forks?container=web&child_pid=42&comm=nginx")
	if fkRec.Code != http.StatusOK {
		t.Fatalf("forks status = %d body %s", fkRec.Code, fkRec.Body.Bytes())
	}

	// Bad query parameters across endpoints.
	for _, bad := range []string{
		"/v1/flushes?since=bad",
		"/v1/flushes?until=bad",
		"/v1/flushes?since=-1h",
		"/v1/flushes?since=1m&until=1h",
		"/v1/flushes?limit=0",
		"/v1/flushes?limit=10001",
		"/v1/flushes?limit=abc",
		"/v1/syscall-stats?tid=-1",
		"/v1/forks?since=bad",
	} {
		rec := authedGet(bad)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s status = %d, want 400", bad, rec.Code)
		}
	}

	// Closed reader triggers 500 server_error on all query endpoints.
	if err := rd.Close(); err != nil {
		t.Fatal(err)
	}
	for _, ep := range []string{
		"/v1/syscall-stats",
		"/v1/processes",
		"/v1/uids",
		"/v1/forks",
		"/v1/flushes",
	} {
		rec := authedGet(ep)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("%s after db close status = %d, want 500", ep, rec.Code)
		}
	}

	// writeJSON handles marshal errors cleanly.
	jRec := httptest.NewRecorder()
	writeJSON(jRec, http.StatusOK, make(chan int))
	if jRec.Code != http.StatusInternalServerError {
		t.Fatalf("writeJSON error status = %d", jRec.Code)
	}
}

func TestEncryptedPaginationCursors(t *testing.T) {
	frozen := time.Unix(1_800_000_000, 0).UTC()
	dir := t.TempDir()
	path := filepath.Join(dir, "metrics.db")
	w, err := store.Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Write 3 flush windows with 3 distinct processes/uids/forks/syscalls.
	for i := 0; i < 3; i++ {
		end := frozen.Add(-time.Duration(2-i) * time.Minute)
		pid := uint32(100 + i)
		uid := uint32(1000 + i)
		comm := "worker" + strconv.Itoa(i)
		if err := w.Write(end.Add(-30*time.Second), end, []store.Sample{{
			Container:   "web",
			CgroupID:    7,
			Pid:         pid,
			Tid:         pid,
			Ppid:        1,
			Uid:         uid,
			Comm:        comm,
			SyscallNr:   uint32(i),
			SyscallName: "sys" + strconv.Itoa(i),
			Calls:       uint64(30 - i*5),
		}}, store.FlushMeta{ContainerCount: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	rd, err := store.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()

	key, _, err := oauth.LoadOrCreateKey(filepath.Join(dir, "oauth-signing.pem"))
	if err != nil {
		t.Fatal(err)
	}
	apiSecret, _, err := LoadOrCreateSecret(filepath.Join(dir, "api-secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	clients, err := oauth.OpenClients(filepath.Join(dir, "oauth.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer clients.Close()
	_, clientSecret, err := clients.Add("procmon")
	if err != nil {
		t.Fatal(err)
	}
	provider, err := oauth.New(oauth.Config{
		BaseURL:  "https://procmon.example",
		Clients:  clients,
		Key:      key,
		TokenTTL: time.Hour,
		Now:      func() time.Time { return frozen },
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(rd, provider, apiSecret)
	if err != nil {
		t.Fatal(err)
	}
	srv.WithNow(func() time.Time { return frozen })
	h := srv.Handler()

	// Get bearer token.
	tReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("grant_type=client_credentials"))
	tReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tReq.SetBasicAuth("procmon", clientSecret)
	tRec := httptest.NewRecorder()
	h.ServeHTTP(tRec, tReq)
	if tRec.Code != http.StatusOK {
		t.Fatalf("token status = %d", tRec.Code)
	}
	var issued struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(tRec.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	authedGet := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Authorization", "Bearer "+issued.AccessToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Paginate across all 5 list endpoints with limit=2 (expecting 2 items + next_cursor, then 1 item + no next_cursor).
	endpoints := []struct {
		path  string
		field string
	}{
		{"/v1/syscall-stats", "syscall_stats"},
		{"/v1/processes", "processes"},
		{"/v1/uids", "uids"},
		{"/v1/forks", "forks"},
		{"/v1/flushes", "flushes"},
	}
	var statsCursor string
	for _, ep := range endpoints {
		// Page 1: limit=2
		rec1 := authedGet(ep.path + "?limit=2")
		if rec1.Code != http.StatusOK {
			t.Fatalf("%s page 1 status = %d body=%s", ep.path, rec1.Code, rec1.Body.String())
		}
		var page1 map[string]any
		if err := json.Unmarshal(rec1.Body.Bytes(), &page1); err != nil {
			t.Fatal(err)
		}
		items1 := page1[ep.field].([]any)
		if len(items1) != 2 {
			t.Fatalf("%s page 1 len = %d, want 2", ep.path, len(items1))
		}
		nextCursor, ok := page1["next_cursor"].(string)
		if !ok || nextCursor == "" {
			t.Fatalf("%s page 1 missing next_cursor", ep.path)
		}
		if ep.path == "/v1/syscall-stats" {
			statsCursor = nextCursor
		}

		// Page 2 without repeating limit: inherits page_size from encrypted cursor.
		rec2 := authedGet(ep.path + "?cursor=" + nextCursor)
		if rec2.Code != http.StatusOK {
			t.Fatalf("%s page 2 status = %d body=%s", ep.path, rec2.Code, rec2.Body.String())
		}
		var page2 map[string]any
		if err := json.Unmarshal(rec2.Body.Bytes(), &page2); err != nil {
			t.Fatal(err)
		}
		items2 := page2[ep.field].([]any)
		if len(items2) != 1 {
			t.Fatalf("%s page 2 len = %d, want 1", ep.path, len(items2))
		}
		if _, hasNext := page2["next_cursor"]; hasNext {
			t.Fatalf("%s final page unexpectedly has next_cursor", ep.path)
		}

		// Page 2 with matching explicit limit=2 also succeeds.
		rec2Match := authedGet(ep.path + "?limit=2&cursor=" + nextCursor)
		if rec2Match.Code != http.StatusOK {
			t.Fatalf("%s page 2 matching limit status = %d", ep.path, rec2Match.Code)
		}

		// Page 2 with mismatched limit=1 is rejected.
		rec2Mismatch := authedGet(ep.path + "?limit=1&cursor=" + nextCursor)
		if rec2Mismatch.Code != http.StatusBadRequest {
			t.Fatalf("%s page 2 mismatched limit status = %d, want 400", ep.path, rec2Mismatch.Code)
		}
	}

	// Cross-endpoint cursor replay is rejected.
	if rec := authedGet("/v1/processes?cursor=" + statsCursor); rec.Code != http.StatusBadRequest {
		t.Fatalf("cross-endpoint cursor status = %d, want 400", rec.Code)
	}
	// Cross-filter cursor replay is rejected (container=web cursor used for container=db).
	filteredP1 := authedGet("/v1/syscall-stats?container=web&since=10m&limit=2")
	if filteredP1.Code != http.StatusOK {
		t.Fatalf("filtered page 1 status = %d body=%s", filteredP1.Code, filteredP1.Body.String())
	}
	var fp1 struct {
		NextCursor string `json:"next_cursor"`
	}
	if err := json.Unmarshal(filteredP1.Body.Bytes(), &fp1); err != nil || fp1.NextCursor == "" {
		t.Fatalf("filtered page 1 cursor = %q, err = %v", fp1.NextCursor, err)
	}
	if rec := authedGet("/v1/syscall-stats?container=db&since=10m&cursor=" + fp1.NextCursor); rec.Code != http.StatusBadRequest {
		t.Fatalf("cross-filter cursor status = %d, want 400", rec.Code)
	}
	// Advancing clock between pages with relative duration since=10m keeps page 1's frozen window.
	srv.WithNow(func() time.Time { return frozen.Add(30 * time.Minute) })
	filteredP2 := authedGet("/v1/syscall-stats?container=web&since=10m&cursor=" + fp1.NextCursor)
	if filteredP2.Code != http.StatusOK {
		t.Fatalf("filtered page 2 after clock advance status = %d body=%s", filteredP2.Code, filteredP2.Body.String())
	}
	var fp2 struct {
		SyscallStats []any `json:"syscall_stats"`
	}
	if err := json.Unmarshal(filteredP2.Body.Bytes(), &fp2); err != nil || len(fp2.SyscallStats) != 1 {
		t.Fatalf("filtered page 2 after clock advance = %+v, want 1 row from frozen window", fp2.SyscallStats)
	}
	srv.WithNow(func() time.Time { return frozen })

	// Raw offset cursor is rejected.
	if rec := authedGet("/v1/syscall-stats?cursor=2"); rec.Code != http.StatusBadRequest {
		t.Fatalf("raw cursor status = %d, want 400", rec.Code)
	}

	// OpenAPI exposes cursor query param and next_cursor response property on all 5 endpoints.
	specRec := httptest.NewRecorder()
	h.ServeHTTP(specRec, httptest.NewRequest(http.MethodGet, "/openapi.json", nil))
	var doc map[string]any
	if err := json.Unmarshal(specRec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	paths := doc["paths"].(map[string]any)
	for _, ep := range endpoints {
		op := paths[ep.path].(map[string]any)["get"].(map[string]any)
		foundParam := false
		for _, p := range op["parameters"].([]any) {
			if p.(map[string]any)["name"] == "cursor" {
				foundParam = true
			}
		}
		if !foundParam {
			t.Fatalf("openapi %s missing cursor parameter", ep.path)
		}
		props := op["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)["properties"].(map[string]any)
		if _, ok := props["next_cursor"]; !ok {
			t.Fatalf("openapi %s missing next_cursor property", ep.path)
		}
	}
}
