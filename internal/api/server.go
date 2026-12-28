//go:build linux && (amd64 || arm64 || riscv64)

// Package api serves procmon SQLite stats over HTTP on a unix socket.
// TLS is left to the proxy in front of that socket. This process is the
// OAuth 2.0 authorization server for its own data routes.
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/majestrate/procmon/internal/arch"
	"github.com/majestrate/procmon/internal/oauth"
	"github.com/majestrate/procmon/internal/store"
	"github.com/majestrate/procmon/internal/syscalls"
)

const (
	defaultLimit = 1000
	maxLimit     = 10000
	realm        = "procmon"
)

// Server is the HTTP API.
type Server struct {
	reader  *store.Reader
	oauth   *oauth.Provider
	cursors *cursorCodec
	now     func() time.Time
}

// New builds a server that issues and checks its own OAuth access tokens and
// encrypts pagination cursors with secret using XChaCha20-Poly1305.
func New(reader *store.Reader, provider *oauth.Provider, secret []byte) (*Server, error) {
	if reader == nil {
		return nil, fmt.Errorf("reader is nil")
	}
	if provider == nil {
		return nil, fmt.Errorf("oauth provider is nil")
	}
	cursors, err := newCursorCodec(secret)
	if err != nil {
		return nil, err
	}
	return &Server{
		reader:  reader,
		oauth:   provider,
		cursors: cursors,
		now:     time.Now,
	}, nil
}

// Handler routes the API. Discovery, the token endpoint, and OpenAPI are not bearer-gated.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.oauth.Register(mux)
	mux.HandleFunc("GET "+s.oauth.Path("/openapi.json"), s.serveOpenAPI)
	mux.Handle("GET "+s.oauth.Path("/v1/syscall-stats"), s.authed(http.HandlerFunc(s.serveStats)))
	mux.Handle("GET "+s.oauth.Path("/v1/processes"), s.authed(http.HandlerFunc(s.serveProcesses)))
	mux.Handle("GET "+s.oauth.Path("/v1/uids"), s.authed(http.HandlerFunc(s.serveUIDs)))
	mux.Handle("GET "+s.oauth.Path("/v1/forks"), s.authed(http.HandlerFunc(s.serveForks)))
	mux.Handle("GET "+s.oauth.Path("/v1/flushes"), s.authed(http.HandlerFunc(s.serveFlushes)))
	mux.Handle("GET "+s.oauth.Path("/v1/syscalls"), s.authed(http.HandlerFunc(s.serveSyscalls)))
	mux.Handle("GET "+s.oauth.Path("/v1/arch"), s.authed(http.HandlerFunc(s.serveArch)))
	return mux
}

func (s *Server) authed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := bearerToken(r)
		if err != nil {
			writeOAuthError(w, http.StatusUnauthorized, "invalid_request", "bearer token required")
			return
		}
		if err := s.oauth.Verify(raw); err != nil {
			slog.Debug("oauth token rejected", "err", err)
			writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "bearer token rejected")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func bearerToken(r *http.Request) (string, error) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", errors.New("missing")
	}
	scheme, token, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.Contains(token, " ") {
		return "", errors.New("malformed")
	}
	return token, nil
}

func (s *Server) serveStats(w http.ResponseWriter, r *http.Request) {
	const endpoint = "/v1/syscall-stats"
	f, err := s.filter(r, endpoint, statsFilterKeys, true)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	stats, err := s.reader.SyscallStats(r.Context(), store.StatsFilter{
		Container:   f.container,
		Pid:         f.pid,
		Tid:         f.tid,
		Ppid:        f.ppid,
		Uid:         f.uid,
		Comm:        f.comm,
		CgroupPath:  f.cgroupPath,
		SyscallName: f.syscall,
		Since:       f.since,
		Until:       f.until,
		Limit:       f.limit + 1,
		Offset:      f.offset,
	})
	if err != nil {
		slog.Error("syscall stats query", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "query failed")
		return
	}
	var nextCursor string
	if len(stats) > f.limit {
		stats = stats[:f.limit]
		nextCursor, err = s.cursors.encode(endpoint, f.filterKey, cursorState{
			offset:   f.offset + f.limit,
			pageSize: f.limit,
			since:    f.since,
			until:    f.until,
		})
		if err != nil {
			slog.Error("syscall stats cursor", "err", err)
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "query failed")
			return
		}
	}
	out := make([]statJSON, 0, len(stats))
	for _, st := range stats {
		out = append(out, statJSON{
			Container:    st.Container,
			CgroupID:     st.CgroupID,
			Pid:          st.Pid,
			Tid:          st.Tid,
			Ppid:         st.Ppid,
			Uid:          st.Uid,
			ContainerUid: st.ContainerUid,
			Username:     st.Username,
			Comm:         st.Comm,
			CgroupPath:   st.CgroupPath,
			SyscallNr:    st.SyscallNr,
			SyscallName:  st.SyscallName,
			Calls:        st.Calls,
			Errors:       st.Errors,
			TotalNs:      st.TotalNs,
		})
	}
	writeJSON(w, http.StatusOK, statsResponse{SyscallStats: out, NextCursor: nextCursor})
}

func (s *Server) serveProcesses(w http.ResponseWriter, r *http.Request) {
	const endpoint = "/v1/processes"
	f, err := s.filter(r, endpoint, processFilterKeys, true)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	procs, err := s.reader.Processes(r.Context(), store.ProcessFilter{
		Container:  f.container,
		Pid:        f.pid,
		Tid:        f.tid,
		Ppid:       f.ppid,
		Uid:        f.uid,
		Comm:       f.comm,
		CgroupPath: f.cgroupPath,
		Since:      f.since,
		Until:      f.until,
		Limit:      f.limit + 1,
		Offset:     f.offset,
	})
	if err != nil {
		slog.Error("processes query", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "query failed")
		return
	}
	var nextCursor string
	if len(procs) > f.limit {
		procs = procs[:f.limit]
		nextCursor, err = s.cursors.encode(endpoint, f.filterKey, cursorState{
			offset:   f.offset + f.limit,
			pageSize: f.limit,
			since:    f.since,
			until:    f.until,
		})
		if err != nil {
			slog.Error("processes cursor", "err", err)
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "query failed")
			return
		}
	}
	out := make([]processJSON, 0, len(procs))
	for _, p := range procs {
		out = append(out, processJSON{
			Container:    p.Container,
			CgroupID:     p.CgroupID,
			Pid:          p.Pid,
			Ppid:         p.Ppid,
			Uid:          p.Uid,
			ContainerUid: p.ContainerUid,
			Username:     p.Username,
			Comm:         p.Comm,
			CgroupPath:   p.CgroupPath,
			Threads:      p.Threads,
			Syscalls:     p.Syscalls,
			Calls:        p.Calls,
			Errors:       p.Errors,
			TotalNs:      p.TotalNs,
			FirstSeen:    formatTime(p.FirstSeen),
			LastSeen:     formatTime(p.LastSeen),
		})
	}
	writeJSON(w, http.StatusOK, processesResponse{Processes: out, NextCursor: nextCursor})
}

func (s *Server) serveUIDs(w http.ResponseWriter, r *http.Request) {
	const endpoint = "/v1/uids"
	f, err := s.filter(r, endpoint, uidFilterKeys, false)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	uids, err := s.reader.UIDs(r.Context(), store.UIDFilter{
		Container: r.URL.Query().Get("container"),
		Since:     f.since,
		Until:     f.until,
		Limit:     f.limit + 1,
		Offset:    f.offset,
	})
	if err != nil {
		slog.Error("uids query", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "query failed")
		return
	}
	var nextCursor string
	if len(uids) > f.limit {
		uids = uids[:f.limit]
		nextCursor, err = s.cursors.encode(endpoint, f.filterKey, cursorState{
			offset:   f.offset + f.limit,
			pageSize: f.limit,
			since:    f.since,
			until:    f.until,
		})
		if err != nil {
			slog.Error("uids cursor", "err", err)
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "query failed")
			return
		}
	}
	out := make([]uidJSON, 0, len(uids))
	for _, u := range uids {
		out = append(out, uidJSON{
			Container:    u.Container,
			CgroupID:     u.CgroupID,
			Uid:          u.Uid,
			ContainerUid: u.ContainerUid,
			Username:     u.Username,
			Processes:    u.Processes,
			Calls:        u.Calls,
			Errors:       u.Errors,
			FirstSeen:    formatTime(u.FirstSeen),
			LastSeen:     formatTime(u.LastSeen),
		})
	}
	writeJSON(w, http.StatusOK, uidsResponse{UIDs: out, NextCursor: nextCursor})
}

func (s *Server) serveForks(w http.ResponseWriter, r *http.Request) {
	const endpoint = "/v1/forks"
	f, filterKey, err := s.forkFilter(r, endpoint)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	limit := f.Limit
	f.Limit = limit + 1
	forks, err := s.reader.Forks(r.Context(), f)
	if err != nil {
		slog.Error("forks query", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "query failed")
		return
	}
	var nextCursor string
	if len(forks) > limit {
		forks = forks[:limit]
		nextCursor, err = s.cursors.encode(endpoint, filterKey, cursorState{
			offset:   f.Offset + limit,
			pageSize: limit,
			since:    f.Since,
			until:    f.Until,
		})
		if err != nil {
			slog.Error("forks cursor", "err", err)
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "query failed")
			return
		}
	}
	out := make([]forkJSON, 0, len(forks))
	for _, fk := range forks {
		out = append(out, forkJSON{
			Container:          fk.Container,
			CgroupID:           fk.CgroupID,
			ParentPid:          fk.ParentPid,
			ParentUid:          fk.ParentUid,
			ParentContainerUid: fk.ParentContainerUid,
			ParentUsername:     fk.ParentUsername,
			ParentComm:         fk.ParentComm,
			ChildPid:           fk.ChildPid,
			ChildUid:           fk.ChildUid,
			ChildContainerUid:  fk.ChildContainerUid,
			ChildUsername:      fk.ChildUsername,
			ChildComm:          fk.ChildComm,
			ChildCgroupPath:    fk.ChildCgroupPath,
			FirstSeen:          formatTime(fk.FirstSeen),
			LastSeen:           formatTime(fk.LastSeen),
		})
	}
	writeJSON(w, http.StatusOK, forksResponse{Forks: out, NextCursor: nextCursor})
}

func (s *Server) serveSyscalls(w http.ResponseWriter, r *http.Request) {
	table := syscalls.Table()
	out := make([]syscallJSON, 0, len(table))
	for _, e := range table {
		out = append(out, syscallJSON{SyscallNr: e.Nr, SyscallName: e.Name})
	}
	writeJSON(w, http.StatusOK, syscallsResponse{Syscalls: out})
}

func (s *Server) serveArch(w http.ResponseWriter, r *http.Request) {
	info, err := arch.Current()
	if err != nil {
		slog.Error("host architecture", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "architecture unavailable")
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) serveFlushes(w http.ResponseWriter, r *http.Request) {
	const endpoint = "/v1/flushes"
	f, err := s.filter(r, endpoint, flushFilterKeys, false)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	flushes, err := s.reader.FlushesPage(r.Context(), f.since, f.until, f.limit+1, f.offset)
	if err != nil {
		slog.Error("flushes query", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "query failed")
		return
	}
	var nextCursor string
	if len(flushes) > f.limit {
		flushes = flushes[:f.limit]
		nextCursor, err = s.cursors.encode(endpoint, f.filterKey, cursorState{
			offset:   f.offset + f.limit,
			pageSize: f.limit,
			since:    f.since,
			until:    f.until,
		})
		if err != nil {
			slog.Error("flushes cursor", "err", err)
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "query failed")
			return
		}
	}
	out := make([]flushJSON, 0, len(flushes))
	for _, fl := range flushes {
		out = append(out, flushJSON{
			WindowStart:    formatTime(fl.WindowStart),
			WindowEnd:      formatTime(fl.WindowEnd),
			ContainerCount: fl.ContainerCount,
			RowCount:       fl.RowCount,
			Calls:          fl.Calls,
			Errors:         fl.Errors,
			Dropped:        fl.Dropped,
			Walks:          fl.Walks,
		})
	}
	writeJSON(w, http.StatusOK, flushesResponse{Flushes: out, NextCursor: nextCursor})
}

var (
	statsFilterKeys   = []string{"container", "pid", "tid", "ppid", "uid", "comm", "cgroup_path", "syscall", "since", "until"}
	processFilterKeys = []string{"container", "pid", "tid", "ppid", "uid", "comm", "cgroup_path", "since", "until"}
	uidFilterKeys     = []string{"container", "since", "until"}
	forkFilterKeys    = []string{"container", "parent_pid", "child_pid", "uid", "comm", "since", "until"}
	flushFilterKeys   = []string{"since", "until"}
)

func canonicalFilterKey(q url.Values, keys []string) string {
	vals := url.Values{}
	for _, k := range keys {
		if v := q.Get(k); v != "" {
			vals.Set(k, v)
		}
	}
	return vals.Encode()
}

type queryFilter struct {
	container  string
	pid        *uint32
	tid        *uint32
	ppid       *uint32
	uid        *uint32
	comm       string
	cgroupPath string
	syscall    string
	since      time.Time
	until      time.Time
	limit      int
	offset     int
	filterKey  string
}

func (s *Server) filter(r *http.Request, endpoint string, filterKeys []string, withSeries bool) (queryFilter, error) {
	q := r.URL.Query()
	now := s.now()
	since, err := parseBound(q.Get("since"), now)
	if err != nil {
		return queryFilter{}, fmt.Errorf("since %w", err)
	}
	until, err := parseBound(q.Get("until"), now)
	if err != nil {
		return queryFilter{}, fmt.Errorf("until %w", err)
	}
	if !since.IsZero() && !until.IsZero() && since.After(until) {
		return queryFilter{}, fmt.Errorf("since is after until")
	}
	limit := defaultLimit
	limitSet := false
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > maxLimit {
			return queryFilter{}, fmt.Errorf("limit must be an integer from 1 to %d", maxLimit)
		}
		limit = n
		limitSet = true
	}
	filterKey := canonicalFilterKey(q, filterKeys)
	offset := 0
	if raw := q.Get("cursor"); raw != "" {
		st, err := s.cursors.decode(endpoint, filterKey, raw)
		if err != nil {
			return queryFilter{}, err
		}
		if limitSet && limit != st.pageSize {
			return queryFilter{}, fmt.Errorf("cursor page size does not match limit")
		}
		offset = st.offset
		limit = st.pageSize
		if !st.since.IsZero() {
			since = st.since
		}
		if !st.until.IsZero() {
			until = st.until
		}
	}
	f := queryFilter{since: since, until: until, limit: limit, offset: offset, filterKey: filterKey}
	if withSeries {
		f.container = q.Get("container")
		if raw := q.Get("pid"); raw != "" {
			pid, err := parseU32(raw, "pid")
			if err != nil {
				return queryFilter{}, err
			}
			f.pid = &pid
		}
		if raw := q.Get("tid"); raw != "" {
			tid, err := parseU32(raw, "tid")
			if err != nil {
				return queryFilter{}, err
			}
			f.tid = &tid
		}
		if raw := q.Get("ppid"); raw != "" {
			ppid, err := parseU32(raw, "ppid")
			if err != nil {
				return queryFilter{}, err
			}
			f.ppid = &ppid
		}
		if raw := q.Get("uid"); raw != "" {
			uid, err := parseU32(raw, "uid")
			if err != nil {
				return queryFilter{}, err
			}
			f.uid = &uid
		}
		f.comm = q.Get("comm")
		f.cgroupPath = q.Get("cgroup_path")
		f.syscall = q.Get("syscall")
	}
	return f, nil
}

func (s *Server) forkFilter(r *http.Request, endpoint string) (store.ForkFilter, string, error) {
	base, err := s.filter(r, endpoint, forkFilterKeys, false)
	if err != nil {
		return store.ForkFilter{}, "", err
	}
	q := r.URL.Query()
	f := store.ForkFilter{
		Container: q.Get("container"),
		Comm:      q.Get("comm"),
		Since:     base.since,
		Until:     base.until,
		Limit:     base.limit,
		Offset:    base.offset,
	}
	if raw := q.Get("parent_pid"); raw != "" {
		v, err := parseU32(raw, "parent_pid")
		if err != nil {
			return store.ForkFilter{}, "", err
		}
		f.ParentPid = &v
	}
	if raw := q.Get("child_pid"); raw != "" {
		v, err := parseU32(raw, "child_pid")
		if err != nil {
			return store.ForkFilter{}, "", err
		}
		f.ChildPid = &v
	}
	if raw := q.Get("uid"); raw != "" {
		v, err := parseU32(raw, "uid")
		if err != nil {
			return store.ForkFilter{}, "", err
		}
		f.Uid = &v
	}
	return f, base.filterKey, nil
}

func parseU32(raw, name string) (uint32, error) {
	n, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer from 0 to 4294967295", name)
	}
	return uint32(n), nil
}

func parseBound(raw string, now time.Time) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return time.Time{}, errors.New("must be RFC3339 or a duration such as 1h")
	}
	if d < 0 {
		return time.Time{}, errors.New("duration must not be negative")
	}
	return now.Add(-d), nil
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

type statsResponse struct {
	SyscallStats []statJSON `json:"syscall_stats"`
	NextCursor   string     `json:"next_cursor,omitempty"`
}

type statJSON struct {
	Container    string  `json:"container"`
	CgroupID     uint64  `json:"cgroup_id"`
	Pid          *uint32 `json:"pid"`
	Tid          *uint32 `json:"tid"`
	Ppid         *uint32 `json:"ppid"`
	Uid          *uint32 `json:"uid"`
	ContainerUid *uint32 `json:"container_uid"`
	Username     *string `json:"username"`
	Comm         string  `json:"comm"`
	CgroupPath   *string `json:"cgroup_path"`
	SyscallNr    uint32  `json:"syscall_nr"`
	SyscallName  string  `json:"syscall_name"`
	Calls        uint64  `json:"calls"`
	Errors       uint64  `json:"errors"`
	TotalNs      uint64  `json:"total_ns"`
}

type processesResponse struct {
	Processes  []processJSON `json:"processes"`
	NextCursor string        `json:"next_cursor,omitempty"`
}

type processJSON struct {
	Container    string  `json:"container"`
	CgroupID     uint64  `json:"cgroup_id"`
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
	FirstSeen    string  `json:"first_seen"`
	LastSeen     string  `json:"last_seen"`
}

type uidsResponse struct {
	UIDs       []uidJSON `json:"uids"`
	NextCursor string    `json:"next_cursor,omitempty"`
}

type uidJSON struct {
	Container    string  `json:"container"`
	CgroupID     uint64  `json:"cgroup_id"`
	Uid          uint32  `json:"uid"`
	ContainerUid *uint32 `json:"container_uid"`
	Username     *string `json:"username"`
	Processes    uint64  `json:"processes"`
	Calls        uint64  `json:"calls"`
	Errors       uint64  `json:"errors"`
	FirstSeen    string  `json:"first_seen"`
	LastSeen     string  `json:"last_seen"`
}

type forksResponse struct {
	Forks      []forkJSON `json:"forks"`
	NextCursor string     `json:"next_cursor,omitempty"`
}

type forkJSON struct {
	Container          string  `json:"container"`
	CgroupID           uint64  `json:"cgroup_id"`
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
}

type syscallsResponse struct {
	Syscalls []syscallJSON `json:"syscalls"`
}

type syscallJSON struct {
	SyscallNr   uint32 `json:"syscall_nr"`
	SyscallName string `json:"syscall_name"`
}

type flushesResponse struct {
	Flushes    []flushJSON `json:"flushes"`
	NextCursor string      `json:"next_cursor,omitempty"`
}

type flushJSON struct {
	WindowStart    string `json:"window_start"`
	WindowEnd      string `json:"window_end"`
	ContainerCount int    `json:"container_count"`
	RowCount       int    `json:"row_count"`
	Calls          uint64 `json:"calls"`
	Errors         uint64 `json:"errors"`
	Dropped        uint64 `json:"dropped"`
	Walks          uint64 `json:"walks"`
}

type oauthError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	if status == http.StatusUnauthorized {
		hdr := `Bearer realm="` + realm + `"`
		if code != "" {
			hdr += `, error="` + code + `"`
		}
		w.Header().Set("WWW-Authenticate", hdr)
	}
	writeJSON(w, status, oauthError{Error: code, ErrorDescription: description})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// ListenUnix listens on an absolute filesystem path. mode is the socket mode
// and must include owner read and write. A stale socket file is removed when
// nothing is accepting on it.
func ListenUnix(path string, mode os.FileMode) (net.Listener, error) {
	return ListenUnixWithGroup(path, mode, "")
}

// ListenUnixWithGroup listens on an absolute unix socket path, setting group
// ownership and mode inside a private temporary directory before publishing the
// socket at path so callers never observe permissive umask or wrong-group state.
func ListenUnixWithGroup(path string, mode os.FileMode, group string) (net.Listener, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("listen path must be an absolute unix socket path")
	}
	if mode&^0o777 != 0 || mode&0o600 != 0o600 {
		return nil, fmt.Errorf("listen mode must include owner read and write")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := removeStaleSocket(path); err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp(dir, ".procmon-sock-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)
	tmpSock := filepath.Join(tmpDir, "api.sock")
	ln, err := net.Listen("unix", tmpSock)
	if err != nil {
		return nil, err
	}
	if uln, ok := ln.(*net.UnixListener); ok {
		uln.SetUnlinkOnClose(false)
	}
	if ln.Addr().Network() != "unix" {
		_ = ln.Close()
		return nil, fmt.Errorf("listener network is %s", ln.Addr().Network())
	}
	if group != "" {
		if err := SetSocketGroup(tmpSock, group); err != nil {
			_ = ln.Close()
			return nil, err
		}
	}
	if err := os.Chmod(tmpSock, mode); err != nil {
		_ = ln.Close()
		return nil, err
	}
	if err := os.Link(tmpSock, path); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func removeStaleSocket(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s exists and is not a unix socket", path)
	}
	c, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		c.Close()
		return fmt.Errorf("%s is already in use", path)
	}
	return os.Remove(path)
}

// SetSocketGroup changes the socket's group so the TLS terminator can connect.
func SetSocketGroup(path, group string) error {
	g, err := user.LookupGroup(group)
	if err != nil {
		return fmt.Errorf("listen group %q: %w", group, err)
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return fmt.Errorf("listen group %q: %w", group, err)
	}
	if err := os.Chown(path, -1, gid); err != nil {
		return fmt.Errorf("chown %s: %w", path, err)
	}
	return nil
}

// WithNow overrides the clock used to resolve duration query parameters.
func (s *Server) WithNow(now func() time.Time) {
	if now != nil {
		s.now = now
	}
}
