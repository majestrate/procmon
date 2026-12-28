//go:build linux && (amd64 || arm64 || riscv64)

package main

import (
	"context"
	"crypto/rsa"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/majestrate/procmon/internal/api"
	"github.com/majestrate/procmon/internal/oauth"
	"github.com/majestrate/procmon/internal/store"
)

// serverState is the running API. A failed reload leaves it unchanged.
type serverState struct {
	cfg     api.Settings
	db      *store.Reader
	clients *oauth.Clients
	key     *rsa.PrivateKey
	secret  []byte

	httpSrv *http.Server
	handler *swapHandler
	ln      net.Listener

	mu       sync.Mutex
	current  net.Listener
	errCh    chan error
	retiring sync.WaitGroup
}

type handlerGen struct {
	h  http.Handler
	wg sync.WaitGroup
}

type swapHandler struct {
	mu  sync.Mutex
	cur *handlerGen
}

func newSwapHandler(h http.Handler) *swapHandler {
	return &swapHandler{cur: &handlerGen{h: h}}
}

func (s *swapHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	g := s.cur
	g.wg.Add(1)
	s.mu.Unlock()
	defer g.wg.Done()
	g.h.ServeHTTP(w, r)
}

func (s *swapHandler) swap(h http.Handler) *handlerGen {
	s.mu.Lock()
	old := s.cur
	s.cur = &handlerGen{h: h}
	s.mu.Unlock()
	return old
}

func (s *swapHandler) current() http.Handler {
	s.mu.Lock()
	h := s.cur.h
	s.mu.Unlock()
	return h
}

func serve(cfg api.Settings, configPath string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	st, err := newState(cfg)
	if err != nil {
		return err
	}
	defer st.close()
	slog.Info("procmon-api listening",
		"socket", cfg.Listen,
		"db", cfg.DB,
		"clients_db", cfg.ClientsDB,
		"base_url", cfg.BaseURL,
	)

	st.errCh = make(chan error, 1)
	st.serveListener(st.ln)

	for {
		select {
		case <-ctx.Done():
			shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := st.httpSrv.Shutdown(shut)
			cancel()
			oauth.StopArgonCache()
			return err
		case <-hup:
			st.reload(configPath)
		case err := <-st.errCh:
			oauth.StopArgonCache()
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		}
	}
}

func newState(cfg api.Settings) (*serverState, error) {
	db, err := store.OpenReadOnly(cfg.DB)
	if err != nil {
		return nil, err
	}
	clients, err := oauth.OpenClients(cfg.ClientsDB)
	if err != nil {
		db.Close()
		return nil, err
	}
	key, keyCreated, err := oauth.LoadOrCreateKey(cfg.SigningKey)
	if err != nil {
		clients.Close()
		db.Close()
		return nil, err
	}
	if keyCreated {
		slog.Info("wrote oauth signing key", "path", cfg.SigningKey)
	}
	secret, secretCreated, err := api.LoadOrCreateSecret(cfg.APISecret)
	if err != nil {
		clients.Close()
		db.Close()
		return nil, err
	}
	if secretCreated {
		slog.Info("wrote api secret", "path", cfg.APISecret)
	}
	handler, err := newHandler(cfg, db, clients, key, secret)
	if err != nil {
		clients.Close()
		db.Close()
		return nil, err
	}
	ln, err := listen(cfg)
	if err != nil {
		clients.Close()
		db.Close()
		return nil, err
	}
	swap := newSwapHandler(handler)
	st := &serverState{
		cfg:     cfg,
		db:      db,
		clients: clients,
		key:     key,
		secret:  secret,
		handler: swap,
		ln:      ln,
		current: ln,
		httpSrv: &http.Server{
			Handler:           swap,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
		},
	}
	return st, nil
}

func (st *serverState) close() {
	if st.ln != nil {
		st.ln.Close()
		_ = os.Remove(st.cfg.Listen)
	}
	st.retiring.Wait()
	if st.clients != nil {
		st.clients.Close()
	}
	if st.db != nil {
		st.db.Close()
	}
}

func (st *serverState) reload(path string) {
	next, err := api.LoadConfig(path)
	if err != nil {
		slog.Error("config reload skipped", "err", err)
		return
	}
	if err := st.apply(next); err != nil {
		slog.Error("config reload skipped", "err", err)
		return
	}
	slog.Info("reloaded configuration",
		"listen", st.cfg.Listen,
		"db", st.cfg.DB,
		"clients_db", st.cfg.ClientsDB,
		"base_url", st.cfg.BaseURL,
		"token_ttl", st.cfg.TokenTTL.String(),
	)
}

// apply installs next. On error the previous configuration is still in effect.
func (st *serverState) apply(next api.Settings) error {
	var openedDB *store.Reader
	var openedClients *oauth.Clients
	discard := func() {
		if openedClients != nil {
			openedClients.Close()
		}
		if openedDB != nil {
			openedDB.Close()
		}
	}
	if next.DB != st.cfg.DB {
		db, err := store.OpenReadOnly(next.DB)
		if err != nil {
			return err
		}
		openedDB = db
	}
	if next.ClientsDB != st.cfg.ClientsDB {
		clients, err := oauth.OpenClients(next.ClientsDB)
		if err != nil {
			discard()
			return err
		}
		openedClients = clients
	}
	key, _, err := oauth.LoadOrCreateKey(next.SigningKey)
	if err != nil {
		discard()
		return err
	}
	secret, _, err := api.LoadOrCreateSecret(next.APISecret)
	if err != nil {
		discard()
		return err
	}
	db := st.db
	if openedDB != nil {
		db = openedDB
	}
	clients := st.clients
	if openedClients != nil {
		clients = openedClients
	}
	handler, err := newHandler(next, db, clients, key, secret)
	if err != nil {
		discard()
		return err
	}

	var fresh net.Listener
	if next.Listen != st.cfg.Listen {
		ln, err := listen(next)
		if err != nil {
			discard()
			return err
		}
		fresh = ln
	} else if err := restageSocket(st.cfg, next); err != nil {
		discard()
		return err
	}

	setLogLevel(next.Debug)
	oldGen := st.handler.swap(handler)
	var oldDB *store.Reader
	if openedDB != nil {
		oldDB = st.db
		st.db = openedDB
	}
	var oldClients *oauth.Clients
	if openedClients != nil {
		oldClients = st.clients
		st.clients = openedClients
	}
	if oldDB != nil || oldClients != nil {
		st.retiring.Add(1)
		go func() {
			defer st.retiring.Done()
			oldGen.wg.Wait()
			if oldClients != nil {
				oldClients.Close()
			}
			if oldDB != nil {
				oldDB.Close()
			}
		}()
	}
	oldListen := st.cfg.Listen
	st.key = key
	st.secret = secret
	st.cfg = next
	if fresh != nil {
		old := st.ln
		st.mu.Lock()
		st.current = fresh
		st.ln = fresh
		st.mu.Unlock()
		st.serveListener(fresh)
		old.Close()
		if oldListen != next.Listen {
			_ = os.Remove(oldListen)
		}
	}
	return nil
}

func (st *serverState) serveListener(ln net.Listener) {
	go func() {
		err := st.httpSrv.Serve(ln)
		st.mu.Lock()
		current := st.current
		st.mu.Unlock()
		if ln != current || err == nil || st.errCh == nil {
			return
		}
		st.errCh <- err
	}()
}

func newHandler(cfg api.Settings, db *store.Reader, clients *oauth.Clients, key *rsa.PrivateKey, secret []byte) (http.Handler, error) {
	provider, err := oauth.New(oauth.Config{
		BaseURL:  cfg.BaseURL,
		Clients:  clients,
		Key:      key,
		TokenTTL: cfg.TokenTTL,
	})
	if err != nil {
		return nil, err
	}
	srv, err := api.New(db, provider, secret)
	if err != nil {
		return nil, err
	}
	return srv.Handler(), nil
}

func listen(cfg api.Settings) (net.Listener, error) {
	return api.ListenUnixWithGroup(cfg.Listen, cfg.ListenMode, cfg.ListenGroup)
}

// restageSocket applies mode and group changes to the socket already in use.
// When changing group, narrow permissions to owner-only first so the previous
// group never briefly observes widened permissions. A failure restores the
// previous mode.
func restageSocket(prev, next api.Settings) error {
	if next.ListenMode == prev.ListenMode && next.ListenGroup == prev.ListenGroup {
		return nil
	}
	if next.ListenGroup != prev.ListenGroup {
		if prev.ListenMode&0o077 != 0 {
			if err := os.Chmod(next.Listen, 0o600); err != nil {
				return err
			}
		}
		if err := setSocketGroup(next.Listen, next.ListenGroup); err != nil {
			if prev.ListenMode&0o077 != 0 {
				_ = os.Chmod(next.Listen, prev.ListenMode)
			}
			return err
		}
		return os.Chmod(next.Listen, next.ListenMode)
	}
	return os.Chmod(next.Listen, next.ListenMode)
}

func setSocketGroup(path, group string) error {
	if group == "" {
		return os.Chown(path, -1, os.Getegid())
	}
	return api.SetSocketGroup(path, group)
}

func setLogLevel(debug bool) {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
}
