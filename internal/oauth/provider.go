//go:build linux && (amd64 || arm64 || riscv64)

// Package oauth is the OAuth 2.0 authorization server built into procmon-api.
// It issues client-credentials JWTs and checks them on the data routes.
package oauth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const keyBits = 2048

// Reserve at most 512 MiB for concurrent hashes, leaving the rest of the
// service's 1 GiB limit for the runtime and other work. Argon2 costs are in KiB.
// A cached successful authentication does not take a slot.
const hashMemoryBudget = 512 * 1024

var hashing = make(chan struct{}, min(runtime.GOMAXPROCS(0), hashMemoryBudget/int(argonMemoryMax)))

var errHashBusy = errors.New("too many concurrent argon2i operations")

func acquireHash() error {
	select {
	case hashing <- struct{}{}:
		return nil
	default:
		return errHashBusy
	}
}

func releaseHash() { <-hashing }

// Provider issues and verifies access tokens for clients in the client database.
type Provider struct {
	issuer  string
	origin  string
	prefix  string
	clients *Clients
	key     *rsa.PrivateKey
	kid     string
	ttl     time.Duration
	now     func() time.Time
}

// Config is the issuer's identity, client database, and signing key.
// BaseURL is the public https URL of this API, including an optional path prefix.
type Config struct {
	BaseURL  string
	Clients  *Clients
	Key      *rsa.PrivateKey
	TokenTTL time.Duration
	Now      func() time.Time
}

// New checks the configuration and builds a provider.
func New(cfg Config) (*Provider, error) {
	base, err := ParseBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.Clients == nil {
		return nil, fmt.Errorf("oauth client database is not open")
	}
	if cfg.Key == nil || cfg.Key.N.BitLen() < keyBits {
		return nil, fmt.Errorf("oauth signing key must be at least %d bits", keyBits)
	}
	if cfg.TokenTTL < time.Second || cfg.TokenTTL > 24*time.Hour {
		return nil, fmt.Errorf("oauth token ttl must be from 1s to 24h")
	}
	kid, err := keyID(&cfg.Key.PublicKey)
	if err != nil {
		return nil, err
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Provider{
		issuer:  base.URL,
		origin:  base.Origin,
		prefix:  base.Prefix,
		clients: cfg.Clients,
		key:     cfg.Key,
		kid:     kid,
		ttl:     cfg.TokenTTL,
		now:     now,
	}, nil
}

// Base is a normalized public URL for this API.
// URL has no trailing slash. Prefix is the path, or empty when the API is at the origin.
type Base struct {
	URL    string
	Origin string
	Prefix string
}

// ParseBaseURL accepts the public https URL of this API.
// A path is the URL prefix served in front of the TLS terminator.
func ParseBaseURL(raw string) (Base, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return Base{}, fmt.Errorf("base_url must be an https URL")
	}
	prefix, err := cleanPrefix(u.Path)
	if err != nil {
		return Base{}, err
	}
	origin := (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
	full := origin + prefix
	return Base{URL: full, Origin: origin, Prefix: prefix}, nil
}

func cleanPrefix(path string) (string, error) {
	if path == "" || path == "/" {
		return "", nil
	}
	if !strings.HasPrefix(path, "/") {
		return "", fmt.Errorf("base_url path must start with /")
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "{}") {
			return "", fmt.Errorf("base_url path is invalid")
		}
	}
	return "/" + strings.Join(parts, "/"), nil
}

// SetNow overrides the clock used for token lifetime.
func (p *Provider) SetNow(now func() time.Time) {
	if now != nil {
		p.now = now
	}
}

// Issuer is the normalized base URL. It is the token iss and aud.
func (p *Provider) Issuer() string { return p.issuer }

// Origin is the scheme and host of the base URL, without a path.
func (p *Provider) Origin() string { return p.origin }

// Path joins the base URL's path prefix with a root-relative suffix such as "/oauth/token".
func (p *Provider) Path(suffix string) string { return p.prefix + suffix }

// MetadataPath is the RFC 8414 well-known path for this issuer.
func (p *Provider) MetadataPath() string {
	if p.prefix == "" {
		return "/.well-known/oauth-authorization-server"
	}
	return "/.well-known/oauth-authorization-server" + p.prefix
}

// TokenURL is the public token endpoint.
func (p *Provider) TokenURL() string { return p.issuer + "/oauth/token" }

// Register mounts the authorization server on mux.
func (p *Provider) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST "+p.Path("/oauth/token"), p.serveToken)
	mux.HandleFunc("GET "+p.Path("/oauth/jwks"), p.serveJWKS)
	mux.HandleFunc("GET "+p.MetadataPath(), p.serveMetadata)
}

// Verify checks that raw is a bearer token this provider issued and has not expired.
func (p *Provider) Verify(raw string) error {
	jws, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return fmt.Errorf("malformed token")
	}
	if len(jws.Signatures) != 1 || jws.Signatures[0].Header.KeyID != p.kid {
		return fmt.Errorf("unexpected signing key")
	}
	payload, err := jws.Verify(&p.key.PublicKey)
	if err != nil {
		return fmt.Errorf("bad signature")
	}
	var c claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return fmt.Errorf("malformed claims")
	}
	now := p.now()
	if c.Iss != p.issuer || c.Sub == "" || !contains(c.Aud, p.issuer) {
		return fmt.Errorf("token claims rejected")
	}
	if c.Iat == 0 || c.Exp == 0 || now.Unix() < c.Iat || now.Unix() >= c.Exp {
		return fmt.Errorf("token is not currently valid")
	}
	if c.Nbf != 0 && now.Unix() < c.Nbf {
		return fmt.Errorf("token is not currently valid")
	}
	exists, err := p.clients.Exists(c.Sub)
	if err != nil || !exists {
		return fmt.Errorf("token claims rejected")
	}
	return nil
}

func (p *Provider) serveMetadata(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                p.issuer,
		"token_endpoint":                        p.TokenURL(),
		"jwks_uri":                              p.issuer + "/oauth/jwks",
		"grant_types_supported":                 []string{"client_credentials"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"response_types_supported":              []string{},
	})
}

func (p *Provider) serveJWKS(w http.ResponseWriter, r *http.Request) {
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key:       &p.key.PublicKey,
		KeyID:     p.kid,
		Algorithm: string(jose.RS256),
		Use:       "sig",
	}}}
	writeJSON(w, http.StatusOK, set)
}

func (p *Provider) serveToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "malformed form")
		return
	}
	id, secret, err := clientCredentials(r)
	if err != nil {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	ok, err := p.clients.Valid(id, secret)
	if errors.Is(err, errHashBusy) {
		w.Header().Set("Retry-After", "1")
		writeTokenError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "too many concurrent token requests")
		return
	}
	if err != nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", "could not look up the client")
		return
	}
	if !ok {
		writeTokenError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	if r.PostForm.Get("grant_type") != "client_credentials" {
		writeTokenError(w, http.StatusBadRequest, "unsupported_grant_type", "only client_credentials is supported")
		return
	}
	raw, err := p.issue(id)
	if err != nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", "could not issue a token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": raw,
		"token_type":   "Bearer",
		"expires_in":   int(p.ttl.Seconds()),
	})
}

func (p *Provider) issue(clientID string) (string, error) {
	now := p.now()
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims{
		Iss: p.issuer,
		Sub: clientID,
		Aud: audience{p.issuer},
		Iat: now.Unix(),
		Nbf: now.Unix(),
		Exp: now.Add(p.ttl).Unix(),
		Jti: hex.EncodeToString(jti),
	})
	if err != nil {
		return "", err
	}
	opts := (&jose.SignerOptions{}).WithType("JWT")
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key}, opts.WithHeader("kid", p.kid))
	if err != nil {
		return "", err
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

func clientCredentials(r *http.Request) (id, secret string, err error) {
	var basicID, basicSecret string
	basic := false
	if h := r.Header.Get("Authorization"); h != "" {
		scheme, _, ok := strings.Cut(h, " ")
		if !ok || !strings.EqualFold(scheme, "Basic") {
			return "", "", errors.New("client authentication must use HTTP Basic or the form body")
		}
		var okBasic bool
		basicID, basicSecret, okBasic = r.BasicAuth()
		if !okBasic {
			return "", "", errors.New("malformed HTTP Basic authentication")
		}
		basicID, err = url.QueryUnescape(basicID)
		if err != nil {
			return "", "", errors.New("malformed HTTP Basic authentication")
		}
		basicSecret, err = url.QueryUnescape(basicSecret)
		if err != nil {
			return "", "", errors.New("malformed HTTP Basic authentication")
		}
		basic = true
	}
	postID := r.PostForm.Get("client_id")
	postSecret := r.PostForm.Get("client_secret")
	post := postID != "" || postSecret != ""
	if basic && post {
		return "", "", errors.New("use only one client authentication method")
	}
	if basic {
		return basicID, basicSecret, nil
	}
	return postID, postSecret, nil
}

type claims struct {
	Iss string   `json:"iss"`
	Sub string   `json:"sub"`
	Aud audience `json:"aud"`
	Iat int64    `json:"iat"`
	Nbf int64    `json:"nbf"`
	Exp int64    `json:"exp"`
	Jti string   `json:"jti"`
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*a = audience{s}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

func (a audience) MarshalJSON() ([]byte, error) {
	if len(a) == 1 {
		return json.Marshal(a[0])
	}
	return json.Marshal([]string(a))
}

func contains(aud audience, want string) bool {
	for _, v := range aud {
		if v == want {
			return true
		}
	}
	return false
}

func keyID(pub *rsa.PublicKey) (string, error) {
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8]), nil
}

func writeTokenError(w http.ResponseWriter, status int, code, description string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="procmon"`)
	}
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": description,
	})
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

// LoadOrCreateKey reads a PEM RSA key or writes a new 2048-bit key at path.
// Pre-existing key files with group or world permission bits are tightened.
func LoadOrCreateKey(path string) (*rsa.PrivateKey, bool, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		key, err := parseKey(b)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", path, err)
		}
		if fi, statErr := os.Stat(path); statErr == nil {
			if perm := fi.Mode().Perm(); perm&0o077 != 0 {
				if err := os.Chmod(path, perm&0o600); err != nil {
					return nil, false, err
				}
			}
		}
		return key, false, nil
	}
	if !os.IsNotExist(err) {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, false, err
	}
	key, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		return nil, false, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, false, err
	}
	body := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := writeNewFile(path, body); err != nil {
		if !os.IsExist(err) {
			return nil, false, err
		}
		b, err = os.ReadFile(path)
		if err != nil {
			return nil, false, err
		}
		key, err = parseKey(b)
		return key, false, err
	}
	return key, true, nil
}

func writeNewFile(path string, body []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".oauth-key-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	_, werr := f.Write(body)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	if serr != nil {
		return serr
	}
	if cerr != nil {
		return cerr
	}
	return os.Link(tmp, path)
}

func parseKey(b []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("not a PEM key")
	}
	switch block.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("signing key is not RSA")
		}
		if rk.N.BitLen() < keyBits {
			return nil, fmt.Errorf("signing key must be at least %d bits", keyBits)
		}
		return rk, nil
	case "RSA PRIVATE KEY":
		rk, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		if rk.N.BitLen() < keyBits {
			return nil, fmt.Errorf("signing key must be at least %d bits", keyBits)
		}
		return rk, nil
	default:
		return nil, fmt.Errorf("unsupported PEM type %s", block.Type)
	}
}
