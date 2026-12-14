package jwt

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// JWKSConfig is operator-owned; never derive URL or trust settings from JWTs.
// MaxStale defaults to zero. A nonzero value explicitly permits cached keys
// during an outage for that additional bounded interval.
type JWKSConfig struct {
	URL, Algorithm                                  string
	CacheTTL, MaxStale, MinRefreshInterval, Timeout time.Duration
	MaxBodyBytes                                    int64
	TLSRoots                                        *x509.CertPool
}

func DefaultJWKSConfig(url, algorithm string) JWKSConfig {
	return JWKSConfig{URL: url, Algorithm: algorithm, CacheTTL: 5 * time.Minute,
		MinRefreshInterval: 10 * time.Second, Timeout: 3 * time.Second, MaxBodyBytes: 256 * 1024}
}

type JWKS struct {
	cfg                  JWKSConfig
	client               *http.Client
	mu                   sync.Mutex
	keys                 map[string]crypto.PublicKey
	blocked              map[string]struct{}
	expires, lastAttempt time.Time
	lastFailed           bool
	inFlight             *jwksRefresh
}

type jwksRefresh struct {
	done   chan struct{}
	cancel context.CancelFunc
}

var _ KeySource = (*JWKS)(nil)

func NewJWKS(cfg JWKSConfig) (*JWKS, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Fragment != "" || u.Opaque != "" ||
		(cfg.Algorithm != "EdDSA" && cfg.Algorithm != "RS256") ||
		cfg.CacheTTL < time.Second || cfg.CacheTTL > time.Hour ||
		cfg.MaxStale < 0 || cfg.MaxStale > 5*time.Minute ||
		cfg.MinRefreshInterval < time.Second || cfg.MinRefreshInterval > cfg.CacheTTL ||
		cfg.Timeout <= 0 || cfg.Timeout > 10*time.Second ||
		cfg.MaxBodyBytes < 1024 || cfg.MaxBodyBytes > 1024*1024 {
		return nil, ErrConfig
	}
	var roots *x509.CertPool
	if cfg.TLSRoots != nil {
		roots = cfg.TLSRoots.Clone()
	}
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: cfg.Timeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout: cfg.Timeout, ResponseHeaderTimeout: cfg.Timeout,
		MaxResponseHeaderBytes: 32 * 1024, MaxIdleConns: 4, MaxIdleConnsPerHost: 2,
		MaxConnsPerHost: 4, IdleConnTimeout: 30 * time.Second,
		ForceAttemptHTTP2: true,
	}
	client := &http.Client{Transport: transport, Timeout: cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &JWKS{cfg: cfg, client: client, blocked: make(map[string]struct{})}, nil
}

// CloseIdleConnections releases idle HTTP resources; callers own lifecycle.
func (j *JWKS) CloseIdleConnections() { j.client.CloseIdleConnections() }

// Invalidate discards cached keys and cancels any in-flight fetch. A fetch
// started before invalidation cannot repopulate the cache. Invoke on each
// process; it is not a distributed revocation mechanism.
func (j *JWKS) Invalidate() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.keys = nil
	j.expires = time.Time{}
	j.lastAttempt = time.Time{}
	j.lastFailed = false
	if f := j.inFlight; f != nil {
		j.inFlight = nil
		f.cancel()
		close(f.done)
	}
}

// BlockKey permanently rejects a compromised kid in this source, even if the
// upstream endpoint still publishes it. Use a new source to intentionally
// reset the blocklist after operational review. Call on all instances.
func (j *JWKS) BlockKey(kid string) error {
	if j == nil || j.client == nil || !identifier(kid, 128) {
		return ErrConfig
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, ok := j.blocked[kid]; ok {
		return nil
	}
	if len(j.blocked) >= 128 {
		return ErrConfig
	}
	j.blocked[kid] = struct{}{}
	delete(j.keys, kid)
	return nil
}

func (j *JWKS) Lookup(ctx context.Context, kid string) (crypto.PublicKey, error) {
	if j == nil || j.client == nil {
		return nil, ErrConfig
	}
	if !identifier(kid, 128) {
		return nil, ErrUnknownKey
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		j.mu.Lock()
		if _, blocked := j.blocked[kid]; blocked {
			j.mu.Unlock()
			return nil, ErrUnknownKey
		}
		now := time.Now()
		key, found := j.keys[kid]
		fresh := now.Before(j.expires)
		if found && fresh {
			j.mu.Unlock()
			return clonePublic(key), nil
		}
		f := j.inFlight
		if f == nil {
			if !j.lastAttempt.IsZero() && now.Sub(j.lastAttempt) < j.cfg.MinRefreshInterval {
				failed := j.lastFailed
				stale := found && failed && now.Before(j.expires.Add(j.cfg.MaxStale))
				j.mu.Unlock()
				if stale {
					return clonePublic(key), nil
				}
				if failed || !fresh {
					return nil, ErrUnavailable
				}
				return nil, ErrUnknownKey
			}
			// The shared fetch has an independent, bounded lifetime. A canceled
			// waiter must never cancel the refresh for other callers.
			fetchCtx, cancel := context.WithTimeout(context.Background(), j.cfg.Timeout)
			f = &jwksRefresh{done: make(chan struct{}), cancel: cancel}
			j.inFlight = f
			go j.refresh(fetchCtx, f)
		}
		j.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-f.done:
			// Re-read under the mutex; invalidation may have replaced the call.
		}
	}
}

func (j *JWKS) refresh(ctx context.Context, f *jwksRefresh) {
	defer f.cancel()
	keys, err := j.fetch(ctx)
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.inFlight != f {
		return
	}
	j.lastAttempt = time.Now()
	j.lastFailed = err != nil
	if err == nil {
		for kid := range j.blocked {
			delete(keys, kid)
		}
		j.keys = keys
		j.expires = j.lastAttempt.Add(j.cfg.CacheTTL)
	}
	j.inFlight = nil
	close(f.done)
}

func (j *JWKS) fetch(ctx context.Context) (map[string]crypto.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.cfg.URL, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Accept", "application/json")
	res, err := j.client.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.ContentLength > j.cfg.MaxBodyBytes {
		return nil, ErrUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, j.cfg.MaxBodyBytes+1))
	if err != nil || int64(len(data)) > j.cfg.MaxBodyBytes {
		return nil, ErrUnavailable
	}
	return parseJWKS(data, j.cfg.Algorithm)
}

func jwkBytes(v any, max int) ([]byte, error) {
	s, ok := v.(string)
	if !ok || len(s) == 0 || len(s) > max*2 || strings.ContainsAny(s, "=\r\n \t") {
		return nil, ErrInvalid
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) == 0 || len(b) > max {
		return nil, ErrInvalid
	}
	return b, nil
}

func parseJWKS(data []byte, algorithm string) (map[string]crypto.PublicKey, error) {
	doc, err := strictObject(data)
	if err != nil {
		return nil, ErrUnavailable
	}
	list, ok := doc["keys"].([]any)
	if !ok || len(list) > 64 {
		return nil, ErrUnavailable
	}
	keys := map[string]crypto.PublicKey{}
	seen := map[string]bool{}
	for _, v := range list {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, ErrUnavailable
		}
		kid, ok := m["kid"].(string)
		if !ok || !identifier(kid, 128) || seen[kid] {
			return nil, ErrUnavailable
		}
		seen[kid] = true
		if alg, exists := m["alg"]; exists {
			a, ok := alg.(string)
			if !ok {
				return nil, ErrUnavailable
			}
			if a != algorithm {
				continue
			}
		}
		if use, exists := m["use"]; exists {
			u, ok := use.(string)
			if !ok {
				return nil, ErrUnavailable
			}
			if u != "sig" {
				continue
			}
		}
		if ops, exists := m["key_ops"]; exists {
			a, ok := ops.([]any)
			if !ok || len(a) != 1 || a[0] != "verify" {
				return nil, ErrUnavailable
			}
		}
		for _, private := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
			if _, ok := m[private]; ok {
				return nil, ErrUnavailable
			}
		}
		var key crypto.PublicKey
		switch algorithm {
		case "EdDSA":
			if m["kty"] != "OKP" || m["crv"] != "Ed25519" {
				continue
			}
			x, err := jwkBytes(m["x"], 32)
			if err != nil || len(x) != 32 {
				return nil, ErrUnavailable
			}
			key = ed25519.PublicKey(x)
		case "RS256":
			if m["kty"] != "RSA" {
				continue
			}
			n, err := jwkBytes(m["n"], 1024)
			if err != nil || n[0] == 0 {
				return nil, ErrUnavailable
			}
			e, err := jwkBytes(m["e"], 4)
			if err != nil || e[0] == 0 {
				return nil, ErrUnavailable
			}
			ei := new(big.Int).SetBytes(e)
			if !ei.IsInt64() || ei.Int64() > 2147483647 {
				return nil, ErrUnavailable
			}
			key = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(ei.Int64())}
		default:
			return nil, ErrConfig
		}
		if !validPublic(algorithm, key) {
			return nil, ErrUnavailable
		}
		keys[kid] = key
	}
	// An authentic empty key set is a withdrawal, not a transient outage.
	// Replacing the cache prevents stale fallback to withdrawn keys.
	return keys, nil
}
