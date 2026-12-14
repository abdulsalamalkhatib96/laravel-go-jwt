package jwt_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jwt "github.com/abdulsalamalkhatib96/laravel-go-jwt"
)

func TestJWKSConcurrentAndOutage(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	var outage atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if outage.Load() {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kid": "k", "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": base64.RawURLEncoding.EncodeToString(pub)}}})
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	cfg := jwt.DefaultJWKSConfig(server.URL, "EdDSA")
	cfg.CacheTTL = time.Second
	cfg.MinRefreshInterval = time.Second
	cfg.TLSRoots = roots
	keys, err := jwt.NewJWKS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.CloseIdleConnections()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key, err := keys.Lookup(context.Background(), "k")
			if err != nil || !pub.Equal(key) {
				t.Errorf("lookup: %v", err)
			}
		}()
	}
	wg.Wait()
	if hits.Load() != 1 {
		t.Fatalf("cache stampede: %d", hits.Load())
	}
	if _, err = keys.Lookup(context.Background(), "unknown"); !errors.Is(err, jwt.ErrUnknownKey) {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatal("unknown kid bypassed throttle")
	}
	outage.Store(true)
	time.Sleep(1100 * time.Millisecond)
	if _, err = keys.Lookup(context.Background(), "k"); !errors.Is(err, jwt.ErrUnavailable) {
		t.Fatal("stale key accepted despite zero max stale", err)
	}
}

func TestJWKSRejectsRedirectAndPlainHTTP(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	cfg := jwt.DefaultJWKSConfig(server.URL, "EdDSA")
	cfg.TLSRoots = roots
	keys, err := jwt.NewJWKS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.CloseIdleConnections()
	if _, err = keys.Lookup(context.Background(), "k"); !errors.Is(err, jwt.ErrUnavailable) {
		t.Fatal(err)
	}
	cfg.URL = "http://example.com"
	if _, err = jwt.NewJWKS(cfg); !errors.Is(err, jwt.ErrConfig) {
		t.Fatal(err)
	}
}

func TestKeyRotation(t *testing.T) {
	ctx := context.Background()
	p1, k1, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p2, k2, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := jwt.DefaultConfig("issuer", "aud")
	c.TrustProfileID = "test-domain"
	c.ActiveKID = "old"
	r, e := jwt.NewKeyring("EdDSA", map[string]crypto.PublicKey{"old": p1, "new": p2})
	if e != nil {
		t.Fatal(e)
	}
	s, e := jwt.New(c, jwt.WithKeys(r), jwt.WithSigner(k1))
	if e != nil {
		t.Fatal(e)
	}
	old, _, e := s.IssueAccess(ctx, "u")
	if e != nil {
		t.Fatal(e)
	}
	c.ActiveKID = "new"
	s, e = jwt.New(c, jwt.WithKeys(r), jwt.WithSigner(k2))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Verify(ctx, old); e != nil {
		t.Fatal(e)
	}
	r, e = jwt.NewKeyring("EdDSA", map[string]crypto.PublicKey{"new": p2})
	if e != nil {
		t.Fatal(e)
	}
	s, e = jwt.New(c, jwt.WithKeys(r), jwt.WithSigner(k2))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Verify(ctx, old); !errors.Is(e, jwt.ErrUnknownKey) {
		t.Fatal(e)
	}
}

func TestJWKSSecurityCancellationAndEmergencyRevocation(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	var hits atomic.Int32
	var empty atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		if empty.Load() {
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kid": "k", "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": base64.RawURLEncoding.EncodeToString(pub)}}})
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	cfg := jwt.DefaultJWKSConfig(server.URL, "EdDSA")
	cfg.TLSRoots = roots
	cfg.MaxStale = time.Minute
	keys, err := jwt.NewJWKS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.CloseIdleConnections()
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := keys.Lookup(ctx, "k"); first <- err }()
	select {
	case <-started:
	case <-time.After(time.Second * 3):
		cancel()
		close(release)
		t.Fatal("fixture did not start")
	}
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled waiter did not return")
	}
	close(release)
	if key, err := keys.Lookup(context.Background(), "k"); err != nil || !pub.Equal(key) {
		t.Fatal("initiating waiter canceled shared refresh", err)
	}
	if hits.Load() != 1 {
		t.Fatal("unexpected duplicate fetch")
	}
	empty.Store(true)
	keys.Invalidate()
	if _, err = keys.Lookup(context.Background(), "k"); !errors.Is(err, jwt.ErrUnknownKey) {
		t.Fatal("withdrawn key retained in cache", err)
	}
	empty.Store(false)
	keys.Invalidate()
	if _, err = keys.Lookup(context.Background(), "k"); err != nil {
		t.Fatal(err)
	}
	if err = keys.BlockKey("k"); err != nil {
		t.Fatal(err)
	}
	keys.Invalidate()
	if _, err = keys.Lookup(context.Background(), "k"); !errors.Is(err, jwt.ErrUnknownKey) {
		t.Fatal("blocked key accepted after invalidation")
	}
}
