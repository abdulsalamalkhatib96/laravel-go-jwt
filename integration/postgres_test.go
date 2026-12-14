//go:build integration

package integration_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jwt "github.com/abdulsalamalkhatib96/laravel-go-jwt"
	store "github.com/abdulsalamalkhatib96/laravel-go-jwt/store/sql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func stores(t *testing.T) (*store.Postgres, *store.Postgres, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("JWT_TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("JWT_TEST_DATABASE_URL must be set for integration tests")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	admin := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = admin.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var random [12]byte
	if _, err = rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	schema := "jwt_test_" + hex.EncodeToString(random[:])
	if _, err = admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal("create isolated test schema failed")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error("cleanup failed")
		}
	})
	a := cfg.Copy()
	a.RuntimeParams["search_path"] = schema
	d1, d2 := stdlib.OpenDB(*a), stdlib.OpenDB(*a)
	t.Cleanup(func() { _ = d1.Close(); _ = d2.Close() })
	tx, err := d1.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, store.Migration()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	s1, err := store.NewPostgres(d1)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := store.NewPostgres(d2)
	if err != nil {
		t.Fatal(err)
	}
	return s1, s2, d1
}

type keys struct {
	ring   *jwt.Keyring
	outage atomic.Bool
}

func (k *keys) Lookup(ctx context.Context, kid string) (crypto.PublicKey, error) {
	if k.outage.Load() {
		return nil, jwt.ErrUnavailable
	}
	return k.ring.Lookup(ctx, kid)
}

func TestPostgresConcurrentReplayAndRollback(t *testing.T) {
	pg1, pg2, db := stores(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := jwt.NewKeyring("EdDSA", map[string]crypto.PublicKey{"key": pub})
	if err != nil {
		t.Fatal(err)
	}
	k := &keys{ring: ring}
	cfg := jwt.DefaultConfig("issuer", "api")
	cfg.TrustProfileID = "test-domain"
	cfg.ActiveKID = "key"
	cfg.RevocationMode = jwt.Online
	cfg.ClockSkew = 0
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	create := func(s jwt.Store) *jwt.Service {
		t.Helper()
		v, err := jwt.New(cfg, jwt.WithKeys(k), jwt.WithSigner(priv), jwt.WithStore(s), jwt.WithSubjectValidator(jwt.SubjectValidatorFunc(func(context.Context, string) error { return nil })), jwt.WithClock(clock))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	a, b := create(pg1), create(pg2)
	p, err := a.IssuePair(ctx, "active")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := a.Verify(ctx, p.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	otherCfg := cfg
	otherCfg.Audience = "another-api"
	isolated, err := jwt.New(otherCfg, jwt.WithKeys(k), jwt.WithSigner(priv), jwt.WithStore(pg2), jwt.WithSubjectValidator(jwt.SubjectValidatorFunc(func(context.Context, string) error { return nil })), jwt.WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = isolated.Rotate(ctx, p.RefreshToken); !errors.Is(err, jwt.ErrInvalid) {
		t.Fatalf("cross-profile refresh: %v", err)
	}
	if err = isolated.RevokeSession(ctx, claims.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Verify(ctx, p.AccessToken); err != nil {
		t.Fatalf("cross-profile revoke changed family: %v", err)
	}
	k.outage.Store(true)
	if _, err = a.Rotate(ctx, p.RefreshToken); !errors.Is(err, jwt.ErrUnavailable) {
		t.Fatal(err)
	}
	k.outage.Store(false)
	var consumed int
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM jwt_refresh_tokens WHERE session_id=$1 AND consumed_at IS NOT NULL", claims.SessionID).Scan(&consumed); err != nil || consumed != 0 {
		t.Fatalf("rollback did not preserve original token: %d %v", consumed, err)
	}
	type result struct {
		pair jwt.Pair
		err  error
	}
	ch := make(chan result, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, service := range []*jwt.Service{a, b} {
		wg.Add(1)
		go func(s *jwt.Service) {
			defer wg.Done()
			<-start
			q, e := s.Rotate(ctx, p.RefreshToken)
			ch <- result{q, e}
		}(service)
	}
	close(start)
	wg.Wait()
	close(ch)
	var winner jwt.Pair
	ok, replay := 0, 0
	for r := range ch {
		if r.err == nil {
			ok++
			winner = r.pair
		} else if errors.Is(r.err, jwt.ErrReplay) {
			replay++
		} else {
			t.Fatal(r.err)
		}
	}
	if ok != 1 || replay != 1 {
		t.Fatalf("successful=%d replay=%d", ok, replay)
	}
	var revoked bool
	if err = db.QueryRowContext(ctx, "SELECT revoked_at IS NOT NULL FROM jwt_sessions WHERE id=$1", claims.SessionID).Scan(&revoked); err != nil || !revoked {
		t.Fatalf("replay was not durably committed: %v %v", revoked, err)
	}
	if _, err = b.Verify(ctx, winner.AccessToken); !errors.Is(err, jwt.ErrRevoked) {
		t.Fatal(err)
	}
	if _, err = b.Rotate(ctx, winner.RefreshToken); !errors.Is(err, jwt.ErrRevoked) {
		t.Fatal(err)
	}
	var total int
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM jwt_refresh_tokens WHERE session_id=$1", claims.SessionID).Scan(&total); err != nil || total != 2 {
		t.Fatalf("invalid number of retained tokens: %d %v", total, err)
	}
	if n, err := a.Purge(ctx, 10); err != nil || n != 0 {
		t.Fatalf("early deletion: %d %v", n, err)
	}
	now = p.RefreshExpiresAt
	if n, err := b.Purge(ctx, 10); err != nil || n != 1 {
		t.Fatalf("purge: %d %v", n, err)
	}
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM jwt_refresh_tokens WHERE session_id=$1", claims.SessionID).Scan(&total); err != nil || total != 0 {
		t.Fatalf("cascade failure: %d %v", total, err)
	}
}

func TestPostgresLostResponseAndRevocationOutage(t *testing.T) {
	pg, other, db := stores(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := jwt.NewKeyring("EdDSA", map[string]crypto.PublicKey{"k": pub})
	if err != nil {
		t.Fatal(err)
	}
	cfg := jwt.DefaultConfig("issuer", "api")
	cfg.TrustProfileID = "test-domain"
	cfg.ActiveKID = "k"
	cfg.RevocationMode = jwt.Online
	newService := func(s jwt.Store) *jwt.Service {
		t.Helper()
		v, e := jwt.New(cfg, jwt.WithKeys(ring), jwt.WithSigner(priv), jwt.WithStore(s), jwt.WithSubjectValidator(jwt.SubjectValidatorFunc(func(context.Context, string) error { return nil })))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	a, b := newService(pg), newService(other)
	p, err := a.IssuePair(ctx, "user")
	if err != nil {
		t.Fatal(err)
	}
	q, err := b.Rotate(ctx, p.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a committed rotation whose HTTP response never reached the client.
	if _, err = a.Rotate(ctx, p.RefreshToken); !errors.Is(err, jwt.ErrReplay) {
		t.Fatal(err)
	}
	if _, err = b.Verify(ctx, q.AccessToken); !errors.Is(err, jwt.ErrRevoked) {
		t.Fatal(err)
	}
	active, err := b.IssuePair(ctx, "user")
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Verify(ctx, active.AccessToken); !errors.Is(err, jwt.ErrUnavailable) {
		t.Fatal("revocation outage must fail closed", err)
	}
}
