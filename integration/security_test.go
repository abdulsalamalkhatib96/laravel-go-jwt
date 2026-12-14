//go:build integration

package integration_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	jwt "github.com/abdulsalamalkhatib96/laravel-go-jwt"
)

func TestPostgresSecurityOwnershipQuotaAndDeadline(t *testing.T) {
	pg, second, db := stores(t)
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := jwt.NewKeyring("EdDSA", map[string]crypto.PublicKey{"k": pub})
	if err != nil {
		t.Fatal(err)
	}
	cfg := jwt.DefaultConfig("issuer", "api")
	cfg.TrustProfileID = "security-integration"
	cfg.ActiveKID = "k"
	cfg.RevocationMode = jwt.Online
	cfg.MaxRefreshRotations = 1
	var disabled atomic.Bool
	validator := jwt.SubjectValidatorFunc(func(_ context.Context, subject string) error {
		if subject == "alice" && disabled.Load() {
			return jwt.ErrRevoked
		}
		return nil
	})
	newService := func(c jwt.Config, store jwt.Store) *jwt.Service {
		t.Helper()
		s, err := jwt.New(c, jwt.WithStore(store), jwt.WithKeys(ring), jwt.WithSigner(priv), jwt.WithSubjectValidator(validator))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	a := newService(cfg, pg)
	p, err := a.IssuePair(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := a.Verify(ctx, p.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := a.IssuePair(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	foreign := cfg
	foreign.TrustProfileID = "foreign-domain"
	isolated := newService(foreign, second)
	if _, err := isolated.Rotate(ctx, p.RefreshToken); !errors.Is(err, jwt.ErrInvalid) {
		t.Fatal("same issuer/audience but foreign trust domain rotated session")
	}
	if err := a.RevokeSessionForSubject(ctx, "bob", claims.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Verify(ctx, p.AccessToken); err != nil {
		t.Fatal("wrong subject revoked the session")
	}
	// A real row lock must not allow an unbounded wait or consume a token
	// after its operation has timed out.
	lockCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := db.BeginTx(lockCtx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var locked string
	if err := tx.QueryRowContext(lockCtx, "SELECT id FROM jwt_sessions WHERE id=$1 FOR UPDATE", claims.SessionID).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	short := cfg
	short.OperationTimeout = 100 * time.Millisecond
	b := newService(short, second)
	start := time.Now()
	if _, err := b.Rotate(ctx, p.RefreshToken); err == nil {
		t.Fatal("rotation unexpectedly succeeded under held row lock")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("operation deadline not enforced")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	q, err := a.Rotate(ctx, p.RefreshToken)
	if err != nil {
		t.Fatal("timed-out operation consumed a valid token", err)
	}
	if _, err := a.Rotate(ctx, q.RefreshToken); !errors.Is(err, jwt.ErrRefreshLimit) {
		t.Fatal("rotation quota not enforced", err)
	}
	disabled.Store(true)
	if _, err := a.Rotate(ctx, q.RefreshToken); !errors.Is(err, jwt.ErrRevoked) {
		t.Fatal("disabled subject refreshed", err)
	}
	disabled.Store(false)
	if _, err := a.Rotate(ctx, q.RefreshToken); !errors.Is(err, jwt.ErrRevoked) {
		t.Fatal("revoked family resurrected", err)
	}
	for i := 0; i < 2; i++ {
		if _, err := a.IssuePair(ctx, "alice"); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := a.RevokeSubjectSessions(ctx, "alice"); n != 2 || err != nil {
		t.Fatalf("bulk revocation: count=%d err=%v", n, err)
	}
	if _, err := a.Verify(ctx, bob.AccessToken); err != nil {
		t.Fatal("bulk revocation affected Bob")
	}
}
