//go:build integration

package integration_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	jwt "github.com/abdulsalamalkhatib96/laravel-go-jwt"
)

// Exercise the documented online lifecycle through two independent pools.
// Only the aggregate timing and session counts may leave the test fixture.
func TestPostgresSessionLifecycle(t *testing.T) {
	first, second, db := stores(t)
	ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
	defer cancel()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := jwt.NewKeyring("EdDSA", map[string]crypto.PublicKey{"fixture": pub})
	if err != nil {
		t.Fatal(err)
	}
	cfg := jwt.DefaultConfig("fixture", "example")
	cfg.ActiveKID = "fixture"
	cfg.TrustProfileID = "lifecycle"
	cfg.RevocationMode = jwt.Online
	service := func(store jwt.Store) *jwt.Service {
		s, e := jwt.New(cfg, jwt.WithKeys(ring), jwt.WithSigner(priv), jwt.WithStore(store), jwt.WithSubjectValidator(jwt.SubjectValidatorFunc(func(context.Context, string) error { return nil })))
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	left, right := service(first), service(second)
	const workers, rounds = 8, 30
	elapsed := make([]time.Duration, workers*rounds)
	var wg sync.WaitGroup
	start := time.Now()
	for worker := 0; worker < workers; worker++ {
		wg.Go(func() {
			for n := 0; n < rounds; n++ {
				i := worker*rounds + n
				subject := fmt.Sprintf("fixture-%d", i)
				begin := time.Now()
				p, e := left.IssuePair(ctx, subject)
				if e != nil {
					t.Error("issue failed")
					return
				}
				a, e := right.Verify(ctx, p.AccessToken)
				if e != nil || a.Subject != subject {
					t.Error("unexpected issue result")
					return
				}
				q, e := right.Rotate(ctx, p.RefreshToken)
				if e != nil {
					t.Error("rotation failed")
					return
				}
				b, e := left.Verify(ctx, q.AccessToken)
				if e != nil || b.Subject != subject || b.SessionID != a.SessionID {
					t.Error("session mismatch")
					return
				}
				if e = left.RevokeSessionForSubject(ctx, subject, b.SessionID); e != nil {
					t.Error("revocation failed")
					return
				}
				if _, e = right.Verify(ctx, q.AccessToken); !errors.Is(e, jwt.ErrRevoked) {
					t.Error("revocation not observed")
					return
				}
				elapsed[i] = time.Since(begin)
			}
		})
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	wall := time.Since(start)
	var sessions, revoked, rotations int
	if e := db.QueryRowContext(ctx, "SELECT count(*),count(revoked_at) FROM jwt_sessions").Scan(&sessions, &revoked); e != nil {
		t.Fatal(e)
	}
	if e := db.QueryRowContext(ctx, "SELECT count(*) FROM jwt_refresh_tokens").Scan(&rotations); e != nil {
		t.Fatal(e)
	}
	if sessions != len(elapsed) || revoked != sessions || rotations != 2*sessions {
		t.Fatal("unexpected session or history counts", sessions, revoked, rotations)
	}
	var linked int
	if err := db.QueryRowContext(ctx, `SELECT count(DISTINCT s.id)
 FROM jwt_sessions s
 JOIN jwt_refresh_tokens first_token ON first_token.session_id=s.id
 JOIN jwt_refresh_tokens replacement ON replacement.session_id=s.id AND replacement.id=first_token.replaced_by
 WHERE first_token.consumed_at IS NOT NULL AND replacement.consumed_at IS NULL AND replacement.replaced_by IS NULL`).Scan(&linked); err != nil {
		t.Fatal(err)
	}
	if linked != sessions {
		t.Fatalf("linked session count %d, expected %d", linked, sessions)
	}
	tested, err := left.IssuePair(ctx, "replay-test")
	if err != nil {
		t.Fatal(err)
	}
	successor, err := right.Rotate(ctx, tested.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	blocked, err := jwt.New(cfg, jwt.WithKeys(ring), jwt.WithSigner(priv), jwt.WithStore(first), jwt.WithSubjectValidator(jwt.SubjectValidatorFunc(func(context.Context, string) error {
		t.Error("known replay reached the validator")
		return jwt.ErrUnavailable
	})))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = blocked.Rotate(ctx, tested.RefreshToken); !errors.Is(err, jwt.ErrReplay) {
		t.Fatalf("expected durable replay: %v", err)
	}
	if _, err = right.Verify(ctx, successor.AccessToken); !errors.Is(err, jwt.ErrRevoked) {
		t.Fatalf("successor still active: %v", err)
	}
	slices.Sort(elapsed)
	t.Logf("online sessions=%d workers=%d p95=%s lifecycles_per_second=%.1f", sessions, workers, elapsed[(sessions*95+99)/100-1], float64(sessions)/wall.Seconds())
}
