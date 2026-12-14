package jwt_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jwt "github.com/abdulsalamalkhatib96/laravel-go-jwt"
	"github.com/abdulsalamalkhatib96/laravel-go-jwt/store/memory"
)

func TestSecurityRejectsWeakEd25519Keys(t *testing.T) {
	identity := make(ed25519.PublicKey, ed25519.PublicKeySize)
	identity[0] = 1
	for _, key := range []ed25519.PublicKey{identity, make(ed25519.PublicKey, 32), bytes.Repeat([]byte{255}, 32)} {
		if _, err := jwt.NewKeyring("EdDSA", map[string]crypto.PublicKey{"weak": key}); !errors.Is(err, jwt.ErrConfig) {
			t.Fatal("invalid or low-order public key accepted")
		}
	}
}

func TestSecurityTypedNilAndRequiredConfig(t *testing.T) {
	_, cfg, priv, ring, _ := fixture(t, "EdDSA", nil)
	var nilKeyring *jwt.Keyring
	var nilStore *memory.Store
	var nilValidator jwt.SubjectValidatorFunc
	for _, opt := range []jwt.Option{jwt.WithKeys(nilKeyring), jwt.WithStore(nilStore), jwt.WithSubjectValidator(nilValidator), jwt.WithSigner(ed25519.PrivateKey(nil)), nil} {
		if _, err := jwt.New(cfg, jwt.WithKeys(ring), opt); !errors.Is(err, jwt.ErrConfig) {
			t.Fatalf("invalid dependency accepted: %v", err)
		}
	}
	if _, err := jwt.New(cfg, jwt.WithKeys(ring), jwt.WithSigner(priv), jwt.WithStore(memory.New())); !errors.Is(err, jwt.ErrConfig) {
		t.Fatal("refresh issuer without subject validator accepted")
	}
	cfg.TrustProfileID = ""
	if _, err := jwt.New(cfg, jwt.WithKeys(ring), jwt.WithSigner(priv)); !errors.Is(err, jwt.ErrConfig) {
		t.Fatal("local issuer without explicit profile accepted")
	}
}

func TestSecurityCredentialRedaction(t *testing.T) {
	p := jwt.Pair{AccessToken: "secret-access-fixture", RefreshToken: "secret-refresh-fixture"}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("token", "pair", p, "response", p.Response())
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{fmt.Sprintf("%v %+v %#v", p, p, p), string(raw), buf.String(), fmt.Sprintf("%+v %#v", p.Response(), p.Response())} {
		if strings.Contains(value, p.AccessToken) || strings.Contains(value, p.RefreshToken) {
			t.Fatal("credential exposed by default serialization or logging")
		}
	}
	response, err := json.Marshal(p.Response())
	if err != nil || !bytes.Contains(response, []byte(p.AccessToken)) || !bytes.Contains(response, []byte(p.RefreshToken)) {
		t.Fatal("explicit credential response is broken")
	}
}

func TestSecurityProfileAndPolicyIsolation(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	a, cfg, priv, ring, now := fixture(t, "EdDSA", store)
	pair, err := a.IssuePair(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	claims := mustClaims(t, a, pair.AccessToken)
	for _, modify := range []func(*jwt.Config){
		func(c *jwt.Config) { c.TrustProfileID = "different-domain" },
		func(c *jwt.Config) { c.RevocationMode = jwt.ExpiryOnly },
		func(c *jwt.Config) { c.AccessTTL += time.Minute },
	} {
		other := cfg
		modify(&other)
		b, err := jwt.New(other, jwt.WithKeys(ring), jwt.WithSigner(priv), jwt.WithStore(store),
			jwt.WithSubjectValidator(jwt.SubjectValidatorFunc(func(context.Context, string) error { return nil })),
			jwt.WithClock(func() time.Time { return *now }))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = b.Verify(ctx, pair.AccessToken); !jwt.IsCredentialError(err) {
			t.Fatal("cross-domain access accepted")
		}
		if _, err = b.Rotate(ctx, pair.RefreshToken); !errors.Is(err, jwt.ErrInvalid) {
			t.Fatal("cross-domain refresh accepted")
		}
		if err = b.RevokeSession(ctx, claims.SessionID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = a.Verify(ctx, pair.AccessToken); err != nil {
		t.Fatal("other profile revoked the family")
	}
}

func TestSecuritySubjectRevocationAndRefreshQuota(t *testing.T) {
	ctx := context.Background()
	_, cfg, priv, ring, now := fixture(t, "EdDSA", nil)
	cfg.RevocationMode = jwt.Online
	cfg.MaxRefreshRotations = 1
	store := memory.New()
	var disabled, outage atomic.Bool
	s, err := jwt.New(cfg, jwt.WithKeys(ring), jwt.WithSigner(priv), jwt.WithStore(store),
		jwt.WithClock(func() time.Time { return *now }),
		jwt.WithSubjectValidator(jwt.SubjectValidatorFunc(func(_ context.Context, subject string) error {
			if outage.Load() {
				return errors.New("validator unavailable")
			}
			if subject == "alice" && disabled.Load() {
				return jwt.ErrRevoked
			}
			return nil
		})))
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.IssuePair(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.IssuePair(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	id := mustClaims(t, s, p.AccessToken).SessionID
	if err := s.RevokeSessionForSubject(ctx, "bob", id); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Verify(ctx, p.AccessToken); err != nil {
		t.Fatal("other subject revoked Alice")
	}
	outage.Store(true)
	if _, err = s.Rotate(ctx, p.RefreshToken); !errors.Is(err, jwt.ErrUnavailable) {
		t.Fatal("validator outage must fail closed")
	}
	outage.Store(false)
	q, err := s.Rotate(ctx, p.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Rotate(ctx, q.RefreshToken); !errors.Is(err, jwt.ErrRefreshLimit) {
		t.Fatal("rotation quota not enforced")
	}
	disabled.Store(true)
	if _, err = s.Rotate(ctx, q.RefreshToken); !errors.Is(err, jwt.ErrRevoked) {
		t.Fatal("disabled account refreshed")
	}
	if _, err = s.IssuePair(ctx, "alice"); !errors.Is(err, jwt.ErrRevoked) {
		t.Fatal("disabled account issued a pair")
	}
	disabled.Store(false)
	if _, err = s.Rotate(ctx, q.RefreshToken); !errors.Is(err, jwt.ErrRevoked) {
		t.Fatal("disabled family resurrected after reactivation")
	}
	for i := 0; i < 2; i++ {
		if _, err = s.IssuePair(ctx, "alice"); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.RevokeSubjectSessions(ctx, "alice"); err != nil || n != 2 {
		t.Fatalf("bulk revocation failed: n=%d err=%v", n, err)
	}
	if _, err = s.Verify(ctx, other.AccessToken); err != nil {
		t.Fatal("bulk revocation affected unrelated subject")
	}
}

type advancingKeys struct {
	ring *jwt.Keyring
	tick func()
}

func (k advancingKeys) Lookup(ctx context.Context, kid string) (crypto.PublicKey, error) {
	k.tick()
	return k.ring.Lookup(ctx, kid)
}

func TestSecurityRechecksExpiryAfterKeyLookup(t *testing.T) {
	ctx := context.Background()
	s, cfg, _, ring, now := fixture(t, "EdDSA", nil)
	token, expiry, err := s.IssueAccess(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	v, err := jwt.New(cfg, jwt.WithKeys(advancingKeys{ring, func() { *now = expiry }}), jwt.WithClock(func() time.Time { return *now }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v.Verify(ctx, token); !errors.Is(err, jwt.ErrExpired) {
		t.Fatal("access accepted after expiry during key lookup")
	}
}

type deadlineKeys struct{}

func (deadlineKeys) Lookup(ctx context.Context, _ string) (crypto.PublicKey, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestSecurityOperationTimeout(t *testing.T) {
	s, cfg, _, _, now := fixture(t, "EdDSA", nil)
	raw, _, err := s.IssueAccess(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	cfg.OperationTimeout = 25 * time.Millisecond
	v, err := jwt.New(cfg, jwt.WithKeys(deadlineKeys{}), jwt.WithClock(func() time.Time { return *now }))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err = v.Verify(context.Background(), raw); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline not honored: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("deadline exceeded reasonable test allowance")
	}
}
