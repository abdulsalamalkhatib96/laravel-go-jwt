package jwt_test

import (
	"context"
	"crypto"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	jwt "github.com/abdulsalamalkhatib96/laravel-go-jwt"
	"github.com/abdulsalamalkhatib96/laravel-go-jwt/store/memory"
)

type lockObserver struct {
	jwt.Store
	inRotation atomic.Bool
}

func (s *lockObserver) Rotate(ctx context.Context, profile string, h [32]byte, clock func() time.Time, next func(jwt.Session, time.Time) (jwt.RefreshToken, error)) error {
	s.inRotation.Store(true)
	defer s.inRotation.Store(false)
	return s.Store.Rotate(ctx, profile, h, clock, next)
}

type checkingKeys struct {
	ring  *jwt.Keyring
	store *lockObserver
	fail  atomic.Bool
}

func (k *checkingKeys) Lookup(ctx context.Context, kid string) (crypto.PublicKey, error) {
	if k.store.inRotation.Load() || k.fail.Load() {
		return nil, jwt.ErrUnavailable
	}
	return k.ring.Lookup(ctx, kid)
}

func TestNoExternalLookupUnderRotationLockAndReplayDuringOutage(t *testing.T) {
	ctx := context.Background()
	_, cfg, priv, ring, now := fixture(t, "EdDSA", nil)
	cfg.RevocationMode = jwt.Online
	store := &lockObserver{Store: memory.New()}
	keys := &checkingKeys{ring: ring, store: store}
	s, err := jwt.New(cfg, jwt.WithStore(store), jwt.WithKeys(keys), jwt.WithSigner(priv),
		jwt.WithClock(func() time.Time { return *now }),
		jwt.WithSubjectValidator(jwt.SubjectValidatorFunc(func(context.Context, string) error {
			if store.inRotation.Load() {
				return jwt.ErrUnavailable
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
	q, err := s.Rotate(ctx, p.RefreshToken)
	if err != nil {
		t.Fatal("external dependency called while rotation lock was active", err)
	}
	keys.fail.Store(true)
	if _, err = s.Rotate(ctx, p.RefreshToken); !errors.Is(err, jwt.ErrReplay) {
		t.Fatal("signer outage suppressed durable replay revocation", err)
	}
	keys.fail.Store(false)
	if _, err = s.Verify(ctx, q.AccessToken); !errors.Is(err, jwt.ErrRevoked) {
		t.Fatal("replay did not revoke the family", err)
	}
}

type advancingStore struct {
	jwt.Store
	advance func()
}

func (s advancingStore) Check(ctx context.Context, profile, sid, subject string, clock func() time.Time) (time.Time, error) {
	expires, err := s.Store.Check(ctx, profile, sid, subject, clock)
	s.advance()
	return expires, err
}

func TestExpiryAfterRevocationStoreReturns(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	a, cfg, _, ring, now := fixture(t, "EdDSA", store)
	p, err := a.IssuePair(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	v, err := jwt.New(cfg, jwt.WithKeys(ring), jwt.WithStore(advancingStore{Store: store, advance: func() { *now = p.AccessExpiresAt }}),
		jwt.WithClock(func() time.Time { return *now }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(ctx, p.AccessToken); !errors.Is(err, jwt.ErrExpired) {
		t.Fatal("access accepted after store latency crossed expiry", err)
	}
}
