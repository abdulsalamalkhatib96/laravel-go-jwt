package laravel_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"testing"
	"time"

	jwt "github.com/abdulsalamalkhatib96/laravel-go-jwt"
	adapter "github.com/abdulsalamalkhatib96/laravel-go-jwt/laravel"
	framework "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

type User struct{ ID string }

func (u User) AuthIdentifier() string    { return u.ID }
func (u User) AuthPassword() string      { return "" }
func (u User) AuthRememberToken() string { return "" }

func TestNativeViaGuard(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := jwt.NewKeyring("EdDSA", map[string]crypto.PublicKey{"k": pub})
	if err != nil {
		t.Fatal(err)
	}
	cfg := jwt.DefaultConfig("issuer", "api")
	cfg.TrustProfileID = "test-domain"
	cfg.ActiveKID = "k"
	cfg.ClockSkew = 0
	now := time.Now().UTC()
	s, err := jwt.New(cfg, jwt.WithKeys(keys), jwt.WithSigner(priv), jwt.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	issue := func(subject string) string {
		t.Helper()
		raw, _, err := s.IssueAccess(ctx, subject)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	good, disabled, outage := issue("active"), issue("disabled"), issue("outage")
	expired, _, err := s.IssueAccess(ctx, "active")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(cfg.AccessTTL)
	good = issue("active")
	disabled = issue("disabled")
	outage = issue("outage")
	cfg.Audience = "other"
	other, err := jwt.New(cfg, jwt.WithKeys(keys), jwt.WithSigner(priv), jwt.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	wrong, _, err := other.IssueAccess(ctx, "active")
	if err != nil {
		t.Fatal(err)
	}
	resolver := jwt.ResolverFunc[User](func(_ context.Context, sub string) (*User, error) {
		switch sub {
		case "active":
			return &User{ID: sub}, nil
		case "outage":
			return nil, errors.New("database offline")
		default:
			return nil, nil
		}
	})
	app := framework.Options{Routes: framework.Routes{API: func(route *routing.Router, _ *config.Config) {
		route.Middleware(auth.Via(adapter.Guard(s, resolver))).Get("/me", func(r *web.Request) *web.Response {
			user := auth.User[User](r.Context())
			return web.Text(user.ID)
		})
	}}}
	client := laraveltest.New(t, app)
	client.GetJSON("/api/me").AssertStatus(http.StatusUnauthorized)
	client.WithToken(good).GetJSON("/api/me").AssertOK().AssertSee("active")
	for _, raw := range []string{"invalid", wrong, expired, disabled} {
		client.WithToken(raw).GetJSON("/api/me").AssertStatus(http.StatusUnauthorized)
	}
	client.WithToken(outage).GetJSON("/api/me").AssertStatus(http.StatusServiceUnavailable)
}
