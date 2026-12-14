package jwt_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jwt "github.com/abdulsalamalkhatib96/laravel-go-jwt"
	"github.com/abdulsalamalkhatib96/laravel-go-jwt/store/memory"
	jose "github.com/golang-jwt/jwt/v5"
)

func fixture(t testing.TB, algorithm string, store jwt.Store) (*jwt.Service, jwt.Config, crypto.PrivateKey, *jwt.Keyring, *time.Time) {
	t.Helper()
	var pub crypto.PublicKey
	var priv crypto.PrivateKey
	var err error
	if algorithm == "RS256" {
		k, e := rsa.GenerateKey(rand.Reader, 2048)
		if e != nil {
			t.Fatal(e)
		}
		priv, pub = k, &k.PublicKey
	} else {
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg := jwt.DefaultConfig("https://issuer.example", "api")
	cfg.TrustProfileID = "test-domain"
	cfg.Algorithm, cfg.ActiveKID, cfg.ClockSkew = algorithm, "k1", 0
	now := time.Unix(1900000000, 0).UTC()
	ring, err := jwt.NewKeyring(algorithm, map[string]crypto.PublicKey{"k1": pub})
	if err != nil {
		t.Fatal(err)
	}
	opts := []jwt.Option{jwt.WithKeys(ring), jwt.WithSigner(priv), jwt.WithClock(func() time.Time { return now })}
	if store != nil {
		cfg.RevocationMode = jwt.Online
		opts = append(opts, jwt.WithStore(store), jwt.WithSubjectValidator(jwt.SubjectValidatorFunc(func(context.Context, string) error { return nil })))
	}
	s, err := jwt.New(cfg, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return s, cfg, priv, ring, &now
}

func TestAlgorithmsAndVerifierOnly(t *testing.T) {
	for _, alg := range []string{"EdDSA", "RS256"} {
		t.Run(alg, func(t *testing.T) {
			s, cfg, _, ring, now := fixture(t, alg, nil)
			ctx := context.Background()
			raw, exp, err := s.IssueAccess(ctx, "user-7")
			if err != nil {
				t.Fatal(err)
			}
			cfg.ActiveKID = ""
			v, err := jwt.New(cfg, jwt.WithKeys(ring), jwt.WithClock(func() time.Time { return *now }))
			if err != nil {
				t.Fatal(err)
			}
			c, err := v.Verify(ctx, raw)
			if err != nil || c.Subject != "user-7" || c.SessionID == "" || c.TokenID == "" || !c.ExpiresAt.Equal(exp) {
				t.Fatalf("claims: %+v, error: %v", c, err)
			}
			if _, _, err = v.IssueAccess(ctx, "user-7"); !errors.Is(err, jwt.ErrDisabled) {
				t.Fatal(err)
			}
			*now = exp
			if _, err = v.Verify(ctx, raw); !errors.Is(err, jwt.ErrExpired) {
				t.Fatal(err)
			}
		})
	}
}

func TestWrongProfilesAndHostileClaims(t *testing.T) {
	s, cfg, priv, ring, now := fixture(t, "EdDSA", nil)
	ctx := context.Background()
	valid, _, err := s.IssueAccess(ctx, "u")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(valid, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	base := func() jose.MapClaims {
		var claims jose.MapClaims
		if err := json.Unmarshal(payload, &claims); err != nil {
			t.Fatal(err)
		}
		return claims
	}
	for _, name := range []string{"issuer", "audience", "expiry", "missing nbf", "future iat", "long ttl", "numeric string", "missing subject", "unknown kid", "wrong typ", "crit", "jku", "none", "wrong key", "duplicate claim", "duplicate header", "oversized", "fractional exp", "missing profile", "wrong profile"} {
		t.Run(name, func(t *testing.T) {
			m := base()
			token := jose.NewWithClaims(jose.SigningMethodEdDSA, m)
			token.Header["kid"], token.Header["typ"] = "k1", cfg.Type
			key := priv
			switch name {
			case "issuer":
				m["iss"] = "https://other.example"
			case "audience":
				m["aud"] = "other"
			case "expiry":
				m["exp"] = now.Unix()
			case "missing nbf":
				delete(m, "nbf")
			case "future iat":
				m["iat"] = now.Add(time.Minute).Unix()
			case "long ttl":
				m["exp"] = now.Add(time.Hour).Unix()
			case "numeric string":
				m["exp"] = "1900000001"
			case "fractional exp":
				m["exp"] = float64(now.Unix()) + 1.25
			case "missing subject":
				delete(m, "sub")
			case "missing profile":
				delete(m, "urn:laravel-go-jwt:profile")
			case "wrong profile":
				m["urn:laravel-go-jwt:profile"] = "another-domain"
			case "unknown kid":
				token.Header["kid"] = "missing"
			case "wrong typ":
				token.Header["typ"] = "JWT"
			case "crit":
				token.Header["crit"] = []string{"example"}
			case "jku":
				token.Header["jku"] = "https://other.example"
			case "none":
				token.Method = jose.SigningMethodNone
				token.Header["alg"] = "none"
				key = jose.UnsafeAllowNoneSignatureType
			case "wrong key":
				_, k, e := ed25519.GenerateKey(rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				key = k
			}
			raw, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}
			parts := strings.Split(raw, ".")
			switch name {
			case "duplicate claim":
				parts[1] = base64.RawURLEncoding.EncodeToString([]byte("{\"sub\":\"a\",\"sub\":\"b\"}"))
				raw = strings.Join(parts, ".")
			case "duplicate header":
				parts[0] = base64.RawURLEncoding.EncodeToString([]byte("{\"alg\":\"EdDSA\",\"alg\":\"none\",\"kid\":\"k1\",\"typ\":\"at+jwt\"}"))
				raw = strings.Join(parts, ".")
			case "oversized":
				raw = strings.Repeat("a", cfg.MaxTokenBytes+1)
			}
			if _, err = s.Verify(ctx, raw); !jwt.IsCredentialError(err) {
				t.Fatalf("expected credential error, got %v", err)
			}
		})
	}
	cfg.Audience = "another"
	v, err := jwt.New(cfg, jwt.WithKeys(ring))
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := s.IssueAccess(ctx, "u")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v.Verify(ctx, raw); err == nil {
		t.Fatal("cross-profile acceptance")
	}
}

func TestReplayCommitsAndSingleTransition(t *testing.T) {
	store := memory.New()
	s, cfg, priv, ring, now := fixture(t, "EdDSA", store)
	ctx := context.Background()
	second, err := jwt.New(cfg, jwt.WithSigner(priv), jwt.WithKeys(ring), jwt.WithStore(store), jwt.WithSubjectValidator(jwt.SubjectValidatorFunc(func(context.Context, string) error { return nil })), jwt.WithClock(func() time.Time { return *now }))
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.IssuePair(ctx, "u")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Verify(ctx, p.AccessToken); err != nil {
		t.Fatal(err)
	}
	type result struct {
		pair jwt.Pair
		err  error
	}
	out := make(chan result, 2)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, service := range []*jwt.Service{s, second} {
		wg.Add(1)
		go func(s *jwt.Service) {
			defer wg.Done()
			<-start
			p, e := s.Rotate(ctx, p.RefreshToken)
			out <- result{p, e}
		}(service)
	}
	close(start)
	wg.Wait()
	close(out)
	success, replay := 0, 0
	var winner jwt.Pair
	for r := range out {
		if r.err == nil {
			success++
			winner = r.pair
		} else if errors.Is(r.err, jwt.ErrReplay) {
			replay++
		} else {
			t.Fatal(r.err)
		}
	}
	if success != 1 || replay != 1 {
		t.Fatalf("success=%d replay=%d", success, replay)
	}
	if _, err = s.Verify(ctx, winner.AccessToken); !errors.Is(err, jwt.ErrRevoked) {
		t.Fatal(err)
	}
	if _, err = s.Rotate(ctx, winner.RefreshToken); !errors.Is(err, jwt.ErrRevoked) {
		t.Fatal(err)
	}
	if n, err := s.Purge(ctx, 100); err != nil || n != 0 {
		t.Fatalf("premature purge: %d %v", n, err)
	}
	*now = p.RefreshExpiresAt
	if n, err := s.Purge(ctx, 100); err != nil || n != 1 {
		t.Fatalf("purge: %d %v", n, err)
	}
}

type toggledKeys struct {
	ring   *jwt.Keyring
	failed atomic.Bool
}

func (k *toggledKeys) Lookup(ctx context.Context, kid string) (crypto.PublicKey, error) {
	if k.failed.Load() {
		return nil, jwt.ErrUnavailable
	}
	return k.ring.Lookup(ctx, kid)
}

func TestSigningRollbackAndCancellation(t *testing.T) {
	store := memory.New()
	_, cfg, priv, ring, now := fixture(t, "EdDSA", store)
	keys := &toggledKeys{ring: ring}
	s, err := jwt.New(cfg, jwt.WithKeys(keys), jwt.WithSigner(priv), jwt.WithStore(store), jwt.WithSubjectValidator(jwt.SubjectValidatorFunc(func(context.Context, string) error { return nil })), jwt.WithClock(func() time.Time { return *now }))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p, err := s.IssuePair(ctx, "u")
	if err != nil {
		t.Fatal(err)
	}
	keys.failed.Store(true)
	if _, err = s.Rotate(ctx, p.RefreshToken); !errors.Is(err, jwt.ErrUnavailable) {
		t.Fatal(err)
	}
	keys.failed.Store(false)
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = s.Rotate(cctx, p.RefreshToken); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	q, err := s.Rotate(ctx, p.RefreshToken)
	if err != nil || q.RefreshToken == p.RefreshToken {
		t.Fatal("valid token lost after rollback", err)
	}
	if err = s.RevokeSession(ctx, mustClaims(t, s, q.AccessToken).SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Verify(ctx, q.AccessToken); !errors.Is(err, jwt.ErrRevoked) {
		t.Fatal(err)
	}
}

func mustClaims(t *testing.T, s *jwt.Service, raw string) jwt.Claims {
	t.Helper()
	c, e := s.Verify(context.Background(), raw)
	if e != nil {
		t.Fatal(e)
	}
	return c
}

func TestExpiryOnlyLogout(t *testing.T) {
	_, cfg, priv, ring, now := fixture(t, "EdDSA", nil)
	store := memory.New()
	s, err := jwt.New(cfg, jwt.WithKeys(ring), jwt.WithSigner(priv), jwt.WithStore(store), jwt.WithSubjectValidator(jwt.SubjectValidatorFunc(func(context.Context, string) error { return nil })), jwt.WithClock(func() time.Time { return *now }))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p, err := s.IssuePair(ctx, "u")
	if err != nil {
		t.Fatal(err)
	}
	c := mustClaims(t, s, p.AccessToken)
	if err = s.RevokeSession(ctx, c.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Verify(ctx, p.AccessToken); err != nil {
		t.Fatal("expiry-only must not imply immediate revocation", err)
	}
	if _, err = s.Rotate(ctx, p.RefreshToken); !errors.Is(err, jwt.ErrRevoked) {
		t.Fatal(err)
	}
}

func TestBearer(t *testing.T) {
	for _, v := range [][]string{nil, {"Bearer "}, {"Bearer abc", "Bearer def"}, {"Bearer  abc"}, {"Bearer abc,def"}, {"Basic abc"}, {"Bearer abc\n"}, {"Bearer a\tb"}} {
		if _, err := jwt.Bearer(v, 8192); !errors.Is(err, jwt.ErrInvalid) {
			t.Fatalf("accepted %q", v)
		}
	}
	if raw, err := jwt.Bearer([]string{"bEaReR abc"}, 8192); err != nil || raw != "abc" {
		t.Fatal(raw, err)
	}
}

func FuzzVerify(f *testing.F) {
	s, _, _, _, _ := fixture(f, "EdDSA", nil)
	raw, _, err := s.IssueAccess(context.Background(), "u")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add("a.b.c")
	f.Add("")
	f.Add(strings.Repeat("x", 9000))
	f.Fuzz(func(t *testing.T, raw string) { _, _ = s.Verify(context.Background(), raw) })
}

func BenchmarkVerify(b *testing.B) {
	for _, alg := range []string{"EdDSA", "RS256"} {
		b.Run(alg, func(b *testing.B) {
			s, _, _, _, _ := fixture(b, alg, nil)
			raw, _, err := s.IssueAccess(context.Background(), "u")
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err = s.Verify(context.Background(), raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestCrossProfileIsolation(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	a, cfg, priv, ring, now := fixture(t, "EdDSA", store)
	cfg.Audience = "another-api"
	b, err := jwt.New(cfg, jwt.WithKeys(ring), jwt.WithSigner(priv), jwt.WithStore(store), jwt.WithSubjectValidator(jwt.SubjectValidatorFunc(func(context.Context, string) error { return nil })), jwt.WithClock(func() time.Time { return *now }))
	if err != nil {
		t.Fatal(err)
	}
	pair, err := a.IssuePair(ctx, "user")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := a.Verify(ctx, pair.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.Rotate(ctx, pair.RefreshToken); !errors.Is(err, jwt.ErrInvalid) {
		t.Fatalf("cross-profile refresh: %v", err)
	}
	if err = b.RevokeSession(ctx, claims.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Verify(ctx, pair.AccessToken); err != nil {
		t.Fatalf("cross-profile revoke changed family: %v", err)
	}
	if _, err = a.Rotate(ctx, pair.RefreshToken); err != nil {
		t.Fatal(err)
	}
}
