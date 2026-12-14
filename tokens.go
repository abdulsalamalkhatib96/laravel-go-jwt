package jwt

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"log/slog"
	"time"

	jose "github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	Subject, Issuer, TokenID, SessionID string
	Audience                            []string
	ExpiresAt, IssuedAt, NotBefore      time.Time
	SessionExpiresAt                    time.Time
}

// Pair intentionally excludes credentials from default JSON and log formatting.
// Use Response explicitly when producing an authenticated token endpoint response.
type Pair struct {
	AccessToken                       string `json:"-"`
	RefreshToken                      string `json:"-"`
	AccessExpiresAt, RefreshExpiresAt time.Time
}

func (p Pair) String() string   { return "jwt.Pair{credentials: [REDACTED]}" }
func (p Pair) GoString() string { return p.String() }
func (p Pair) LogValue() slog.Value {
	return slog.GroupValue(slog.String("credentials", "[REDACTED]"),
		slog.Time("access_expires_at", p.AccessExpiresAt), slog.Time("refresh_expires_at", p.RefreshExpiresAt))
}

// TokenResponse is deliberately serializable. Never log or persist the response.
type TokenResponse struct {
	AccessToken      string    `json:"access_token"`
	RefreshToken     string    `json:"refresh_token"`
	AccessExpiresAt  time.Time `json:"access_expires_at"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
}

func (p Pair) Response() TokenResponse {
	return TokenResponse{p.AccessToken, p.RefreshToken, p.AccessExpiresAt, p.RefreshExpiresAt}
}

func (TokenResponse) String() string         { return "jwt.TokenResponse{credentials: [REDACTED]}" }
func (r TokenResponse) GoString() string     { return r.String() }
func (r TokenResponse) LogValue() slog.Value { return slog.StringValue(r.String()) }

type SubjectResolver[T any] interface {
	Resolve(context.Context, string) (*T, error)
}

type ResolverFunc[T any] func(context.Context, string) (*T, error)

func (f ResolverFunc[T]) Resolve(ctx context.Context, subject string) (*T, error) {
	return f(ctx, subject)
}

func randomID() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", ErrUnavailable
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func (s *Service) now() time.Time { return s.clock().UTC().Truncate(time.Second) }

// prepareSigner may consult a remote source. Call it before a store transaction.
func (s *Service) prepareSigner(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.signer == nil {
		return ErrDisabled
	}
	key, err := s.keys.Lookup(ctx, s.cfg.ActiveKID)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || !validPublic(s.cfg.Algorithm, key) {
		return ErrUnavailable
	}
	var pub crypto.PublicKey
	switch k := s.signer.(type) {
	case ed25519.PrivateKey:
		pub = k.Public()
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	}
	if !sameKey(pub, key) {
		return ErrUnavailable
	}
	return nil
}

// signPrepared performs local signing only. No key-provider or network access
// is allowed under a session-family lock.
func (s *Service) signPrepared(ctx context.Context, subject, sid string, now, limit time.Time) (string, time.Time, error) {
	if err := ctx.Err(); err != nil {
		return "", time.Time{}, err
	}
	if !identifier(subject, 512) || !identifier(sid, 128) {
		return "", time.Time{}, ErrInvalid
	}
	exp := now.Add(s.cfg.AccessTTL)
	if !limit.IsZero() && limit.Before(exp) {
		exp = limit
	}
	if !now.Before(exp) {
		return "", time.Time{}, ErrExpired
	}
	id, err := randomID()
	if err != nil {
		return "", time.Time{}, err
	}
	method := jose.SigningMethodEdDSA
	var token *jose.Token
	c := jose.MapClaims{"iss": s.cfg.Issuer, "aud": []string{s.cfg.Audience}, "sub": subject,
		"jti": id, "sid": sid, "iat": now.Unix(), "nbf": now.Unix(), "exp": exp.Unix()}
	c[profileClaim] = s.profile
	if s.cfg.Algorithm == "RS256" {
		token = jose.NewWithClaims(jose.SigningMethodRS256, c)
	} else {
		token = jose.NewWithClaims(method, c)
	}
	token.Header["kid"] = s.cfg.ActiveKID
	token.Header["typ"] = s.cfg.Type
	raw, err := token.SignedString(s.signer)
	if err != nil {
		return "", time.Time{}, ErrUnavailable
	}
	if len(raw) > s.cfg.MaxTokenBytes {
		return "", time.Time{}, ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return "", time.Time{}, err
	}
	return raw, exp, nil
}

// IssueAccess issues a standalone token only in expiry-only mode.
func (s *Service) IssueAccess(ctx context.Context, subject string) (string, time.Time, error) {
	ctx, cancel := s.OperationContext(ctx)
	defer cancel()
	if s == nil || s.cfg.RevocationMode != ExpiryOnly {
		return "", time.Time{}, ErrDisabled
	}
	if err := s.validateSubject(ctx, subject); err != nil {
		return "", time.Time{}, err
	}
	if err := s.prepareSigner(ctx); err != nil {
		return "", time.Time{}, err
	}
	sid, err := randomID()
	if err != nil {
		return "", time.Time{}, err
	}
	return s.signPrepared(ctx, subject, sid, s.now(), time.Time{})
}

func (s *Service) Verify(ctx context.Context, raw string) (Claims, error) {
	ctx, cancel := s.OperationContext(ctx)
	defer cancel()
	if s == nil || nilLike(s.keys) {
		return Claims{}, ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return Claims{}, err
	}
	payload, kid, err := preflight(raw, s.cfg)
	if err != nil {
		return Claims{}, err
	}
	parsed, err := jose.Parse(raw, func(t *jose.Token) (any, error) {
		key, err := s.keys.Lookup(ctx, kid)
		if err != nil {
			if errors.Is(err, ErrUnknownKey) {
				return nil, ErrUnknownKey
			}
			return nil, ErrUnavailable
		}
		if !validPublic(s.cfg.Algorithm, key) {
			return nil, ErrUnavailable
		}
		return key, nil
	}, jose.WithValidMethods([]string{s.cfg.Algorithm}), jose.WithStrictDecoding(),
		jose.WithIssuer(s.cfg.Issuer), jose.WithAudience(s.cfg.Audience), jose.WithExpirationRequired(),
		jose.WithIssuedAt(), jose.WithTimeFunc(s.now),
		jose.WithLeeway(s.cfg.ClockSkew), jose.WithJSONNumber())
	if err != nil {
		if ctx.Err() != nil {
			return Claims{}, ctx.Err()
		}
		switch {
		case errors.Is(err, ErrUnavailable):
			return Claims{}, ErrUnavailable
		case errors.Is(err, ErrUnknownKey):
			return Claims{}, ErrUnknownKey
		case errors.Is(err, jose.ErrTokenExpired):
			return Claims{}, ErrExpired
		default:
			return Claims{}, ErrInvalid
		}
	}
	if parsed == nil || !parsed.Valid {
		return Claims{}, ErrInvalid
	}
	c, err := s.claims(payload, s.now())
	if err != nil {
		return Claims{}, err
	}
	if s.cfg.RevocationMode == Online {
		expiry, err := s.store.Check(ctx, s.profile, c.SessionID, c.Subject, s.now)
		if err != nil {
			return Claims{}, storeError(err)
		}
		c.SessionExpiresAt = expiry
	}
	if err := s.CheckFresh(ctx, c); err != nil {
		return Claims{}, err
	}
	return c, nil
}

// CheckFresh rechecks time after slow dependencies. It is not signature
// verification; use it only with Claims returned by Verify on this service.
func (s *Service) CheckFresh(ctx context.Context, c Claims) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.clock == nil {
		return ErrConfig
	}
	now := s.now()
	if c.ExpiresAt.IsZero() || !now.Before(c.ExpiresAt.Add(s.cfg.ClockSkew)) ||
		(s.cfg.RevocationMode == Online && (c.SessionExpiresAt.IsZero() || !now.Before(c.SessionExpiresAt))) {
		return ErrExpired
	}
	return nil
}

const profileClaim = "urn:laravel-go-jwt:profile"

func (s *Service) claims(m map[string]any, now time.Time) (Claims, error) {
	if value, exists := m[profileClaim]; s.cfg.TrustProfileID != "" {
		if value != s.profile {
			return Claims{}, ErrInvalid
		}
	} else if exists {
		return Claims{}, ErrInvalid
	}
	c := Claims{}
	c.Subject, _ = m["sub"].(string)
	c.Issuer, _ = m["iss"].(string)
	c.TokenID, _ = m["jti"].(string)
	c.SessionID, _ = m["sid"].(string)
	if !identifier(c.Subject, 512) || c.Issuer != s.cfg.Issuer || !identifier(c.TokenID, 128) ||
		(s.cfg.RequireSessionID && !identifier(c.SessionID, 128)) {
		return Claims{}, ErrInvalid
	}
	if sid, exists := m["sid"]; exists {
		if _, ok := sid.(string); !ok || !identifier(c.SessionID, 128) {
			return Claims{}, ErrInvalid
		}
	}
	switch a := m["aud"].(type) {
	case string:
		c.Audience = []string{a}
	case []any:
		seen := map[string]bool{}
		for _, v := range a {
			x, ok := v.(string)
			if !ok || !identifier(x, 512) || seen[x] || len(seen) >= 16 {
				return Claims{}, ErrInvalid
			}
			seen[x] = true
			c.Audience = append(c.Audience, x)
		}
	default:
		return Claims{}, ErrInvalid
	}
	found := false
	for _, a := range c.Audience {
		if !identifier(a, 512) {
			return Claims{}, ErrInvalid
		}
		if a == s.cfg.Audience {
			found = true
		}
	}
	var a, b, d bool
	c.ExpiresAt, a = numericDate(m["exp"])
	c.IssuedAt, b = numericDate(m["iat"])
	c.NotBefore, d = numericDate(m["nbf"])
	if !found || !a || !b || !d || !c.IssuedAt.Before(c.ExpiresAt) ||
		!c.NotBefore.Before(c.ExpiresAt) || c.ExpiresAt.Sub(c.IssuedAt) > s.cfg.AccessTTL ||
		c.IssuedAt.After(now.Add(s.cfg.ClockSkew)) || c.NotBefore.After(now.Add(s.cfg.ClockSkew)) {
		return Claims{}, ErrInvalid
	}
	if !now.Before(c.ExpiresAt.Add(s.cfg.ClockSkew)) {
		return Claims{}, ErrExpired
	}
	return c, nil
}

// BearerToken applies this service's configured size policy.
func (s *Service) BearerToken(values []string) (string, error) {
	return Bearer(values, s.cfg.MaxTokenBytes)
}
