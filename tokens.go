package jwt

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"time"

	jose "github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	Subject, Issuer, TokenID, SessionID string
	Audience                            []string
	ExpiresAt, IssuedAt, NotBefore      time.Time
}

type Pair struct {
	AccessToken, RefreshToken         string
	AccessExpiresAt, RefreshExpiresAt time.Time
}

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

func (s *Service) sign(ctx context.Context, subject, sid string, now, limit time.Time) (string, time.Time, error) {
	if err := ctx.Err(); err != nil {
		return "", time.Time{}, err
	}
	if s.signer == nil {
		return "", time.Time{}, ErrDisabled
	}
	if !identifier(subject, 512) || !identifier(sid, 128) {
		return "", time.Time{}, ErrInvalid
	}
	key, err := s.keys.Lookup(ctx, s.cfg.ActiveKID)
	if err != nil || !validPublic(s.cfg.Algorithm, key) {
		return "", time.Time{}, ErrUnavailable
	}
	var pub crypto.PublicKey
	switch k := s.signer.(type) {
	case ed25519.PrivateKey:
		pub = k.Public()
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	}
	if !sameKey(pub, key) {
		return "", time.Time{}, ErrUnavailable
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
	if s.cfg.RevocationMode != ExpiryOnly {
		return "", time.Time{}, ErrDisabled
	}
	sid, err := randomID()
	if err != nil {
		return "", time.Time{}, err
	}
	return s.sign(ctx, subject, sid, s.now(), time.Time{})
}

func (s *Service) Verify(ctx context.Context, raw string) (Claims, error) {
	if err := ctx.Err(); err != nil {
		return Claims{}, err
	}
	payload, kid, err := preflight(raw, s.cfg)
	if err != nil {
		return Claims{}, err
	}
	now := s.now()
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
		jose.WithIssuedAt(), jose.WithTimeFunc(func() time.Time { return now }),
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
	c, err := s.claims(payload, now)
	if err != nil {
		return Claims{}, err
	}
	if s.cfg.RevocationMode == Online {
		if err := s.store.Check(ctx, s.profile, c.SessionID, c.Subject, now); err != nil {
			return Claims{}, storeError(err)
		}
	}
	if err := ctx.Err(); err != nil {
		return Claims{}, err
	}
	return c, nil
}

func (s *Service) claims(m map[string]any, now time.Time) (Claims, error) {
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
