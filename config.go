package jwt

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type RevocationMode string

const (
	ExpiryOnly RevocationMode = "expiry-only"
	Online     RevocationMode = "online"
)

// Config describes exactly one trust profile. Use DefaultConfig for local issuance.
// External profiles must use distinct issuer/audience/type combinations as appropriate.
type Config struct {
	Issuer, Audience, Algorithm, Type, ActiveKID string
	AccessTTL, RefreshTTL, ClockSkew             time.Duration
	MaxTokenBytes                                int
	RequireSessionID                             bool
	RevocationMode                               RevocationMode
}

func DefaultConfig(issuer, audience string) Config {
	return Config{
		Issuer: issuer, Audience: audience, Algorithm: "EdDSA", Type: "at+jwt",
		AccessTTL: 10 * time.Minute, RefreshTTL: 30 * 24 * time.Hour,
		ClockSkew: 30 * time.Second, MaxTokenBytes: 8192,
		RequireSessionID: true, RevocationMode: ExpiryOnly,
	}
}

func identifier(v string, max int) bool {
	return len(v) > 0 && len(v) <= max && utf8.ValidString(v) &&
		strings.TrimSpace(v) == v && strings.IndexFunc(v, unicode.IsControl) < 0 && !strings.Contains(v, "*")
}

func (c Config) validate() error {
	if !identifier(c.Issuer, 512) || !identifier(c.Audience, 512) ||
		!identifier(c.Type, 64) || (c.Algorithm != "RS256" && c.Algorithm != "EdDSA") ||
		(c.ActiveKID != "" && !identifier(c.ActiveKID, 128)) ||
		c.AccessTTL < time.Second || c.AccessTTL > time.Hour ||
		c.RefreshTTL < c.AccessTTL || c.RefreshTTL > 90*24*time.Hour ||
		c.ClockSkew < 0 || c.ClockSkew > 2*time.Minute || c.ClockSkew%time.Second != 0 ||
		c.AccessTTL%time.Second != 0 || c.RefreshTTL%time.Second != 0 ||
		c.MaxTokenBytes < 512 || c.MaxTokenBytes > 16384 ||
		(c.RevocationMode != ExpiryOnly && c.RevocationMode != Online) ||
		(c.RevocationMode == Online && !c.RequireSessionID) {
		return ErrConfig
	}
	return nil
}

// KeySource returns a verification key from a trusted operator-configured profile.
// Unknown keys must return ErrUnknownKey; outages must return an infrastructure error.
type KeySource interface {
	Lookup(context.Context, string) (crypto.PublicKey, error)
}

type Option func(*Service) error

func WithKeys(keys KeySource) Option {
	return func(s *Service) error {
		if keys == nil {
			return ErrConfig
		}
		s.keys = keys
		return nil
	}
}

// WithSigner accepts an immutable Ed25519 or RSA private key, not arbitrary
// crypto.Signer implementations. The matching public key must be trusted.
func WithSigner(key crypto.PrivateKey) Option {
	return func(s *Service) error {
		s.signer = key
		return nil
	}
}

func WithStore(store Store) Option {
	return func(s *Service) error {
		if store == nil {
			return ErrConfig
		}
		s.store = store
		return nil
	}
}

func WithClock(clock func() time.Time) Option {
	return func(s *Service) error {
		if clock == nil {
			return ErrConfig
		}
		s.clock = clock
		return nil
	}
}

type Service struct {
	cfg     Config
	keys    KeySource
	signer  crypto.PrivateKey
	store   Store
	clock   func() time.Time
	profile string
}

// profileID binds session families to the trust boundary, not the rotating key.
func profileID(cfg Config) string {
	h := sha256.New()
	for _, v := range []string{cfg.Issuer, cfg.Audience, cfg.Algorithm, cfg.Type} {
		fmt.Fprintf(h, "%d:%s", len(v), v)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func New(cfg Config, opts ...Option) (*Service, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	s := &Service{cfg: cfg, clock: time.Now, profile: profileID(cfg)}
	for _, opt := range opts {
		if opt == nil {
			return nil, ErrConfig
		}
		if err := opt(s); err != nil {
			return nil, err
		}
	}
	if s.keys == nil || (cfg.RevocationMode == Online && s.store == nil) {
		return nil, ErrConfig
	}
	if s.signer != nil {
		if cfg.ActiveKID == "" {
			return nil, ErrConfig
		}
		var pub crypto.PublicKey
		switch k := s.signer.(type) {
		case ed25519.PrivateKey:
			if cfg.Algorithm != "EdDSA" || len(k) != ed25519.PrivateKeySize {
				return nil, ErrConfig
			}
			if !k.Equal(ed25519.NewKeyFromSeed(k.Seed())) {
				return nil, ErrConfig
			}
			s.signer = append(ed25519.PrivateKey(nil), k...)
			pub = k.Public()
		case *rsa.PrivateKey:
			if cfg.Algorithm != "RS256" || k == nil || !validPublic(cfg.Algorithm, &k.PublicKey) || k.Validate() != nil {
				return nil, ErrConfig
			}
			pub = &k.PublicKey
		default:
			return nil, ErrConfig
		}
		// Do not perform network access in constructors. Static ring can be
		// checked immediately; other sources are checked at each issuance.
		if ring, ok := s.keys.(*Keyring); ok {
			if !sameKey(pub, ring.keys[cfg.ActiveKID]) {
				return nil, fmt.Errorf("%w: signer does not match active key", ErrConfig)
			}
		}
	}
	return s, nil
}
