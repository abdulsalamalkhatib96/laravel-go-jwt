package jwt

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strconv"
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

// Config describes one immutable trust profile. All stateful issuers and
// online verifiers must explicitly name their shared trust domain.
type Config struct {
	TrustProfileID                               string
	Issuer, Audience, Algorithm, Type, ActiveKID string
	AccessTTL, RefreshTTL, ClockSkew             time.Duration
	OperationTimeout                             time.Duration
	MaxTokenBytes, MaxRefreshRotations           int
	RequireSessionID                             bool
	RevocationMode                               RevocationMode
}

func DefaultConfig(issuer, audience string) Config {
	return Config{
		Issuer: issuer, Audience: audience, Algorithm: "EdDSA", Type: "at+jwt",
		AccessTTL: 10 * time.Minute, RefreshTTL: 30 * 24 * time.Hour,
		ClockSkew: 30 * time.Second, MaxTokenBytes: 8192,
		OperationTimeout: 5 * time.Second, MaxRefreshRotations: 10000,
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
		(c.TrustProfileID != "" && !identifier(c.TrustProfileID, 128)) ||
		c.AccessTTL < time.Second || c.AccessTTL > time.Hour ||
		c.RefreshTTL < c.AccessTTL || c.RefreshTTL > 90*24*time.Hour ||
		c.ClockSkew < 0 || c.ClockSkew > 2*time.Minute || c.ClockSkew%time.Second != 0 ||
		c.AccessTTL%time.Second != 0 || c.RefreshTTL%time.Second != 0 ||
		c.MaxTokenBytes < 512 || c.MaxTokenBytes > 16384 ||
		c.MaxRefreshRotations < 1 || c.MaxRefreshRotations > 100000 ||
		c.OperationTimeout < 10*time.Millisecond || c.OperationTimeout > 30*time.Second ||
		(c.RevocationMode != ExpiryOnly && c.RevocationMode != Online) ||
		(c.RevocationMode == Online && !c.RequireSessionID) {
		return ErrConfig
	}
	return nil
}

// KeySource returns a verification key from a trusted operator-configured profile.
// Unknown keys must return ErrUnknownKey; outages must return an infrastructure error.
// Implementations must honor context cancellation.
type KeySource interface {
	Lookup(context.Context, string) (crypto.PublicKey, error)
}

// SubjectValidator checks current account status and credential policy. Return
// ErrRevoked (or ErrInvalid) for inactive/unknown subjects, and a non-nil
// infrastructure error when status cannot be determined. Honor context deadlines.
type SubjectValidator interface {
	ValidateSubject(context.Context, string) error
}

type SubjectValidatorFunc func(context.Context, string) error

func (f SubjectValidatorFunc) ValidateSubject(ctx context.Context, subject string) error {
	return f(ctx, subject)
}

// Option is sealed: options can configure a service only during construction.
type Option interface {
	apply(*Service) error
}

type optionFunc func(*Service) error

func (f optionFunc) apply(s *Service) error { return f(s) }

func nilLike(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	default:
		return false
	}
}

func WithKeys(keys KeySource) Option {
	return optionFunc(func(s *Service) error {
		if nilLike(keys) {
			return ErrConfig
		}
		s.keys = keys
		return nil
	})
}

// WithSigner accepts an immutable Ed25519 or RSA private key, not arbitrary
// crypto.Signer implementations. The matching public key must be trusted.
func WithSigner(key crypto.PrivateKey) Option {
	return optionFunc(func(s *Service) error {
		if nilLike(key) {
			return ErrConfig
		}
		s.signer = key
		return nil
	})
}

func WithStore(store Store) Option {
	return optionFunc(func(s *Service) error {
		if nilLike(store) {
			return ErrConfig
		}
		s.store = store
		return nil
	})
}

func WithSubjectValidator(validator SubjectValidator) Option {
	return optionFunc(func(s *Service) error {
		if nilLike(validator) {
			return ErrConfig
		}
		s.validator = validator
		return nil
	})
}

func WithClock(clock func() time.Time) Option {
	return optionFunc(func(s *Service) error {
		if clock == nil {
			return ErrConfig
		}
		s.clock = clock
		return nil
	})
}

type Service struct {
	cfg       Config
	keys      KeySource
	signer    crypto.PrivateKey
	store     Store
	validator SubjectValidator
	clock     func() time.Time
	profile   string
}

// profileID binds families to an explicit trust domain and policy, not to
// rotating key material. A policy change intentionally invalidates old families.
func profileID(cfg Config) string {
	h := sha256.New()
	for _, v := range []string{
		"jwt-profile-v2", cfg.TrustProfileID, cfg.Issuer, cfg.Audience, cfg.Algorithm, cfg.Type,
		string(cfg.RevocationMode), strconv.FormatBool(cfg.RequireSessionID),
		cfg.AccessTTL.String(), cfg.RefreshTTL.String(), cfg.ClockSkew.String(),
		strconv.Itoa(cfg.MaxRefreshRotations), strconv.Itoa(cfg.MaxTokenBytes),
	} {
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
		if nilLike(opt) {
			return nil, ErrConfig
		}
		if err := opt.apply(s); err != nil {
			return nil, err
		}
	}
	if nilLike(s.keys) || (cfg.RevocationMode == Online && nilLike(s.store)) ||
		((s.store != nil || s.signer != nil) && cfg.TrustProfileID == "") ||
		(s.store != nil && s.signer != nil && (nilLike(s.validator) || !cfg.RequireSessionID)) {
		return nil, ErrConfig
	}
	if s.signer != nil {
		if cfg.ActiveKID == "" {
			return nil, ErrConfig
		}
		var pub crypto.PublicKey
		switch k := s.signer.(type) {
		case ed25519.PrivateKey:
			if cfg.Algorithm != "EdDSA" || len(k) != ed25519.PrivateKeySize ||
				!k.Equal(ed25519.NewKeyFromSeed(k.Seed())) {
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
		if ring, ok := s.keys.(*Keyring); ok {
			if !sameKey(pub, ring.keys[cfg.ActiveKID]) {
				return nil, fmt.Errorf("%w: signer does not match active key", ErrConfig)
			}
		}
	}
	return s, nil
}

// OperationContext bounds a complete auth operation, including application
// resolution. The caller must cancel it. Dependencies must honor the context.
func (s *Service) OperationContext(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := 5 * time.Second
	if s != nil && s.cfg.OperationTimeout > 0 {
		timeout = s.cfg.OperationTimeout
	}
	return context.WithTimeout(ctx, timeout)
}

func (s *Service) validateSubject(ctx context.Context, subject string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !identifier(subject, 512) {
		return ErrInvalid
	}
	if s.validator == nil {
		return nil
	}
	err := s.validator.ValidateSubject(ctx, subject)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrRevoked) || errors.Is(err, ErrInvalid) {
		return ErrRevoked
	}
	return ErrUnavailable
}
