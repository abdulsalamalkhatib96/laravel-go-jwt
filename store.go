package jwt

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"
)

type Session struct {
	ID, Subject, ProfileID      string
	IssuedAt, AbsoluteExpiresAt time.Time
	RevokedAt                   *time.Time
	Version                     int64
}

type RefreshToken struct {
	ID, SessionID         string
	Hash                  [32]byte
	CreatedAt, ExpiresAt  time.Time
	ConsumedAt, RevokedAt *time.Time
	ReplacedBy            string
}

// Store is an atomic session-family repository. Rotate must acquire the family
// lock before the token lock; evaluate clock after locking. On consumed-token
// reuse, commit family revocation before returning ErrReplay. A callback error
// rolls back all changes. Return ErrCommitUnknown on ambiguous commits and
// never retry automatically. Keep consumed hashes until family expiry.
// Rotate, Revoke and Check must scope all session operations to the profile ID
// (their first string argument); other profiles must not mutate the family.
type Store interface {
	Create(context.Context, Session, RefreshToken) error
	Rotate(context.Context, string, [32]byte, func() time.Time, func(Session, time.Time) (RefreshToken, error)) error
	Revoke(context.Context, string, string, time.Time) error
	Check(context.Context, string, string, string, time.Time) error
	Purge(context.Context, time.Time, int) (int64, error)
}

func NewRefresh(sid string, now, expires time.Time) (string, RefreshToken, error) {
	raw, err := randomID()
	if err != nil {
		return "", RefreshToken{}, err
	}
	id, err := randomID()
	if err != nil {
		return "", RefreshToken{}, err
	}
	h := sha256.Sum256([]byte(raw))
	return raw, RefreshToken{ID: id, SessionID: sid, Hash: h, CreatedAt: now, ExpiresAt: expires}, nil
}

func refreshHash(raw string) ([32]byte, error) {
	if len(raw) != 43 {
		return [32]byte{}, ErrInvalid
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil || len(b) != 32 {
		return [32]byte{}, ErrInvalid
	}
	return sha256.Sum256([]byte(raw)), nil
}

func storeError(err error) error {
	if err == nil {
		return nil
	}
	for _, kind := range []error{ErrInvalid, ErrExpired, ErrUnknownKey, ErrRevoked, ErrReplay,
		ErrCommitUnknown, ErrDisabled, context.Canceled, context.DeadlineExceeded, ErrConfig} {
		if errors.Is(err, kind) {
			return kind
		}
	}
	return ErrUnavailable
}

func (s *Service) IssuePair(ctx context.Context, subject string) (Pair, error) {
	if err := ctx.Err(); err != nil {
		return Pair{}, err
	}
	if s.store == nil || s.signer == nil {
		return Pair{}, ErrDisabled
	}
	if !identifier(subject, 512) {
		return Pair{}, ErrInvalid
	}
	id, err := randomID()
	if err != nil {
		return Pair{}, err
	}
	now := s.now()
	session := Session{ID: id, Subject: subject, ProfileID: s.profile, IssuedAt: now, AbsoluteExpiresAt: now.Add(s.cfg.RefreshTTL), Version: 1}
	raw, refresh, err := NewRefresh(id, now, session.AbsoluteExpiresAt)
	if err != nil {
		return Pair{}, err
	}
	access, exp, err := s.sign(ctx, subject, id, now, session.AbsoluteExpiresAt)
	if err != nil {
		return Pair{}, err
	}
	if err = s.store.Create(ctx, session, refresh); err != nil {
		return Pair{}, storeError(err)
	}
	return Pair{AccessToken: access, RefreshToken: raw, AccessExpiresAt: exp, RefreshExpiresAt: refresh.ExpiresAt}, nil
}

func (s *Service) Rotate(ctx context.Context, raw string) (Pair, error) {
	if err := ctx.Err(); err != nil {
		return Pair{}, err
	}
	if s.store == nil || s.signer == nil {
		return Pair{}, ErrDisabled
	}
	h, err := refreshHash(raw)
	if err != nil {
		return Pair{}, err
	}
	var pair Pair
	err = s.store.Rotate(ctx, s.profile, h, s.now, func(session Session, now time.Time) (RefreshToken, error) {
		if session.ProfileID != s.profile {
			return RefreshToken{}, ErrInvalid
		}
		value, refresh, err := NewRefresh(session.ID, now, session.AbsoluteExpiresAt)
		if err != nil {
			return RefreshToken{}, err
		}
		access, exp, err := s.sign(ctx, session.Subject, session.ID, now, session.AbsoluteExpiresAt)
		if err != nil {
			return RefreshToken{}, err
		}
		pair = Pair{AccessToken: access, RefreshToken: value, AccessExpiresAt: exp, RefreshExpiresAt: refresh.ExpiresAt}
		return refresh, nil
	})
	if err != nil {
		return Pair{}, storeError(err)
	}
	if pair.AccessToken == "" || pair.RefreshToken == "" {
		return Pair{}, ErrUnavailable
	}
	return pair, nil
}

func (s *Service) RevokeSession(ctx context.Context, sessionID string) error {
	if s.store == nil {
		return ErrDisabled
	}
	if !identifier(sessionID, 128) {
		return ErrInvalid
	}
	return storeError(s.store.Revoke(ctx, s.profile, sessionID, s.now()))
}

func (s *Service) Purge(ctx context.Context, batch int) (int64, error) {
	if s.store == nil {
		return 0, ErrDisabled
	}
	if batch < 1 || batch > 1000 {
		return 0, ErrConfig
	}
	n, err := s.store.Purge(ctx, s.now(), batch)
	return n, storeError(err)
}
