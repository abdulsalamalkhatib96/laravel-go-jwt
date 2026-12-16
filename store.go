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

// Store implements atomic, profile-scoped session operations. LookupRefresh
// is a non-locking identity lookup. For an already consumed hash it should
// return ErrRefreshConsumed after checking the profile, to skip external
// dependencies and immediately obtain a locked decision. Rotate MUST re-read the
// family and presented token under locks (family first), using the supplied
// clock after locking. A replay revokes the family and commits before returning
// ErrReplay, even when the caller's successor callback would fail. The callback
// must be local and non-blocking; an error rolls back. Preserve consumed hashes
// until family expiry. Never retry ambiguous commits. All operations honor ctx.
// Revoke accepts a nonempty subject for owner-scoped revocation; empty subject
// is a privileged administrative operation. Purge is a privileged global job.
type Store interface {
	Create(context.Context, Session, RefreshToken) error
	LookupRefresh(context.Context, string, [32]byte) (Session, error)
	Rotate(context.Context, string, [32]byte, func() time.Time, func(Session, time.Time) (RefreshToken, error)) error
	Revoke(context.Context, string, string, string, time.Time) error
	RevokeSubject(context.Context, string, string, time.Time) (int64, error)
	Check(context.Context, string, string, string, func() time.Time) (time.Time, error)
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
	if err != nil || len(b) != 32 || base64.RawURLEncoding.EncodeToString(b) != raw {
		return [32]byte{}, ErrInvalid
	}
	return sha256.Sum256([]byte(raw)), nil
}

func storeError(err error) error {
	if err == nil {
		return nil
	}
	for _, kind := range []error{ErrInvalid, ErrExpired, ErrUnknownKey, ErrRevoked, ErrReplay,
		ErrRefreshLimit, ErrCommitUnknown, ErrDisabled, context.Canceled, context.DeadlineExceeded, ErrConfig} {
		if errors.Is(err, kind) {
			return kind
		}
	}
	return ErrUnavailable
}

// IssuePair is called only after the application authenticates credentials.
// Stateful issuance requires a SubjectValidator; status is checked here as well.
func (s *Service) IssuePair(ctx context.Context, subject string) (Pair, error) {
	ctx, cancel := s.OperationContext(ctx)
	defer cancel()
	if s == nil || s.store == nil || s.signer == nil {
		return Pair{}, ErrDisabled
	}
	if err := s.validateSubject(ctx, subject); err != nil {
		return Pair{}, err
	}
	if err := s.prepareSigner(ctx); err != nil {
		return Pair{}, err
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
	access, exp, err := s.signPrepared(ctx, subject, id, now, session.AbsoluteExpiresAt)
	if err != nil {
		return Pair{}, err
	}
	if err = s.store.Create(ctx, session, refresh); err != nil {
		return Pair{}, storeError(err)
	}
	return Pair{AccessToken: access, RefreshToken: raw, AccessExpiresAt: exp, RefreshExpiresAt: refresh.ExpiresAt}, nil
}

func (s *Service) Rotate(ctx context.Context, raw string) (Pair, error) {
	ctx, cancel := s.OperationContext(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return Pair{}, err
	}
	if s == nil || s.store == nil || s.signer == nil {
		return Pair{}, ErrDisabled
	}
	h, err := refreshHash(raw)
	if err != nil {
		return Pair{}, err
	}
	// Do all external work before acquiring a transaction/family lock. The
	// store rechecks state and the callback compares the locked identity.
	observed, err := s.store.LookupRefresh(ctx, s.profile, h)
	if errors.Is(err, ErrRefreshConsumed) {
		// Preflight cannot revoke or authorize a session. Never issue a pair
		// if the locked row disagrees with the consumed hint.
		err = s.store.Rotate(ctx, s.profile, h, s.now, func(Session, time.Time) (RefreshToken, error) {
			return RefreshToken{}, ErrInvalid
		})
		if err == nil {
			return Pair{}, ErrUnavailable
		}
		return Pair{}, storeError(err)
	}
	if err != nil {
		return Pair{}, storeError(err)
	}
	if observed.ProfileID != s.profile || !identifier(observed.Subject, 512) || !identifier(observed.ID, 128) {
		return Pair{}, ErrInvalid
	}
	if observed.RevokedAt != nil {
		return Pair{}, ErrRevoked
	}
	if !s.now().Before(observed.AbsoluteExpiresAt) {
		return Pair{}, ErrExpired
	}
	prepared := s.validateSubject(ctx, observed.Subject)
	if errors.Is(prepared, ErrRevoked) {
		// A suspended account must not regain this family on reactivation.
		if err := s.store.Revoke(ctx, s.profile, observed.ID, observed.Subject, s.now()); err != nil {
			return Pair{}, storeError(err)
		}
		return Pair{}, ErrRevoked
	}
	if prepared == nil {
		prepared = s.prepareSigner(ctx)
	}
	var pair Pair
	err = s.store.Rotate(ctx, s.profile, h, s.now, func(session Session, now time.Time) (RefreshToken, error) {
		if session.ProfileID != s.profile || session.ID != observed.ID || session.Subject != observed.Subject {
			return RefreshToken{}, ErrInvalid
		}
		// Replay detection precedes this callback, including during key outages.
		if prepared != nil {
			return RefreshToken{}, prepared
		}
		if session.Version < 1 {
			return RefreshToken{}, ErrConfig
		}
		if session.Version > int64(s.cfg.MaxRefreshRotations) {
			return RefreshToken{}, ErrRefreshLimit
		}
		value, refresh, err := NewRefresh(session.ID, now, session.AbsoluteExpiresAt)
		if err != nil {
			return RefreshToken{}, err
		}
		access, exp, err := s.signPrepared(ctx, session.Subject, session.ID, now, session.AbsoluteExpiresAt)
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

// RevokeSession is a privileged administrative operation. Never expose it to
// a client using a user-supplied session ID; use RevokeSessionForSubject.
func (s *Service) RevokeSession(ctx context.Context, sessionID string) error {
	return s.revokeSession(ctx, sessionID, "")
}

// RevokeSessionForSubject atomically scopes revocation to the authenticated
// subject. Derive subject from verified credentials, never a request parameter.
func (s *Service) RevokeSessionForSubject(ctx context.Context, subject, sessionID string) error {
	if !identifier(subject, 512) {
		return ErrInvalid
	}
	return s.revokeSession(ctx, sessionID, subject)
}

func (s *Service) revokeSession(ctx context.Context, sessionID, subject string) error {
	ctx, cancel := s.OperationContext(ctx)
	defer cancel()
	if s == nil || s.store == nil {
		return ErrDisabled
	}
	if !identifier(sessionID, 128) {
		return ErrInvalid
	}
	return storeError(s.store.Revoke(ctx, s.profile, sessionID, subject, s.now()))
}

// RevokeSubjectSessions is a privileged password-reset/account-disable hook.
// Persist account status/credential policy before calling it. The application
// must serialize account transitions and issuance if it needs atomic ordering
// across a separate identity store and session database.
func (s *Service) RevokeSubjectSessions(ctx context.Context, subject string) (int64, error) {
	ctx, cancel := s.OperationContext(ctx)
	defer cancel()
	if s == nil || s.store == nil {
		return 0, ErrDisabled
	}
	if !identifier(subject, 512) {
		return 0, ErrInvalid
	}
	n, err := s.store.RevokeSubject(ctx, s.profile, subject, s.now())
	return n, storeError(err)
}

func (s *Service) Purge(ctx context.Context, batch int) (int64, error) {
	ctx, cancel := s.OperationContext(ctx)
	defer cancel()
	if s == nil || s.store == nil {
		return 0, ErrDisabled
	}
	if batch < 1 || batch > 1000 {
		return 0, ErrConfig
	}
	n, err := s.store.Purge(ctx, s.now(), batch)
	return n, storeError(err)
}
