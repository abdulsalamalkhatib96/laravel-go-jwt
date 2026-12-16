// Package memory is a single-process, non-durable store for tests and development.
package memory

import (
	"context"
	"time"

	jwt "github.com/abdulsalamalkhatib96/laravel-go-jwt"
)

type Store struct {
	gate     chan struct{}
	sessions map[string]jwt.Session
	tokens   map[[32]byte]jwt.RefreshToken
}

var _ jwt.Store = (*Store)(nil)

func New() *Store {
	return &Store{gate: make(chan struct{}, 1), sessions: make(map[string]jwt.Session), tokens: make(map[[32]byte]jwt.RefreshToken)}
}

func (s *Store) lock(ctx context.Context) error {
	if s == nil || s.gate == nil {
		return jwt.ErrConfig
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case s.gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			s.unlock()
			return err
		}
		return nil
	}
}

func (s *Store) unlock() { <-s.gate }

func (s *Store) Create(ctx context.Context, session jwt.Session, token jwt.RefreshToken) error {
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer s.unlock()
	if _, ok := s.sessions[session.ID]; ok {
		return jwt.ErrUnavailable
	}
	if _, ok := s.tokens[token.Hash]; ok {
		return jwt.ErrUnavailable
	}
	if token.SessionID != session.ID || len(session.ProfileID) != 64 {
		return jwt.ErrConfig
	}
	s.sessions[session.ID] = session
	s.tokens[token.Hash] = token
	return nil
}

func (s *Store) LookupRefresh(ctx context.Context, profile string, hash [32]byte) (jwt.Session, error) {
	if err := s.lock(ctx); err != nil {
		return jwt.Session{}, err
	}
	defer s.unlock()
	token, ok := s.tokens[hash]
	if !ok {
		return jwt.Session{}, jwt.ErrInvalid
	}
	session, ok := s.sessions[token.SessionID]
	if !ok || session.ProfileID != profile {
		return jwt.Session{}, jwt.ErrInvalid
	}
	if token.ConsumedAt != nil {
		return jwt.Session{}, jwt.ErrRefreshConsumed
	}
	if session.RevokedAt != nil {
		at := *session.RevokedAt
		session.RevokedAt = &at
	}
	return session, nil
}

func (s *Store) Rotate(ctx context.Context, profile string, hash [32]byte, clock func() time.Time, next func(jwt.Session, time.Time) (jwt.RefreshToken, error)) error {
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer s.unlock()
	token, ok := s.tokens[hash]
	if !ok {
		return jwt.ErrInvalid
	}
	session, ok := s.sessions[token.SessionID]
	if !ok || session.ProfileID != profile {
		return jwt.ErrInvalid
	}
	now := clock()
	if session.RevokedAt != nil || token.RevokedAt != nil {
		return jwt.ErrRevoked
	}
	if !now.Before(session.AbsoluteExpiresAt) || !now.Before(token.ExpiresAt) {
		return jwt.ErrExpired
	}
	if token.ConsumedAt != nil {
		session.RevokedAt = &now
		session.Version++
		s.sessions[session.ID] = session
		return jwt.ErrReplay
	}
	successor, err := next(session, now)
	if err != nil {
		return err
	}
	if successor.SessionID != session.ID || !successor.ExpiresAt.Equal(session.AbsoluteExpiresAt) {
		return jwt.ErrConfig
	}
	if _, exists := s.tokens[successor.Hash]; exists {
		return jwt.ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	token.ConsumedAt = &now
	token.ReplacedBy = successor.ID
	s.tokens[hash] = token
	s.tokens[successor.Hash] = successor
	session.Version++
	s.sessions[session.ID] = session
	return nil
}

func (s *Store) Revoke(ctx context.Context, profile, id, subject string, now time.Time) error {
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer s.unlock()
	session, ok := s.sessions[id]
	if ok && session.ProfileID == profile && (subject == "" || session.Subject == subject) && session.RevokedAt == nil {
		session.RevokedAt = &now
		session.Version++
		s.sessions[id] = session
	}
	return nil
}

func (s *Store) RevokeSubject(ctx context.Context, profile, subject string, now time.Time) (int64, error) {
	if subject == "" {
		return 0, jwt.ErrConfig
	}
	if err := s.lock(ctx); err != nil {
		return 0, err
	}
	defer s.unlock()
	var count int64
	for id, session := range s.sessions {
		if session.ProfileID == profile && session.Subject == subject && session.RevokedAt == nil {
			session.RevokedAt = &now
			session.Version++
			s.sessions[id] = session
			count++
		}
	}
	return count, nil
}

func (s *Store) Check(ctx context.Context, profile, id, subject string, clock func() time.Time) (time.Time, error) {
	if err := s.lock(ctx); err != nil {
		return time.Time{}, err
	}
	defer s.unlock()
	session, ok := s.sessions[id]
	if !ok || session.ProfileID != profile || session.Subject != subject || session.RevokedAt != nil {
		return time.Time{}, jwt.ErrRevoked
	}
	if !clock().Before(session.AbsoluteExpiresAt) {
		return time.Time{}, jwt.ErrExpired
	}
	return session.AbsoluteExpiresAt, nil
}

func (s *Store) Purge(ctx context.Context, now time.Time, batch int) (int64, error) {
	if err := s.lock(ctx); err != nil {
		return 0, err
	}
	defer s.unlock()
	if batch < 1 || batch > 1000 {
		return 0, jwt.ErrConfig
	}
	var n int64
	deleted := map[string]bool{}
	for id, session := range s.sessions {
		if !now.Before(session.AbsoluteExpiresAt) {
			deleted[id] = true
			delete(s.sessions, id)
			n++
			if n == int64(batch) {
				break
			}
		}
	}
	for hash, token := range s.tokens {
		if deleted[token.SessionID] {
			delete(s.tokens, hash)
		}
	}
	return n, nil
}
