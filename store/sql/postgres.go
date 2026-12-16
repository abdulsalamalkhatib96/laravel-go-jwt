// Package sql implements the PostgreSQL session store using database/sql.
// The application owns the database pool and runs the versioned migration.
package sql

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"time"

	jwt "github.com/abdulsalamalkhatib96/laravel-go-jwt"
)

//go:embed migrations/001_postgres.sql
var migration string

type Postgres struct {
	db      *sql.DB
	timeout time.Duration
}

var _ jwt.Store = (*Postgres)(nil)

func NewPostgres(db *sql.DB) (*Postgres, error) {
	if db == nil {
		return nil, jwt.ErrConfig
	}
	return &Postgres{db: db, timeout: 10 * time.Second}, nil
}

// Migration returns the initial SQL migration. Apply exactly once using the
// application's migration ledger. Do not execute concurrently at startup.
func Migration() string { return migration }

// bounded also protects direct Store callers who forgot a deadline.
func (p *Postgres) bounded(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, p.timeout)
}

func (p *Postgres) begin(ctx context.Context) (*sql.Tx, error) {
	return p.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
}

func commit(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return jwt.ErrCommitUnknown
	}
	return nil
}

func insertToken(ctx context.Context, tx *sql.Tx, token jwt.RefreshToken) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO jwt_refresh_tokens(id,session_id,token_hash,created_at,expires_at) VALUES($1,$2,$3,$4,$5)",
		token.ID, token.SessionID, token.Hash[:], token.CreatedAt.UTC(), token.ExpiresAt.UTC())
	return err
}

func (p *Postgres) Create(ctx context.Context, session jwt.Session, token jwt.RefreshToken) error {
	ctx, cancel := p.bounded(ctx)
	defer cancel()
	if token.SessionID != session.ID || len(session.ProfileID) != 64 {
		return jwt.ErrConfig
	}
	tx, err := p.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, "INSERT INTO jwt_sessions(id,subject,profile_id,issued_at,absolute_expires_at,version) VALUES($1,$2,$3,$4,$5,$6)",
		session.ID, session.Subject, session.ProfileID, session.IssuedAt.UTC(), session.AbsoluteExpiresAt.UTC(), session.Version)
	if err != nil {
		return err
	}
	if err = insertToken(ctx, tx, token); err != nil {
		return err
	}
	return commit(tx)
}

func (p *Postgres) LookupRefresh(ctx context.Context, profile string, hash [32]byte) (jwt.Session, error) {
	ctx, cancel := p.bounded(ctx)
	defer cancel()
	var session jwt.Session
	var revoked sql.NullTime
	var consumed bool
	err := p.db.QueryRowContext(ctx, "SELECT s.id,s.subject,s.profile_id,s.issued_at,s.absolute_expires_at,s.revoked_at,s.version,t.consumed_at IS NOT NULL FROM jwt_sessions s JOIN jwt_refresh_tokens t ON t.session_id=s.id WHERE t.token_hash=$1 AND s.profile_id=$2", hash[:], profile).
		Scan(&session.ID, &session.Subject, &session.ProfileID, &session.IssuedAt, &session.AbsoluteExpiresAt, &revoked, &session.Version, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return jwt.Session{}, jwt.ErrInvalid
	}
	if err != nil {
		return jwt.Session{}, err
	}
	if consumed {
		return jwt.Session{}, jwt.ErrRefreshConsumed
	}
	if revoked.Valid {
		session.RevokedAt = &revoked.Time
	}
	return session, nil
}

func (p *Postgres) Rotate(ctx context.Context, profile string, hash [32]byte, clock func() time.Time, next func(jwt.Session, time.Time) (jwt.RefreshToken, error)) error {
	ctx, cancel := p.bounded(ctx)
	defer cancel()
	tx, err := p.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lookup is intentionally non-locking. Every mutating operation acquires
	// the session row first. Purge also locks sessions before cascading.
	var sid string
	err = tx.QueryRowContext(ctx, "SELECT session_id FROM jwt_refresh_tokens WHERE token_hash=$1", hash[:]).Scan(&sid)
	if errors.Is(err, sql.ErrNoRows) {
		return jwt.ErrInvalid
	}
	if err != nil {
		return err
	}
	var session jwt.Session
	var revoked sql.NullTime
	err = tx.QueryRowContext(ctx, "SELECT id,subject,profile_id,issued_at,absolute_expires_at,revoked_at,version FROM jwt_sessions WHERE id=$1 AND profile_id=$2 FOR UPDATE", sid, profile).
		Scan(&session.ID, &session.Subject, &session.ProfileID, &session.IssuedAt, &session.AbsoluteExpiresAt, &revoked, &session.Version)
	if errors.Is(err, sql.ErrNoRows) {
		return jwt.ErrInvalid
	}
	if err != nil {
		return err
	}
	var tokenID string
	var expires time.Time
	var consumed, tokenRevoked sql.NullTime
	err = tx.QueryRowContext(ctx, "SELECT id,expires_at,consumed_at,revoked_at FROM jwt_refresh_tokens WHERE token_hash=$1 AND session_id=$2 FOR UPDATE", hash[:], sid).
		Scan(&tokenID, &expires, &consumed, &tokenRevoked)
	if errors.Is(err, sql.ErrNoRows) {
		return jwt.ErrInvalid
	}
	if err != nil {
		return err
	}
	now := clock().UTC()
	if revoked.Valid || tokenRevoked.Valid {
		return jwt.ErrRevoked
	}
	if !now.Before(session.AbsoluteExpiresAt) || !now.Before(expires) {
		return jwt.ErrExpired
	}
	if consumed.Valid {
		_, err = tx.ExecContext(ctx, "UPDATE jwt_sessions SET revoked_at=$2,version=version+1 WHERE id=$1", sid, now)
		if err != nil {
			return err
		}
		if err = commit(tx); err != nil {
			return err
		}
		// Revocation is durable before the replay error reaches the client.
		return jwt.ErrReplay
	}
	successor, err := next(session, now)
	if err != nil {
		return err
	}
	if successor.SessionID != sid || !successor.ExpiresAt.Equal(session.AbsoluteExpiresAt) {
		return jwt.ErrConfig
	}
	result, err := tx.ExecContext(ctx, "UPDATE jwt_refresh_tokens SET consumed_at=$2,replaced_by=$3 WHERE id=$1 AND consumed_at IS NULL", tokenID, now, successor.ID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return jwt.ErrUnavailable
	}
	if err = insertToken(ctx, tx, successor); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE jwt_sessions SET version=version+1 WHERE id=$1", sid)
	if err != nil {
		return err
	}
	return commit(tx)
}

// Revoke is idempotent. The session row is the authoritative family revocation.
func (p *Postgres) Revoke(ctx context.Context, profile, sid, subject string, now time.Time) error {
	ctx, cancel := p.bounded(ctx)
	defer cancel()
	tx, err := p.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, "UPDATE jwt_sessions SET revoked_at=$2,version=version+1 WHERE id=$1 AND revoked_at IS NULL AND profile_id=$3 AND ($4='' OR subject=$4)", sid, now.UTC(), profile, subject)
	if err != nil {
		return err
	}
	return commit(tx)
}

func (p *Postgres) RevokeSubject(ctx context.Context, profile, subject string, now time.Time) (int64, error) {
	ctx, cancel := p.bounded(ctx)
	defer cancel()
	if subject == "" {
		return 0, jwt.ErrConfig
	}
	tx, err := p.begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// A deterministic lock order avoids overlapping bulk revocation deadlocks.
	r, err := tx.ExecContext(ctx, "WITH locked AS MATERIALIZED (SELECT id FROM jwt_sessions WHERE profile_id=$1 AND subject=$2 AND revoked_at IS NULL ORDER BY id FOR UPDATE) UPDATE jwt_sessions s SET revoked_at=$3,version=s.version+1 FROM locked l WHERE s.id=l.id", profile, subject, now.UTC())
	if err != nil {
		return 0, err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := commit(tx); err != nil {
		return 0, err
	}
	return n, nil
}

func (p *Postgres) Check(ctx context.Context, profile, sid, subject string, clock func() time.Time) (time.Time, error) {
	ctx, cancel := p.bounded(ctx)
	defer cancel()
	var actual string
	var expiry time.Time
	var revoked sql.NullTime
	err := p.db.QueryRowContext(ctx, "SELECT subject,absolute_expires_at,revoked_at FROM jwt_sessions WHERE id=$1 AND profile_id=$2", sid, profile).Scan(&actual, &expiry, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, jwt.ErrRevoked
	}
	if err != nil {
		return time.Time{}, err
	}
	if revoked.Valid || actual != subject {
		return time.Time{}, jwt.ErrRevoked
	}
	if !clock().Before(expiry) {
		return time.Time{}, jwt.ErrExpired
	}
	return expiry, nil
}

// Purge removes only expired families, preserving replay evidence until expiry.
// Multiple workers may purge concurrently; batches count families, not tokens.
func (p *Postgres) Purge(ctx context.Context, now time.Time, batch int) (int64, error) {
	ctx, cancel := p.bounded(ctx)
	defer cancel()
	if batch < 1 || batch > 1000 {
		return 0, jwt.ErrConfig
	}
	tx, err := p.begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	r, err := tx.ExecContext(ctx, "WITH expired AS (SELECT id FROM jwt_sessions WHERE absolute_expires_at <= $1 ORDER BY absolute_expires_at,id LIMIT $2 FOR UPDATE SKIP LOCKED) DELETE FROM jwt_sessions s USING expired e WHERE s.id=e.id", now.UTC(), batch)
	if err != nil {
		return 0, err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err = commit(tx); err != nil {
		return 0, err
	}
	return n, nil
}
