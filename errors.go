package jwt

import "errors"

var (
	ErrConfig      = errors.New("jwt: invalid configuration")
	ErrInvalid     = errors.New("jwt: invalid credentials")
	ErrExpired     = errors.New("jwt: expired credentials")
	ErrUnknownKey  = errors.New("jwt: unknown verification key")
	ErrUnavailable = errors.New("jwt: authentication dependency unavailable")
	ErrDisabled    = errors.New("jwt: operation disabled")
	ErrRevoked     = errors.New("jwt: revoked session")
	// ErrRefreshConsumed is a non-authoritative hint from Store.LookupRefresh.
	// Only ErrReplay from the locked rotation confirms durable revocation.
	ErrRefreshConsumed = errors.New("jwt: consumed refresh requires locked recheck")
	ErrReplay          = errors.New("jwt: refresh token reuse; session revoked")
	ErrRefreshLimit    = errors.New("jwt: refresh rotation limit reached; reauthenticate")
	ErrCommitUnknown   = errors.New("jwt: transaction outcome uncertain; reauthenticate")
)

// IsCredentialError identifies errors that may safely become a generic 401.
func IsCredentialError(err error) bool {
	return errors.Is(err, ErrInvalid) || errors.Is(err, ErrExpired) ||
		errors.Is(err, ErrUnknownKey) || errors.Is(err, ErrRevoked) || errors.Is(err, ErrReplay) || errors.Is(err, ErrRefreshLimit)
}
