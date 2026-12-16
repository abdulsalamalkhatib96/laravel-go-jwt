# Architecture

## Trust and lifecycle

The core package is framework-agnostic; Laravel-specific code lives in laravel/. Service owns immutable configuration and references to caller-managed keys and stores. No global per-app registry or package-init network side effects. Keyring copies public keys. RSA private key inputs are caller-owned immutable objects. JWKS lazily fetches keys and exposes CloseIdleConnections. Applications own database pool, private-key loading, user resolution, rate limiting and routes.

Issuance: application verifies credentials -> IssuePair -> generate session ID and opaque refresh material -> sign access JWT -> transaction inserts session and token hash -> commit -> return pair.

Verification: exact Authorization header -> bound input and reject duplicate JSON -> fixed profile and cryptographic verification by golang-jwt/jwt/v5 -> strict claim checks -> optional online session check -> active subject resolver -> auth.Via native guard -> Laravel authorization.

Rotation: hash 256-bit opaque token -> lookup family -> transaction locks family then token -> evaluate time after locks -> if consumed, persist family revocation and commit then report ErrReplay; otherwise sign successor and atomically consume/replace -> commit -> return pair. A failed callback rolls back. An ambiguous commit returns ErrCommitUnknown, never retry internally.

The SQL migration uses a unique token hash, an at-most-one-unconsumed partial index, and a deferred composite self-FK linking replacement token to the same family. Session row is the authoritative revocation state; token rows remain until family expiry.

## Explicit modes

Expiry-only: access tokens remain usable until exp plus skew regardless of logout. Online: every protected request checks family and subject in the strongly consistent store; outages fail closed. No individual JTI denylist or cross-region cache is implemented.

## Key rollover

For static keys build a new immutable keyring and service with both old/new public keys. Atomically replace the application-owned reference, select new active kid, and remove old verify keys after max access TTL + skew. For emergency compromise remove the old key immediately, accepting forced reauthentication. JWKS cache may accept removed keys until its TTL (and explicitly configured max stale); do not use stale allowance for high-risk revocation requirements.

## Hardened boundary

Before rotation, perform a non-locking lookup of the family identity and validate the active subject and signing key outside the transaction. Under the session/token locks, recheck the profile and identity, expiry, revocation, replay, and quota. Only local signing and token generation run under the lock. When the locked transaction completes, a consumed-token replay commits revocation even if preflight signer lookup failed. No token is returned before commit.

The signed local profile/policy claim and persisted profile digest prevent cross-profile and policy-downgrade acceptance. Password reset/account suspension must update the authoritative account policy and revoke sessions by subject in each profile. Cross-database atomicity remains an application responsibility.

Online checks return the family's absolute expiry; Verify and the native guard recheck expiry after potentially slow dependencies. User-facing revocation atomically filters by subject and profile. Privileged cleanup preserves replay hashes until family expiry.

When the built-in memory or PostgreSQL store sees an already consumed
refresh token for this profile, LookupRefresh returns ErrRefreshConsumed.
The service skips subject and signer preflight and rechecks under the
normal rotation locks. Only that transaction can return ErrReplay after
committed revocation. This avoids relying on the availability of external
services for known replays. A canceled caller, database failure or token
consumed concurrently during preflight can still prevent a locked decision.
Do not treat those outcomes as evidence of revocation. Custom stores should
implement the same hint and must always perform the locked recheck.
