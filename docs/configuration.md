# Configuration

The library accepts typed Config and explicit dependency injection, not implicit environment reads. Map your app's configuration/environment to these fields at startup.

| Environment name (suggested) | Config field | Default/policy |
| --- | --- | --- |
| JWT_ISSUER | Issuer | required exact non-wildcard issuer |
| JWT_AUDIENCE | Audience | required expected audience, no wildcard |
| JWT_ALGORITHM | Algorithm | EdDSA or RS256, one per profile |
| JWT_TYPE | Type | at+jwt |
| JWT_ACCESS_TTL | AccessTTL | 10 min; 1 sec to 1 hour, whole seconds |
| JWT_REFRESH_TTL | RefreshTTL | 30 days absolute family limit; <=90 days |
| JWT_CLOCK_SKEW | ClockSkew | 30 sec; 0–120 sec whole seconds |
| JWT_ACTIVE_KID | ActiveKID | required for issuance |
| JWT_MAX_TOKEN_BYTES | MaxTokenBytes | 8192; 512–16384 |
| JWT_REVOCATION_MODE | RevocationMode | expiry-only or online; explicit |
| JWT_JWKS_URL | JWKSConfig.URL | optional HTTPS only, operator-controlled |

Use DefaultConfig and explicitly set revocation mode. Default profile requires sid, sub, iss, aud, jti, exp, iat and nbf. External verifier-only profiles can disable RequireSessionID only in expiry-only mode. They must retain distinct issuer/audience/type settings and meet the strict integer NumericDate and maximum token lifetime policy.

JWKS DefaultJWKSConfig: 5-minute cache TTL; zero additional max stale; 10-second minimum refresh interval; 3-second timeout; 256 KiB max body; max 64 keys; no redirects. Configure a trust root only if needed. Cached removed keys remain accepted until TTL. Unknown-key refresh is throttled across requests. Caller cancellation does not cancel a bounded shared refresh.

Production signing should use an immutable static keyring. Remote key and subject lookups happen before the rotation transaction; the locked session identity and state are rechecked. Use separate verifier-only profiles for external issuers. Load persistent keys and inject a database pool from your application.

No implicit environment parsing, login routes, cookies, or automatic rate limiter. See SECURITY.md.

## Security hardening settings

| Suggested environment | Config field | Rule |
| --- | --- | --- |
| JWT_TRUST_PROFILE_ID | TrustProfileID | explicit stable unique identifier required for local signing and stateful verification |
| JWT_MAX_REFRESH_ROTATIONS | MaxRefreshRotations | default 10000, 1–100000, absolute per-family cap |
| JWT_OPERATION_TIMEOUT | OperationTimeout | default 5 seconds, 10 ms–30 seconds, bounded across key/identity/storage calls |

The local signed profile claim and store profile digest bind issuer, audience, algorithm, type, explicit trust ID, revocation policy, TTLs, skew, rotation quota and size policy. Changing these policy settings invalidates old local tokens and families. ActiveKID and operational timeout are not included. Use a distinct external verification-only profile with no local profile ID for third-party tokens and separate trust keys.

Stateful issuers require WithSubjectValidator. A validator returning ErrRevoked or ErrInvalid rejects an inactive subject; other errors fail closed. The validator must honor context cancellation. Use RevokeSubjectSessions when account credentials or status change.

PostgreSQL direct Store calls are bounded to ten seconds; service operations may have a shorter deadline. Memory store lock waits respect cancellation. These guarantees require injected dependencies and database drivers to honor context deadlines.

JWKS refresh uses a bounded independent context; a canceled waiter does not cancel a shared fetch. Invalidate discards keys and cancels the old fetch; BlockKey rejects that kid until a replacement provider is configured. Successful empty key sets withdraw cached keys; stale fallback only applies to failures. Broadcast changes to each instance.
