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

JWKS DefaultJWKSConfig: 5-minute cache TTL; zero additional max stale; 10-second minimum refresh interval; 3-second timeout; 256 KiB max body; max 64 keys; no redirects. Configure a trust root only if needed. Cached removed keys remain accepted until TTL. Unknown-key refresh is throttled across requests. A caller cancellation during a refresh may temporarily cause other requests to fail closed.

Production signing should use an immutable static keyring; network-based keys inside a rotation transaction can increase lock time. Use separate verifier-only profiles for external issuers. Load persistent keys and inject a database pool from your application.

No implicit environment parsing, login routes, cookies, or automatic rate limiter. See SECURITY.md.
