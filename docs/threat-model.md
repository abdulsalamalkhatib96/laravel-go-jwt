# Threat model and security review checklist

Assets: signing keys, live access tokens, opaque refresh tokens, session store, trusted issuer configuration, active user state.

Boundaries: untrusted HTTP clients and bearer input; trusted application credential verifier, immutable configuration, key sources and SQL primary; external JWKS endpoint with operator-controlled URL and TLS trust.

| Threat | Mitigation | Residual risk / test |
| --- | --- | --- |
| Algorithm confusion / forged JWT | Fixed method, type, key type, issuer/audience and signature; strict parsing | Profile/operator misconfiguration; hostile-token tests and independent review |
| Stolen access JWT | Short TTL; optional online session checks | Bearer tokens remain usable until expiry or revocation; in-flight request can finish |
| Refresh theft / replay | Random 256-bit token, SHA-256 hash, family lock, commit replay revocation | Legitimate parallel refresh can revoke family; clients single-flight |
| Database disclosure | No raw refresh tokens, random hashes | Subject metadata and sessions exposed; database write compromise is out of scope |
| Lost response / uncertain commit | Typed error; no retry; reauthenticate | User inconvenience; integration tests |
| Key compromise or rollover | Immutable profile; publish-before-switch; remove compromised key | Distributed cache TTL and stale interval delay removal |
| JWKS SSRF/cache stampede | Fixed HTTPS URL, no redirects, bounded body/time/cache, refresh throttle | Trusted operator URL and network DNS are assumptions; restrict egress |
| User suspension | Application resolver checks active state every request | Application must revoke relevant sessions or block refresh after suspension |
| Credential stuffing / CSRF / XSS | Application-owned rate limits, origin checks and secure storage | Not an OAuth or credential server; application security mandatory |

Security sign-off is pending. Tests are not a substitute for independent review. Do not publish a stable release without reviewing the store invariants, parser, key handling, dependency vulnerabilities, log redaction and operational runbooks.

References: RFC 7519, RFC 8725, RFC 9700, golang-jwt/jwt/v5.
