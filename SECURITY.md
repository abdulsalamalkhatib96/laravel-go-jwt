# Security policy

This repository is pre-release and not security-certified. Do not deploy it until the security and real-service tests pass and an independent review has been completed.

Report vulnerabilities privately through GitHub Private Vulnerability Reporting if enabled, or privately to the maintainer. Do not open a public issue with credentials, exploit details against a live service, or private key material.

- Rotate or revoke compromised signing keys immediately. For routine rotation publish the new public key first, switch the active signer, then retain old verification keys for the maximum token lifetime plus configured clock skew.
- Store signing keys in a secret manager; do not generate fresh production keys on every process restart.
- Use TLS everywhere. Use rate limits and no-store responses on issuance and refresh endpoints.
- Configure JWKS URL only from trusted deployment config and restrict outbound egress; never follow URLs from tokens. MaxStale is zero by default.
- Use Secure, HttpOnly, restricted-path cookies with appropriate SameSite, CSRF/origin checks if using refresh cookies. Native clients use OS secure storage.
- Enforce active-user checks at protected routes; refresh/logout authorization is application-owned. Use session revocation on suspension/password reset according to your policy.
- Do not log raw access/refresh tokens, Authorization headers, database URLs, private keys, or token payloads. Record sanitized error categories and metrics instead.
- No automatic token retry after uncertain commit. Rotate refresh tokens once per client and reauthenticate after lost response.

See docs/threat-model.md for security assumptions, exclusions and residual risks.

## Account lifecycle and operational boundaries

- Use a unique TrustProfileID and identical security policy across replicas. Never share a profile ID between distinct trust domains. Local tokens contain a signed profile/policy digest. External verifier-only profiles without the local profile claim must use independent trusted issuers/audiences/keys.
- Require the SubjectValidator to check that the account is active and eligible before issuance and refresh. On password reset, credential change or account suspension, persist the account policy first, then call RevokeSubjectSessions for every applicable trust profile; handle failure, retry operationally and do not silently reactivate the account before revocation succeeds. For strict cross-database ordering serialize credential transitions and issuance in the application. The library cannot atomically coordinate an unrelated account database.
- For user-facing logout, derive the subject and session ID from verified Claims and call RevokeSessionForSubject. RevokeSession and global Purge are administrative operations.
- Use Pair.Response() only for the intended HTTPS token response with Cache-Control: no-store. Pair's formatting/default JSON is redacted; explicit token fields, deliberate response serialization and arbitrary reflection loggers still require application redaction.
- JWKS BlockKey permanently denies a compromised key ID on that instance, even if still advertised. Invalidate cancels old fetches and clears the cache. Broadcast emergency key changes to all verifiers and persist operational deny decisions across restarts; no mechanism retroactively stops an in-flight authorization.
- Use the patched Go minimum (1.27.5 or later supported patch), review dependency vulnerabilities continuously, and use a trusted static keyring for issuance where possible.
