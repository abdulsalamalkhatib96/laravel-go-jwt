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
