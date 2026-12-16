# Changelog

## v0.3.0-alpha.1 — Alpha

Security hardening: patched Go floor and networking dependencies; canonical prime-order Ed25519 keys; explicit signed trust profiles and policy-bound sessions; mandatory active subject validation on refresh issuance; owner-scoped and subject-wide revocation; refresh quotas, bounded operations, post-dependency expiry validation; credential redaction; isolated JWKS refresh cancellation, cache invalidation and emergency key blocking; pinned CI, CodeQL, Gitleaks and Dependabot. These are intentional pre-release API and token compatibility changes. Existing local sessions require reauthentication.

Implemented source for strict asymmetric JWT issuance and verification, immutable keyring, optional JWKS verification, refresh session service, PostgreSQL and memory stores, online revocation, cleanup command, native Laravel Go guard, examples and tests.

The first alpha is for isolated evaluation. Independent security review is outstanding. Release gates and unresolved work are documented in docs/release.md.
