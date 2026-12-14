# Security remediation record

Baseline audit: commit 881231f392953e58a0a9d420fd044c055aeb75c8.

| ID | Remediation in source | Regression evidence |
| --- | --- | --- |
| SEC-001 | Go minimum 1.27.5; x/net 0.64.0 and x/crypto 0.60.0; govulncheck | CI dependency scan |
| SEC-002 | Required SubjectValidator for stateful issuance/rotation; durable family revoke when inactive; subject-wide revoke hook | TestSecuritySubjectRevocationAndRefreshQuota; PostgreSQL security tests |
| SEC-003 | Canonical prime-order Ed25519 public-point validation through edwards25519 | TestSecurityRejectsWeakEd25519Keys; existing valid-key tests |
| SEC-004 | Explicit TrustProfileID, signed policy digest, profile-scoped SQL and memory stores | TestSecurityProfileAndPolicyIsolation; PostgreSQL isolation |
| SEC-005 | Bounded shared JWKS fetch context independent from waiters | TestJWKSSecurityCancellationAndEmergencyRevocation |
| SEC-006 | MaxRefreshRotations enforced under family lock | Quota tests in memory and PostgreSQL |
| SEC-007 | RevokeSessionForSubject atomically filters owner/profile; privileged revoke documented | Ownership tests in memory and PostgreSQL |
| SEC-008 | Pair default JSON and fmt/slog redaction; explicit Response DTO | TestSecurityCredentialRedaction |
| SEC-009 | Preflight subject/key lookup outside transaction; locked identity recheck; local signing | TestNoExternalLookupUnderRotationLockAndReplayDuringOutage |
| SEC-010 | Fresh time after key lookup, storage and guard resolution; online absolute expiry | TestSecurityRechecksExpiryAfterKeyLookup; TestExpiryAfterRevocationStoreReturns |
| SEC-011 | JWKS Invalidate with stale-flight exclusion; persistent instance-local BlockKey and empty-set withdrawal | JWKS security regression test |
| SEC-012 | Actions pinned to reviewed tag commit SHAs; CodeQL, Gitleaks, Dependabot | Workflow configuration and actual CI runs |
| SEC-013 | Sealed options; typed-nil rejection including native guard resolver | TestSecurityTypedNilAndRequiredConfig |
| SEC-014 | Overall bounded operation contexts, SQL direct deadlines, cancellation-aware memory locks | TestSecurityOperationTimeout; real PostgreSQL row-lock deadline |

These are implementation claims, not a security certification. Review current CI results on the exact final commit before marking remediation verified. External identity-store atomicity, deployment-wide key block propagation, endpoint rate limiting, authentication, CSRF, token response handling, and independent security review are application/operational responsibilities. No production pentest was performed.
