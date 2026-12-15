# Release gates

Initial gap report: the target public repository had size zero and no branches. All implementation was created as new source. The requested roadmap is a release contract, not a release claim.

| Release | Source implemented | Outstanding evidence |
| --- | --- | --- |
| v0.1.0 | Core sign/verify, strict config, keyring, verifier-only, native guard | Successful build, gofmt/tidy check, real guard tests, clean example run |
| v0.2.0 | PostgreSQL lifecycle, memory test store, migration, replay/revoke/purge | Real PostgreSQL concurrent rotation, rollback, lost response, purge and outage tests pass |
| v0.3.0 | HTTPS JWKS, bounded cache, rotation policy | HTTPS fixture, stale and concurrency tests pass; optional Redis denylist not implemented |
| v1.0.0 | Public API proposed | Supported framework/SQL matrix, independent security review, vulnerability checks, owner license approval, clean consumer resolution and approval to publish |

Known limits: no Redis JTI denylist, no MySQL or SQLite store; no automatic login routes; no built-in password hashing, OAuth server or OIDC provider. Only PostgreSQL is targeted for refresh persistence. The Laravel Go beta adapter remains experimental.

Baseline CI evidence is in [COMPATIBILITY.md](../COMPATIBILITY.md). Check the latest push results for the exact candidate. Record throughput and SQL latency on representative infrastructure before making performance claims.

Publish no tags until all required evidence is captured, exact module manifests normalized and checked, license/dependency review and owner approval obtained. Document upgrades and migration rollback/forward strategy. Verify clean consumer resolution using a tagged version after approval.

## Security hardening release gate

See security-hardening.md for the 14-item remediation map. The security changes are deliberately pre-release: old local tokens and the old Store/Option contracts are incompatible. Reauthentication, updated application integration and review of the credential-change ordering are required.

Do not publish or label production-ready based on passing CI alone. Confirm current govulncheck, CodeQL results, secret scanning, real PostgreSQL/guard tests, race detection, fuzz results, consistent manifests and formatting; independent review and explicit release approval remain necessary.
