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

## Session lifecycle rehearsal

The PostgreSQL integration job creates an isolated schema and two independent connection pools. Eight workers exercise 240 synthetic sessions from issue through rotation, cross-pool verification, owner-scoped revocation and an online post-revocation check. Every session must be revoked and every pair of refresh records retained. The log reports the 95th percentile for the complete sequence. Race instrumentation, synthetic identities and loopback transport make this a regression check only. No session or token values are logged by the workload.

## Direct dependency inventory

The LICENSE files in the pinned direct modules were inspected at the versions in go.mod. Retain the upstream notices in distributed software. Review the complete dependency graph and application notices again on upgrade.

| Module | Version | License in module |
| --- | --- | --- |
| filippo.io/edwards25519 | v1.2.0 | BSD 3-Clause |
| github.com/golang-jwt/jwt/v5 | v5.4.0 | MIT |
| github.com/jackc/pgx/v5 | v5.13.0 | MIT |
| go.laravel.com | v0.3.0 | MIT |

This inventory covers direct dependencies. Independent security review and release approval remain required.

## PostgreSQL driver upgrade

The purge command and PostgreSQL integration tests now use pgx v5.13.0.
The session store still accepts an application-supplied database/sql handle.
If you use file-backed PostgreSQL client certificates, test rotation before
rollout. New connections can reread the configured certificate and key, so
the service account needs continued read access. Keep these paths under
trusted control and verify that both files rotate together. See the
[pgx change notes](https://github.com/jackc/pgx/blob/v5.13.0/CHANGELOG.md).
