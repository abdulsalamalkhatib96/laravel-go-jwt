# ![Laravel Go JWT • Token rotation and revocation](https://raw.githubusercontent.com/abdulsalamalkhatib96/abdulsalamalkhatib96/main/banners/jwt.png)

[![Tagged v0.3.0-alpha.1](https://img.shields.io/badge/tag-v0.3.0--alpha.1-096879?style=flat-square)](https://github.com/abdulsalamalkhatib96/laravel-go-jwt/tree/v0.3.0-alpha.1)
[![CI on main](https://github.com/abdulsalamalkhatib96/laravel-go-jwt/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/abdulsalamalkhatib96/laravel-go-jwt/actions/workflows/ci.yml)
[![License MIT](https://img.shields.io/badge/license-MIT-14324c?style=flat-square)](LICENSE)

[Example](#core) · [All 14 packages](https://github.com/abdulsalamalkhatib96/abdulsalamalkhatib96/blob/main/PACKAGES.md) · [Releases](https://github.com/abdulsalamalkhatib96/laravel-go-jwt/releases) · [Issues](https://github.com/abdulsalamalkhatib96/laravel-go-jwt/issues)

| Tagged version | Go module | Laravel Go target | Status |
| --- | --- | --- | --- |
| [v0.3.0-alpha.1](https://github.com/abdulsalamalkhatib96/laravel-go-jwt/tree/v0.3.0-alpha.1) | 1.27.5+ | v0.3.0 | Alpha · evaluation only |

The table describes the tagged release. The current [main module](go.mod) pins Laravel Go **v0.4.0**. Use the tag above for the v0.3.0 examples below.

JWT access tokens, rotating refresh-token families and a native request guard for **official Laravel Go**.

**v0.3.0-alpha.1 — Evaluation only.** Independent review is pending. Do not deploy this alpha in production. The framework adapter targets go.laravel.com v0.3.0 (Go 1.27.5+). See [COMPATIBILITY.md](COMPATIBILITY.md) and [SECURITY.md](SECURITY.md).

## What is implemented in source

- EdDSA (Ed25519) and RS256, one fixed algorithm per trust profile.
- Strict JWT size, signature, key ID, issuer, audience, type, required claims, NumericDate, time-window and duplicate JSON validation; verifier-only mode.
- Immutable static keyring and bounded HTTPS JWKS verification with unknown-key throttling and single-flight refresh.
- Opaque 256-bit refresh tokens, SHA-256-at-rest, transactional rotation, durable replay revocation, explicit expiry-only or online family checks.
- PostgreSQL store, SQL migration and cleanup command; process-local memory store for development.
- Native auth.Via adapter with active-user resolver and generic 401/503 behavior.
- Unit, fuzz, Laravel and real PostgreSQL integration test source, and CI. Test results must be checked before use.

## Alpha installation

```sh
go get github.com/abdulsalamalkhatib96/laravel-go-jwt@v0.3.0-alpha.1
```

See the [upgrade notes](docs/current-release.md) before migrating from an earlier snapshot.

## Local development

Clone this repository and use Go 1.27.5 or a newer supported patch. Do not depend on an unreviewed development commit in production.

    go mod download
    go run ./examples/basic
    go test ./...

No password or login implementation is provided. Stateful signing requires a trusted SubjectValidator that checks current account status. Authenticate credentials, apply rate limits and verify account status in your application before calling IssuePair. Never log raw tokens.

## Core

**Choose the revocation mode explicitly.** The default is ExpiryOnly. Revoking
a refresh family in that mode leaves previously issued access tokens valid
until expiry. Use Online for session-backed requests that must enforce logout.
The snippets below assume a handler that returns an error to the application.

    pub, priv, err := ed25519.GenerateKey(rand.Reader)
    if err != nil { return err } // Load persistent keys in production.
    cfg := jwt.DefaultConfig("https://auth.example", "my-api")
    cfg.TrustProfileID = "my-api-production"
    cfg.ActiveKID = "key-2026"
    cfg.RevocationMode = jwt.Online
    keys, err := jwt.NewKeyring(cfg.Algorithm, map[string]crypto.PublicKey{"key-2026": pub})
    if err != nil { return err }
    service, err := jwt.New(cfg, jwt.WithKeys(keys), jwt.WithSigner(priv), jwt.WithStore(postgresStore), jwt.WithSubjectValidator(accountStatusValidator))
    if err != nil { return err }
    pair, err := service.IssuePair(ctx, authenticatedUserID)
    if err != nil { return err }
    // Return pair.Response() only to the authenticated caller.

On the refresh endpoint, rotate once and return the replacement only on success.

    next, err := service.Rotate(ctx, presentedRefreshToken)
    if err != nil { return err }
    // Return next.Response() over the authenticated transport.

On logout, verify the caller and revoke the corresponding session.

    claims, err := service.Verify(ctx, presentedAccessToken)
    if err != nil { return err }
    return service.RevokeSessionForSubject(ctx, claims.Subject, claims.SessionID)

See [examples/basic](examples/basic/main.go) for a complete development example. For access-only issuance select expiry-only and use IssueAccess. Verification-only requires no signer or refresh store unless online revocation is configured.

## Laravel Go

Use a stateless API route with the native auth.Via guard:

    route.Middleware(auth.Via(adapter.Guard(service, resolver))).Get("/me", handler)

The resolver implements jwt.SubjectResolver[User] and loads only active users. Return nil,nil for disabled or missing users and an error for infrastructure failures. Authorization remains the framework's responsibility. The sample is in [examples/laravel](examples/laravel).

## PostgreSQL

Use store/sql.NewPostgres with an application-managed database/sql pool. Apply store/sql/migrations/001_postgres.sql once with a migration ledger. Only PostgreSQL is targeted; no MySQL/SQLite support is implied. Use a primary/strongly consistent connection for online checks, not a lagging replica.

    JWT_DATABASE_URL='postgres connection URL' go run ./cmd/jwt-purge -batch 100

Never put a real password in shell history. Inject the connection string using your deployment secret manager. Schedule bounded cleanup until expired backlog clears.

## Security hardening compatibility

This pre-release changes the local signed profile claim and persisted profile hash. Old local access/refresh tokens are intentionally incompatible; force reauthentication and purge old session families when safe. Configure a unique stable TrustProfileID for each trust domain. The policy hash includes revocation mode, TTLs, skew, rotation and size policy; changing those settings invalidates previous local credentials. Active key ID is excluded so routine key rotation works.

The Pair type redacts tokens from fmt, slog and default JSON; call Pair.Response() only at the intended no-store token endpoint. Do not log or serialize TokenResponse outside that endpoint. RevokeSession is admin-only; end-user logout must use RevokeSessionForSubject with the subject from verified credentials.

## Important limitations

- JWT signatures do not encrypt payloads; use opaque subject identifiers and no private data.
- Expiry-only logout invalidates refresh tokens but not unexpired access JWTs. Online mode checks the session family on every request; already-running requests cannot be retroactively stopped.
- Refresh clients must single-flight rotation. If a response is lost or commit outcome uncertain, reauthenticate; do not silently retry the old token.
- Redis denylist, individual JTI denylist, MySQL/SQLite support, OAuth/OIDC server and automatic auth routes are not included.
- Public API and supported compatibility are provisional until release gates pass.

## Documentation

[Architecture](docs/architecture.md) · [Configuration](docs/configuration.md) · [Troubleshooting](docs/troubleshooting.md) · [Threat model](docs/threat-model.md) · [Release gates](docs/release.md)
