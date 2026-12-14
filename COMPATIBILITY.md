# Compatibility and verification status

| Component | Pinned target | Evidence/status |
| --- | --- | --- |
| Official Laravel Go | go.laravel.com v0.2.0 | Tagged go.mod and auth/middleware.go inspected; matches other packages maintained by this owner. Feature test source added; compile and runtime evidence pending. |
| Additional Laravel candidate | go.laravel.com v0.3.0 | Tagged go.mod, auth/middleware.go, web/request.go and web/error.go inspected; actual build/runtime not yet validated. |
| Go | 1.27.5 (security-patched minimum) | Minimum raised after govulncheck identified GO-2026-7052, GO-2026-7051, GO-2026-7049 and GO-2026-7038 in Go 1.27.4. CI uses the patched minimum and latest compatible 1.27 patch. |
| JWT | github.com/golang-jwt/jwt/v5 v5.4.0 | Exact version pinned; published release and tagged go.mod inspected. Checksums cross-checked against published consumer go.sum files. |
| PostgreSQL | 16 (CI service) | Real two-pool integration tests written; results pending. |
| Platforms | Linux, macOS | CI targets both; supported only after successful runs. |

The security hardening changes the pre-release profile and Store contract; deploy only with forced reauthentication and a coordinated configuration update. No released compatibility claim. go.sum is seeded with pinned framework dependency checksums from the official tagged module, existing consumer checksum for go.laravel.com v0.2.0, and JWT checksums. Security updates pin golang.org/x/net v0.64.0, golang.org/x/crypto v0.60.0 and filippo.io/edwards25519 v1.2.0; Go tooling must generate/verify the exact checksums. Go module tidy and module verification are mandatory before a release. No replacements or unofficial forks.

Upstream sources:
- https://github.com/laravel/go-framework/blob/v0.2.0/go.mod
- https://github.com/laravel/go-framework/blob/v0.2.0/auth/middleware.go
- https://github.com/laravel/go-framework/blob/v0.3.0/auth/middleware.go
- https://github.com/golang-jwt/jwt/releases/tag/v5.4.0
