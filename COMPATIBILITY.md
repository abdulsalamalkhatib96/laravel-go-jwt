# Compatibility and verification status

| Component | Pinned target | Evidence/status |
| --- | --- | --- |
| Official Laravel Go | go.laravel.com v0.2.0 | Tagged go.mod and auth/middleware.go inspected; matches other packages maintained by this owner. Feature test source added; compile and runtime evidence pending. |
| Additional Laravel candidate | go.laravel.com v0.3.0 | Tagged go.mod, auth/middleware.go, web/request.go and web/error.go inspected; actual build/runtime not yet validated. |
| Go | 1.27 (module minimum) | Required by Laravel Go; CI matrix tests minimum and latest 1.27 patch. Local execution environment was Go 1.23.2 without access to Go proxy. |
| JWT | github.com/golang-jwt/jwt/v5 v5.4.0 | Exact version pinned; published release and tagged go.mod inspected. Checksums cross-checked against published consumer go.sum files. |
| PostgreSQL | 16 (CI service) | Real two-pool integration tests written; results pending. |
| Platforms | Linux, macOS | CI targets both; supported only after successful runs. |

No released compatibility claim. go.sum is seeded with pinned framework dependency checksums from the official tagged module, existing consumer checksum for go.laravel.com v0.2.0, and JWT checksums. Go module tidy and module verification are mandatory before a release. No replacements or unofficial forks.

Upstream sources:
- https://github.com/laravel/go-framework/blob/v0.2.0/go.mod
- https://github.com/laravel/go-framework/blob/v0.2.0/auth/middleware.go
- https://github.com/laravel/go-framework/blob/v0.3.0/auth/middleware.go
- https://github.com/golang-jwt/jwt/releases/tag/v5.4.0
