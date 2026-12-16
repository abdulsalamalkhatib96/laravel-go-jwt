# Compatibility and verification status

| Component | Pinned target | Evidence/status |
| --- | --- | --- |
| Official Laravel Go | go.laravel.com v0.3.0 | Primary adapter target. [Prior dual-version CI](https://github.com/abdulsalamalkhatib96/laravel-go-jwt/actions/runs/49299974519) passed guard tests with v0.2.0 and v0.3.0. |
| Go | 1.27.5 (security-patched minimum) | Minimum raised after govulncheck identified GO-2026-7052, GO-2026-7051, GO-2026-7049 and GO-2026-7038 in Go 1.27.4. CI uses the patched minimum and latest compatible 1.27 patch. |
| JWT | github.com/golang-jwt/jwt/v5 v5.4.0 | Exact version pinned; published release and tagged go.mod inspected. Checksums cross-checked against published consumer go.sum files. |
| PostgreSQL | 16 (CI service) | Two-pool integration passed in the linked baseline run. Recheck the current SHA before release. |
| Platforms | Linux, macOS | CI targets both; supported only after successful runs. |

The security hardening changes the pre-release profile and Store contract; deploy only with forced reauthentication and a coordinated configuration update. The alpha has no compatibility guarantee.

Upstream sources:
- https://github.com/laravel/go-framework/blob/v0.2.0/go.mod
- https://github.com/laravel/go-framework/blob/v0.2.0/auth/middleware.go
- https://github.com/laravel/go-framework/blob/v0.3.0/auth/middleware.go
- https://github.com/golang-jwt/jwt/releases/tag/v5.4.0
