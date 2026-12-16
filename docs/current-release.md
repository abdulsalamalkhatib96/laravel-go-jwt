# JWT v0.3.0-alpha.1

**Alpha for evaluation.** The Laravel Go integration targets `go.laravel.com v0.3.0`. Verification uses Go 1.27.5.

First public evaluation build with asymmetric access tokens, refresh-token rotation and replay revocation, HTTPS JWKS, PostgreSQL session persistence and an experimental Laravel Go guard. A known consumed refresh token can be handled even if the external subject lookup is unavailable.

## Installation

```sh
go get github.com/abdulsalamalkhatib96/laravel-go-jwt@v0.3.0-alpha.1
```

## Before upgrading

This alpha is being made available for isolated evaluation ahead of independent security review. The review is still pending. Do not deploy this alpha in production. Earlier local token profiles and session contracts are incompatible. Require reauthentication on upgrade. ExpiryOnly leaves access tokens valid until expiry. Select the online revocation policy if immediate checks are required.
