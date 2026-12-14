# Contributing

Use Go 1.27 and small reviewed changes. Run gofmt, go vet ./..., go test ./..., go test -race ./..., go mod tidy -diff, govulncheck ./..., and the real PostgreSQL integration job.

Integration tests use a randomly named temporary schema in an explicitly configured **disposable test database**. Run:

    JWT_TEST_DATABASE_URL='test database connection' go test -tags=integration -race ./integration -count=1

Do not use production databases or secrets. New features require tests for fail-closed behavior, cancellation, concurrent requests and rollback. Do not relax JWT validation or use ActingAs to prove guard correctness.

Do not tag a release until the maintainer approves, the dependency license review and security review complete, and all release gates pass.
