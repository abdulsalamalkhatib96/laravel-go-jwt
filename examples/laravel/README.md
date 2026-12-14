# Official Laravel Go integration

The example exposes only a protected API route. It never exposes a demo login or issues credentials through a public route. Pass an application-owned JWT service and a resolver which loads an active account, returns nil,nil for unknown or disabled users, and returns a non-nil error for a dependency failure.

Assign example.Routes(service, findActive) to laravel.Options.Routes.API. Use a dedicated stateless API route group, not a web session route. The integration test in laravel/guard_test.go runs the native Via middleware with real HTTP requests; it must pass before release. Adapt the example User to your actual application model.
