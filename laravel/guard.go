// Package laravel adapts JWT verification to the official Laravel Go request guard.
// Experimental compatibility target: go.laravel.com v0.2.0; v0.3.0 is a separate candidate.
package laravel

import (
	"errors"
	"net/http"

	jwt "github.com/abdulsalamalkhatib96/laravel-go-jwt"
	"go.laravel.com/web"
)

// Guard resolves an active user only after cryptographic verification.
// Return nil,nil from the resolver for disabled or nonexistent users.
// Install on stateless API routes with auth.Via(Guard(service,resolver)).
func Guard[T any](service *jwt.Service, resolver jwt.SubjectResolver[T]) func(*web.Request) (*T, error) {
	return func(r *web.Request) (*T, error) {
		if service == nil || resolver == nil {
			return nil, unavailable()
		}
		raw, err := service.BearerToken(r.Header.Values("Authorization"))
		if err != nil {
			return nil, nil
		}
		claims, err := service.Verify(r.Context(), raw)
		if err != nil {
			if jwt.IsCredentialError(err) {
				return nil, nil
			}
			if r.Context().Err() != nil {
				return nil, r.Context().Err()
			}
			return nil, unavailable()
		}
		user, err := resolver.Resolve(r.Context(), claims.Subject)
		if err != nil {
			if r.Context().Err() != nil {
				return nil, r.Context().Err()
			}
			// Resolver errors are infrastructure errors, not invalid credentials.
			return nil, unavailable()
		}
		return user, nil
	}
}

func unavailable() error {
	return &web.Error{Status: http.StatusServiceUnavailable, Message: "Authentication unavailable.", Err: errors.New("jwt: authentication dependency unavailable")}
}
