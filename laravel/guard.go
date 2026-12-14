// Package laravel adapts JWT verification to the official Laravel Go request guard.
// Experimental compatibility target: go.laravel.com v0.2.0; v0.3.0 is a separate candidate.
package laravel

import (
	"errors"
	"net/http"
	"reflect"

	jwt "github.com/abdulsalamalkhatib96/laravel-go-jwt"
	"go.laravel.com/web"
)

// Guard resolves an active user only after cryptographic verification.
// Return nil,nil from the resolver for disabled or nonexistent users.
// Install on stateless API routes with auth.Via(Guard(service,resolver)).
func Guard[T any](service *jwt.Service, resolver jwt.SubjectResolver[T]) func(*web.Request) (*T, error) {
	return func(r *web.Request) (*T, error) {
		if service == nil || isNilResolver(resolver) {
			return nil, unavailable()
		}
		ctx, cancel := service.OperationContext(r.Context())
		defer cancel()
		raw, err := service.BearerToken(r.Header.Values("Authorization"))
		if err != nil {
			return nil, nil
		}
		claims, err := service.Verify(ctx, raw)
		if err != nil {
			if jwt.IsCredentialError(err) {
				return nil, nil
			}
			if r.Context().Err() != nil {
				return nil, r.Context().Err()
			}
			return nil, unavailable()
		}
		user, err := resolver.Resolve(ctx, claims.Subject)
		if err != nil {
			if r.Context().Err() != nil {
				return nil, r.Context().Err()
			}
			// Resolver errors are infrastructure errors, not invalid credentials.
			return nil, unavailable()
		}
		if user == nil {
			return nil, nil
		}
		if err := service.CheckFresh(ctx, claims); err != nil {
			if jwt.IsCredentialError(err) {
				return nil, nil
			}
			if r.Context().Err() != nil {
				return nil, r.Context().Err()
			}
			return nil, unavailable()
		}
		return user, nil
	}
}

func unavailable() error {
	return &web.Error{Status: http.StatusServiceUnavailable, Message: "Authentication unavailable.", Err: errors.New("jwt: authentication dependency unavailable")}
}

func isNilResolver(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	default:
		return false
	}
}
