// Package example shows how to wire a preconstructed service into a native API route.
package example

import (
	"context"

	jwt "github.com/abdulsalamalkhatib96/laravel-go-jwt"
	adapter "github.com/abdulsalamalkhatib96/laravel-go-jwt/laravel"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

type User struct{ ID string }

func (u User) AuthIdentifier() string    { return u.ID }
func (u User) AuthPassword() string      { return "" }
func (u User) AuthRememberToken() string { return "" }

// Routes expects an application-owned resolver that checks active status.
// Never substitute a resolver that trusts arbitrary subject strings.
func Routes(service *jwt.Service, findActive func(context.Context, string) (*User, error)) func(*routing.Router, *config.Config) {
	return func(route *routing.Router, _ *config.Config) {
		route.Middleware(auth.Via(adapter.Guard(service, jwt.ResolverFunc[User](findActive)))).Get("/me", func(r *web.Request) *web.Response {
			return web.JSON(auth.User[User](r.Context()))
		})
	}
}
