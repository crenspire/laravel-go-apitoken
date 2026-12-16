package apitoken

import (
	"context"
	"net/http"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/web"
)

// TokenCan reports whether ctx's request may use ability. A request that a
// token authenticated may use the abilities the token grants. A user who
// logged in another way, such as through the session on a route that chains
// the session, may use every ability, as Sanctum's first-party requests do. A
// guest may use none.
func TokenCan(ctx context.Context, ability string) bool {
	if token := Current(ctx); token != nil {
		return token.Can(ability)
	}

	return auth.ID(ctx) != ""
}

// TokenCant reports whether ctx's request may not use ability.
func TokenCant(ctx context.Context, ability string) bool {
	return !TokenCan(ctx, ability)
}

// TokenCanAll reports whether ctx's request may use every one of abilities,
// as [TokenCan] decides for each.
func TokenCanAll(ctx context.Context, abilities ...string) bool {
	for _, ability := range abilities {
		if !TokenCan(ctx, ability) {
			return false
		}
	}

	return true
}

// TokenCanAny reports whether ctx's request may use at least one of
// abilities, as [TokenCan] decides for each.
func TokenCanAny(ctx context.Context, abilities ...string) bool {
	for _, ability := range abilities {
		if TokenCan(ctx, ability) {
			return true
		}
	}

	return false
}

// Ability returns an auth.Ability that allows the request when its token
// grants every one of abilities, and otherwise denies it with a 403, so you
// can check abilities wherever Laravel takes one:
//
//	if err := auth.Authorize(r, apitoken.Ability[models.User]("servers:deploy")); err != nil {
//		return web.Fail(err)
//	}
//
// Combine it with your own policies to check both what the token may do and
// what its owner may do.
func Ability[U any](abilities ...string) auth.Ability[U] {
	return func(ctx context.Context, _ *U) error {
		if TokenCanAll(ctx, abilities...) {
			return nil
		}

		// A denial, not an error, so auth.Can reports false for it.
		return auth.Deny((&MissingAbilityError{Abilities: abilities}).Error())
	}
}

// CheckAbilities is middleware that lets a request through only when its
// token grants every one of Abilities. Guests get a 401 and tokens that lack
// an ability a 403:
//
//	route.Post("/servers/{server}/deploy", servers.Deploy).
//		Middleware(apitoken.CheckAbilities{Abilities: []string{"servers:read", "servers:deploy"}})
//
// Add it after the route's authentication, such as [Via].
type CheckAbilities struct {
	Abilities []string
}

// Handle runs the middleware.
func (m CheckAbilities) Handle(r *web.Request, next web.Next) *web.Response {
	if auth.ID(r) == "" {
		return web.Fail(auth.ErrUnauthenticated)
	}
	for _, ability := range m.Abilities {
		if !TokenCan(r, ability) {
			return web.Fail(&MissingAbilityError{Abilities: []string{ability}})
		}
	}

	return next(r)
}

// CheckForAnyAbility is middleware that lets a request through when its
// token grants at least one of Abilities. Guests get a 401 and tokens that
// grant none of them a 403:
//
//	route.Get("/reports", reports.Index).
//		Middleware(apitoken.CheckForAnyAbility{Abilities: []string{"reports:read", "admin"}})
type CheckForAnyAbility struct {
	Abilities []string
}

// Handle runs the middleware.
func (m CheckForAnyAbility) Handle(r *web.Request, next web.Next) *web.Response {
	if auth.ID(r) == "" {
		return web.Fail(auth.ErrUnauthenticated)
	}
	if !TokenCanAny(r, m.Abilities...) {
		return web.Fail(&MissingAbilityError{Abilities: m.Abilities})
	}

	return next(r)
}

// MissingAbilityError is a request whose token lacks the abilities a route
// or an [Ability] needs. It answers with a 403.
type MissingAbilityError struct {
	// Abilities are the abilities the token lacked, or of which it had
	// none.
	Abilities []string
}

// Error returns the message that the response shows.
func (e *MissingAbilityError) Error() string {
	return "This token doesn't have the ability: " + strings.Join(e.Abilities, ", ") + "."
}

// StatusCode returns 403.
func (*MissingAbilityError) StatusCode() int { return http.StatusForbidden }
