// Package apitokentest helps test applications that use apitoken.
//
//	client := apitokentest.ActingAs(tests.New(t), &user, "servers:read")
//
//	client.GetJSON("/api/servers").AssertOK()
//	client.Post("/api/servers/1/deploy", nil).AssertForbidden()
package apitokentest

import (
	"context"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"

	"github.com/crenspire/laravel-go-apitoken"
)

// ActingAs returns a copy of client whose requests run as user with a
// transient token that grants abilities, as Sanctum::actingAs does. Like
// laraveltest's ActingAs, it skips the request guard, so the token isn't
// stored and needs no bearer header. Without abilities the token grants
// none; pass "*" for all of them.
//
// The returned client's Context carries the user and the token too, for
// calling code that checks abilities directly.
func ActingAs[U auth.Authenticatable](client *laraveltest.Client, user *U, abilities ...string) *laraveltest.Client {
	return client.WithContext(func(ctx context.Context) context.Context {
		return apitoken.WithToken(auth.WithUser(ctx, user), Transient(user, abilities...))
	})
}

// Transient returns an unsaved token of user that grants abilities, for
// apitoken.WithToken.
func Transient[U auth.Authenticatable](user *U, abilities ...string) *apitoken.Token {
	if abilities == nil {
		abilities = []string{}
	}

	return &apitoken.Token{
		TokenableType: model.MorphName[U](),
		TokenableID:   (*user).AuthIdentifier(),
		Name:          "testing",
		Abilities:     db.NewJSON(abilities),
	}
}
