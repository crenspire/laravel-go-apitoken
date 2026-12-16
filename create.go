package apitoken

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/str"
)

// SecretLength is the number of random letters and digits in a token's
// secret, after the prefix.
const SecretLength = 48

// Create creates a token named name for m, a model with an ID field such as
// your User, and returns it with its plain text. A token created without
// abilities gets "*", which grants every ability:
//
//	token, err := apitoken.Create(r, user, "deploy-bot", "servers:read")
//
// The token expires after APITOKEN_EXPIRATION minutes when that is set. Use
// [CreateExpiring] for a token with an expiry of its own.
func Create[M any](ctx context.Context, m *M, name string, abilities ...string) (NewToken, error) {
	return create(ctx, m, name, nil, abilities)
}

// CreateExpiring creates a token like [Create] that stops working at
// expiresAt:
//
//	token, err := apitoken.CreateExpiring(r, user, "ci", date.Now(r).Add(24*time.Hour), "deploy")
func CreateExpiring[M any](ctx context.Context, m *M, name string, expiresAt time.Time, abilities ...string) (NewToken, error) {
	expires := expiresAt.UTC()

	return create(ctx, m, name, &expires, abilities)
}

func create[M any](ctx context.Context, m *M, name string, expiresAt *time.Time, abilities []string) (NewToken, error) {
	if m == nil {
		return NewToken{}, fmt.Errorf("apitoken: Create needs a %s, not nil", model.MorphName[M]())
	}
	if len(abilities) == 0 {
		abilities = []string{Wildcard}
	}
	secret := From(ctx).cfg.Prefix + str.Random(SecretLength)
	token := Token{
		TokenableType: model.MorphName[M](),
		TokenableID:   keyOf(m),
		Name:          name,
		Hash:          Hash(secret),
		Abilities:     db.NewJSON(abilities),
		ExpiresAt:     expiresAt,
	}
	if err := model.Create(ctx, &token); err != nil {
		return NewToken{}, err
	}

	return NewToken{Token: token, PlainText: strconv.FormatInt(token.ID, 10) + "|" + secret}, nil
}

// Hash returns the hex SHA-256 hash of a token's secret, the part of its
// plain text after "|", as the token column stores it.
func Hash(secret string) string {
	sum := sha256.Sum256([]byte(secret))

	return hex.EncodeToString(sum[:])
}

// keyOf returns m's primary key as text, as the tokenable_id column holds it.
func keyOf[M any](m *M) string {
	return fmt.Sprint(model.Keys([]M{*m})[0])
}

// keyValue returns m's primary key as its own Go type, for queries on
// tokenable_id.
func keyValue[M any](m *M) any {
	return model.Keys([]M{*m})[0]
}
