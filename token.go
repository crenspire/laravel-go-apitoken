package apitoken

import (
	"slices"
	"time"

	"go.laravel.com/db"
)

// Wildcard is the ability that grants every ability. Tokens created without
// abilities get it.
const Wildcard = "*"

// Token is a personal access token, stored in the personal_access_tokens
// table. Its plain text is never stored: Token holds the SHA-256 hash of
// the secret, which JSON never shows.
//
//	tokens, err := model.Query[apitoken.Token]().WhereNull("last_used_at").Get(ctx)
type Token struct {
	ID int64 `json:"id"`
	// TokenableType is the morph name of the model that owns the token,
	// as model.MorphName returns it.
	TokenableType string `json:"tokenable_type"`
	// TokenableID is the owner's primary key, as text.
	TokenableID string `json:"tokenable_id"`
	// Name describes the token to its owner, such as "deploy-bot".
	Name string `json:"name"`
	// Hash is the hex SHA-256 hash of the token's secret.
	Hash string `json:"-" db:"token"`
	// Abilities lists what the token may do. "*" allows everything.
	Abilities db.JSON[[]string] `json:"abilities"`
	// LastUsedAt is when the token last authenticated a request, at most a
	// minute out of date, or nil if it never has.
	LastUsedAt *time.Time `json:"last_used_at"`
	// ExpiresAt is when the token stops working, or nil if only
	// APITOKEN_EXPIRATION limits it.
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// TableName returns personal_access_tokens.
func (Token) TableName() string { return "personal_access_tokens" }

// Can reports whether the token grants ability, directly or through "*".
func (t Token) Can(ability string) bool {
	return slices.Contains(t.Abilities.V, Wildcard) || slices.Contains(t.Abilities.V, ability)
}

// Cant reports whether the token lacks ability.
func (t Token) Cant(ability string) bool {
	return !t.Can(ability)
}

// CanAll reports whether the token grants every one of abilities.
func (t Token) CanAll(abilities ...string) bool {
	for _, ability := range abilities {
		if !t.Can(ability) {
			return false
		}
	}

	return true
}

// CanAny reports whether the token grants at least one of abilities. It
// reports false when abilities is empty.
func (t Token) CanAny(abilities ...string) bool {
	return slices.ContainsFunc(abilities, t.Can)
}

// Expired reports whether the token no longer works at now: its ExpiresAt
// has passed, or lifetime (Config.Lifetime, zero for none) has passed since
// it was created.
func (t Token) Expired(now time.Time, lifetime time.Duration) bool {
	if t.ExpiresAt != nil && !now.Before(*t.ExpiresAt) {
		return true
	}

	return lifetime > 0 && !now.Before(t.CreatedAt.Add(lifetime))
}

// Transient reports whether the token isn't stored, such as one that
// apitokentest.ActingAs or WithToken made up for a test or a job.
func (t Token) Transient() bool {
	return t.ID == 0
}

// NewToken is a token just created, with its plain text. The plain text is
// shown only now: give it to the token's owner, who sends it as
// "Authorization: Bearer <PlainText>".
type NewToken struct {
	// Token is the stored token.
	Token Token
	// PlainText is "<id>|<prefix><secret>".
	PlainText string
}
