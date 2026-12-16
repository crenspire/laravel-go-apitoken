package apitoken_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"github.com/crenspire/laravel-go-apitoken"
)

func TestCreateReturnsThePlainTextOnceAndStoresItsHash(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")

	token, err := apitoken.Create(ctx, &user, "deploy-bot", "servers:read")
	must(t, err)

	id, secret, found := strings.Cut(token.PlainText, "|")
	if !found || id != strconv.FormatInt(token.Token.ID, 10) {
		t.Fatalf("got plain text %q, want it to start with the token's ID and |", token.PlainText)
	}
	if len(secret) != apitoken.SecretLength {
		t.Fatalf("got a secret of %d characters, want %d", len(secret), apitoken.SecretLength)
	}
	sum := sha256.Sum256([]byte(secret))
	client.AssertDatabaseHas("personal_access_tokens", db.Values{
		"tokenable_type": "user",
		"name":           "deploy-bot",
		"token":          hex.EncodeToString(sum[:]),
	})
	client.AssertDatabaseMissing("personal_access_tokens", db.Values{"token": secret})
	if !token.Token.Can("servers:read") || token.Token.Can("servers:deploy") {
		t.Fatalf("got abilities %v, want only servers:read", token.Token.Abilities.V)
	}
}

func TestTokensWithoutAbilitiesGrantEverything(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")

	token, err := apitoken.Create(ctx, &user, "everything")
	must(t, err)

	if !token.Token.Can("anything") || !token.Token.CanAll("a", "b") {
		t.Fatalf("got abilities %v, want *", token.Token.Abilities.V)
	}
}

func TestThePrefixStartsTheSecret(t *testing.T) {
	client := newApp(t, laraveltest.Env(map[string]string{"APITOKEN_PREFIX": "acme_"}))
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")

	token, err := apitoken.Create(ctx, &user, "scanner")
	must(t, err)

	_, secret, _ := strings.Cut(token.PlainText, "|")
	if !strings.HasPrefix(secret, "acme_") || len(secret) != len("acme_")+apitoken.SecretLength {
		t.Fatalf("got secret %q, want acme_ and %d random characters", secret, apitoken.SecretLength)
	}
	client.WithToken(token.PlainText).GetJSON("/api/me").AssertOK()
}

func TestListingAndRevokingTokens(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	taylor := createUser(t, ctx, "Taylor")
	abigail := createUser(t, ctx, "Abigail")

	first, err := apitoken.Create(ctx, &taylor, "first")
	must(t, err)
	_, err = apitoken.Create(ctx, &taylor, "second")
	must(t, err)
	other, err := apitoken.Create(ctx, &abigail, "other")
	must(t, err)

	tokens, err := apitoken.Tokens(ctx, &taylor)
	must(t, err)
	if len(tokens) != 2 || tokens[0].Name != "second" || tokens[1].Name != "first" {
		t.Fatalf("got %v, want second and first", tokens)
	}

	revoked, err := apitoken.Revoke(ctx, &taylor, other.Token.ID)
	must(t, err)
	if revoked {
		t.Fatal("Revoke deleted another user's token")
	}
	revoked, err = apitoken.Revoke(ctx, &taylor, first.Token.ID)
	must(t, err)
	if !revoked {
		t.Fatal("Revoke didn't delete the user's token")
	}

	deleted, err := apitoken.RevokeAll(ctx, &taylor)
	must(t, err)
	if deleted != 1 {
		t.Fatalf("RevokeAll deleted %d tokens, want 1", deleted)
	}
	client.AssertDatabaseCount("personal_access_tokens", 1)
}

func TestAnInvalidKeyTypeStopsTheApplication(t *testing.T) {
	_, err := laravel.New(laravel.Options{
		Config:   laraveltest.Config(),
		Env:      config.NewEnv(map[string]string{"APITOKEN_KEY_TYPE": "bigint"}),
		Packages: []laravel.Package{apitoken.New()},
	})

	if err == nil || !strings.Contains(err.Error(), "APITOKEN_KEY_TYPE") {
		t.Fatalf("got %v, want an error about APITOKEN_KEY_TYPE", err)
	}
}

func TestAnInvalidPrefixStopsTheApplication(t *testing.T) {
	_, err := laravel.New(laravel.Options{
		Config: laraveltest.Config(),
		Env:    config.NewEnv(nil),
		Packages: []laravel.Package{apitoken.New(func(cfg *apitoken.Config) {
			cfg.Prefix = "my app|"
		})},
	})

	if err == nil || !strings.Contains(err.Error(), "APITOKEN_PREFIX") {
		t.Fatalf("got %v, want an error about APITOKEN_PREFIX", err)
	}
}

func TestPruneDeletesLongExpiredTokens(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")
	now := client.Now()

	_, err := apitoken.CreateExpiring(ctx, &user, "long gone", now.Add(-48*time.Hour))
	must(t, err)
	_, err = apitoken.CreateExpiring(ctx, &user, "just expired", now.Add(-time.Hour))
	must(t, err)
	_, err = apitoken.Create(ctx, &user, "forever")
	must(t, err)

	client.Command("apitoken:prune-expired").AssertSuccessful()
	client.AssertDatabaseCount("personal_access_tokens", 2)
	client.AssertDatabaseMissing("personal_access_tokens", db.Values{"name": "long gone"})

	client.Command("apitoken:prune-expired --hours=0").AssertSuccessful()
	client.AssertDatabaseCount("personal_access_tokens", 1)

	client.Command("apitoken:prune-expired --hours=-1").AssertExitCode(2)
}

func TestPruneDeletesTokensPastTheExpiration(t *testing.T) {
	client := newApp(t, laraveltest.Env(map[string]string{"APITOKEN_EXPIRATION": "60"}))
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")

	_, err := apitoken.Create(ctx, &user, "old")
	must(t, err)
	client.Travel(26 * time.Hour)
	_, err = apitoken.Create(ctx, &user, "new")
	must(t, err)

	client.Command("apitoken:prune-expired").AssertSuccessful()
	client.AssertDatabaseCount("personal_access_tokens", 1)
	client.AssertDatabaseHas("personal_access_tokens", db.Values{"name": "new"})
}
