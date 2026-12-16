package apitoken_test

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/laraveltest"
	"go.laravel.com/model"

	"github.com/crenspire/laravel-go-apitoken"
	"github.com/crenspire/laravel-go-apitoken/apitokentest"
)

func TestABearerTokenAuthenticatesItsOwner(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")
	token, err := apitoken.Create(ctx, &user, "cli")
	must(t, err)

	client.WithToken(token.PlainText).GetJSON("/api/me").AssertOK().AssertSee("Taylor via cli")
	client.GetJSON("/api/me").AssertUnauthorized()
}

func TestWrongMalformedAndForeignTokensAreRejected(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")
	token, err := apitoken.Create(ctx, &user, "cli")
	must(t, err)
	id, secret, _ := strings.Cut(token.PlainText, "|")

	for _, plain := range []string{
		id + "|" + strings.Repeat("x", len(secret)),
		"999|" + secret,
		"abc|" + secret,
		id + "|",
		"|",
		"garbage",
	} {
		client.WithToken(plain).GetJSON("/api/me").AssertUnauthorized()
	}

	// A token without its ID still works: it's found by its hash.
	client.WithToken(secret).GetJSON("/api/me").AssertOK()

	// A user's token doesn't log in a robot with the same ID.
	robot := Robot{Name: "R2"}
	must(t, model.Create(ctx, &robot))
	client.WithToken(token.PlainText).GetJSON("/api/robot").AssertUnauthorized()
}

func TestExpiredTokensAreRejected(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")
	token, err := apitoken.CreateExpiring(ctx, &user, "short", client.Now().Add(time.Hour))
	must(t, err)

	client.WithToken(token.PlainText).GetJSON("/api/me").AssertOK()
	client.Travel(time.Hour)
	client.WithToken(token.PlainText).GetJSON("/api/me").AssertUnauthorized()
}

func TestTheExpirationSettingLimitsEveryToken(t *testing.T) {
	client := newApp(t, laraveltest.Env(map[string]string{"APITOKEN_EXPIRATION": "30"}))
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")
	token, err := apitoken.Create(ctx, &user, "cli")
	must(t, err)

	client.Travel(29 * time.Minute)
	client.WithToken(token.PlainText).GetJSON("/api/me").AssertOK()
	client.Travel(time.Minute)
	client.WithToken(token.PlainText).GetJSON("/api/me").AssertUnauthorized()
}

func TestLastUsedAtIsWrittenAtMostOnceAMinute(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")
	token, err := apitoken.Create(ctx, &user, "cli")
	must(t, err)
	authed := client.WithToken(token.PlainText)

	client.FreezeSecond()
	first := client.Now()
	authed.GetJSON("/api/me").AssertOK()
	lastUsed := func() time.Time {
		t.Helper()
		stored := mustFind[apitoken.Token](t, client, token.Token.ID)
		if stored.LastUsedAt == nil {
			t.Fatal("last_used_at is NULL")
		}

		return *stored.LastUsedAt
	}
	if !lastUsed().Equal(first) {
		t.Fatalf("got last_used_at %v, want %v", lastUsed(), first)
	}

	client.Travel(30 * time.Second)
	authed.GetJSON("/api/me").AssertOK()
	if !lastUsed().Equal(first) {
		t.Fatalf("last_used_at changed after 30 seconds to %v", lastUsed())
	}

	client.Travel(31 * time.Second)
	authed.GetJSON("/api/me").AssertOK()
	if !lastUsed().Equal(client.Now()) {
		t.Fatalf("got last_used_at %v, want %v", lastUsed(), client.Now())
	}
}

func TestAbilityMiddleware(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")
	reader, err := apitoken.Create(ctx, &user, "reader", "servers:read", "reports:read")
	must(t, err)
	admin, err := apitoken.Create(ctx, &user, "admin", "*")
	must(t, err)

	readerClient := client.WithToken(reader.PlainText)
	readerClient.GetJSON("/api/servers").AssertOK()
	readerClient.GetJSON("/api/deploy").AssertForbidden()
	readerClient.GetJSON("/api/reports").AssertOK()

	adminClient := client.WithToken(admin.PlainText)
	adminClient.GetJSON("/api/servers").AssertOK()
	adminClient.GetJSON("/api/deploy").AssertOK()
	adminClient.GetJSON("/api/reports").AssertOK()

	client.GetJSON("/api/servers").AssertUnauthorized()
}

func TestRevokingTheCurrentToken(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")
	token, err := apitoken.Create(ctx, &user, "phone")
	must(t, err)
	authed := client.WithToken(token.PlainText)

	authed.Delete("/api/token").AssertOK().AssertSee("true")
	authed.GetJSON("/api/me").AssertUnauthorized()
	client.AssertDatabaseCount("personal_access_tokens", 0)
}

func TestOptionalRoutesAllowGuests(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")
	token, err := apitoken.Create(ctx, &user, "cli")
	must(t, err)

	client.GetJSON("/api/feed").AssertOK().AssertSee("public feed")
	client.WithToken(token.PlainText).GetJSON("/api/feed").AssertOK().AssertSee("feed for Taylor")
}

func TestActingAsWithAbilities(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")

	reader := apitokentest.ActingAs(client, &user, "servers:read")
	reader.GetJSON("/api/me").AssertOK().AssertSee("Taylor via testing")
	reader.GetJSON("/api/servers").AssertOK()
	reader.GetJSON("/api/deploy").AssertForbidden()
	reader.Delete("/api/token").AssertOK().AssertSee("true")

	if !apitoken.TokenCan(reader.Context(), "servers:read") || apitoken.TokenCan(reader.Context(), "servers:deploy") {
		t.Fatal("the acting token's abilities don't reach the client's context")
	}

	nothing := apitokentest.ActingAs(client, &user)
	nothing.GetJSON("/api/servers").AssertForbidden()

	everything := apitokentest.ActingAs(client, &user, "*")
	everything.GetJSON("/api/deploy").AssertOK()

	client.AssertDatabaseCount("personal_access_tokens", 0)
}

func TestTokenCanWithoutAToken(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")

	if apitoken.TokenCan(ctx, "servers:read") {
		t.Fatal("a guest may use an ability")
	}
	// A user logged in without a token, as through the session, may use
	// every ability.
	if !apitoken.TokenCan(client.ActingAs(&user).Context(), "servers:read") {
		t.Fatal("a session user may not use an ability")
	}
	if apitoken.Current(ctx) != nil {
		t.Fatal("Current returned a token outside a request")
	}
}

func TestTheTokenIDIsTheStoredID(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	user := createUser(t, ctx, "Taylor")
	token, err := apitoken.Create(ctx, &user, "cli")
	must(t, err)

	found, err := apitoken.FindToken(ctx, token.PlainText)
	must(t, err)
	if found == nil || strconv.FormatInt(found.ID, 10) != strconv.FormatInt(token.Token.ID, 10) {
		t.Fatalf("FindToken returned %v, want token %d", found, token.Token.ID)
	}
}
