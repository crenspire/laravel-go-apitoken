# API Tokens

<!-- crenspire:header -->
[![Go Reference](https://pkg.go.dev/badge/github.com/crenspire/laravel-go-apitoken.svg)](https://pkg.go.dev/github.com/crenspire/laravel-go-apitoken) ![Laravel Go 0.3](https://img.shields.io/badge/Laravel%20Go-0.3-ff2d20) ![Go 1.27+](https://img.shields.io/badge/go-1.27%2B-00add8) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Also available for Laravel Rust: [crenspire/laravel-rust-apitoken](https://github.com/crenspire/laravel-rust-apitoken).

<!-- crenspire:docs -->
**Documentation:** [crenspire.github.io/laravel-go-apitoken](https://crenspire.github.io/laravel-go-apitoken/)

Personal access tokens for [Laravel Go](https://laravel.com/go) APIs, in the spirit of Laravel Sanctum's API tokens.

> [!NOTE]
> Laravel Go is in beta (0.x). This package targets `go.laravel.com` v0.3 and may need changes when the framework releases breaking changes.

- [Installation](#installation)
- [Configuration](#configuration)
- [Issuing tokens](#issuing-tokens)
- [Protecting routes](#protecting-routes)
- [Token abilities](#token-abilities)
- [Listing and revoking tokens](#listing-and-revoking-tokens)
- [Token expiration and pruning](#token-expiration-and-pruning)
- [Testing](#testing)
- [Roadmap](#roadmap)

## Installation

```shell
go get github.com/crenspire/laravel-go-apitoken
```

List the package in `bootstrap/app.go`:

```go
import "github.com/crenspire/laravel-go-apitoken"

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{apitoken.New()},
		// ...
	}
}
```

Then run your migrations. The package adds the `personal_access_tokens` table:

```shell
laravel migrate
```

The package also appends a small global middleware, `apitoken.TokenContext`, that gives each request a place for the token that authenticates it. Don't remove it.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `APITOKEN_KEY_TYPE` | `int` | Column type of `tokenable_id`: `int`, `uuid`, or `string`. Set it before the first `migrate`. |
| `APITOKEN_EXPIRATION` | `0` | Minutes a token works after it's created. `0` means tokens don't expire unless created with an expiry. |
| `APITOKEN_PREFIX` | none | Starts every new token's secret, like `acme_`, so [secret scanners](https://docs.github.com/en/code-security/secret-scanning) can recognise your tokens. Letters, digits, `_` and `-`. |
| `APITOKEN_SCHEDULE_PRUNE` | `false` | Run `apitoken:prune-expired` daily from the scheduler. |
| `APITOKEN_PRUNE_HOURS` | `24` | How long expired tokens are kept before pruning. |

You may also change settings in code:

```go
apitoken.New(func(cfg *apitoken.Config) {
	cfg.Prefix = "acme_"
})
```

## Issuing tokens

Any model can own tokens, usually your `User`. `apitoken.Create` returns the token with its plain text, which is shown only once. The database keeps a SHA-256 hash of it:

```go
func Store(r *web.Request) *web.Response {
	form, err := r.Validate[CreateToken]()
	if err != nil {
		return web.Fail(err)
	}

	token, err := apitoken.Create(r, r.User[models.User](), form.Name, "servers:read")
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]string{"token": token.PlainText})
}
```

Plain text tokens look like `12|acme_V2b...` (the token's ID, a `|`, the prefix and 48 random letters and digits). Clients send them in the `Authorization` header:

```text
Authorization: Bearer 12|acme_V2b...
```

To give a token an expiry of its own:

```go
token, err := apitoken.CreateExpiring(r, user, "ci", date.Now(r).Add(24*time.Hour), "deploy")
```

## Protecting routes

`apitoken.Via` is the package's [request guard](https://laravel.com/go/docs/authentication#stateless-authentication) wrapped in `auth.Via`:

```go
func API(route *routing.Router, cfg *config.Config) {
	route.Middleware(apitoken.Via[models.User]()).Group(func(route *routing.Router) {
		route.Get("/me", users.Me)
	})
}
```

It looks the token up by its ID, compares the hash in constant time, rejects expired tokens and tokens that belong to another model type, loads the owner with `model.Find`, and updates `last_used_at` at most once a minute. Requests without a valid token get a `401`. Inside the handler, `r.User[models.User]()` is the token's owner and `apitoken.Current(r)` is the token.

It is `auth.Via(apitoken.User[U])`, so you may also pass `apitoken.User[models.User]` to `auth.Via` yourself. For routes that serve guests and token holders alike, use `apitoken.Optional`:

```go
route.Middleware(apitoken.Optional[models.User]()).Get("/feed", feed.Index)
route.Middleware(auth.Via(apitoken.User[models.User])).Get("/posts", posts.Index)
```

## Token abilities

Abilities are plain strings. A token created without abilities gets `*`, which grants all of them.

```go
if apitoken.TokenCan(r, "servers:deploy") {
	// ...
}
```

Routes can require abilities with middleware. `CheckAbilities` needs all of them and `CheckForAnyAbility` at least one. Guests get a `401`, and tokens that lack an ability get a `403`:

```go
route.Get("/servers", servers.Index).
	Middleware(apitoken.CheckAbilities{Abilities: []string{"servers:read"}})

route.Get("/reports", reports.Index).
	Middleware(apitoken.CheckForAnyAbility{Abilities: []string{"reports:read", "admin"}})
```

`apitoken.Ability` turns abilities into an `auth.Ability`, for `auth.Authorize` and `auth.Can`:

```go
if err := auth.Authorize(r, apitoken.Ability[models.User]("servers:deploy")); err != nil {
	return web.Fail(err)
}
```

As with Sanctum, a user who logged in without a token (through the session, or `auth.WithUser`) may use every ability. Remember that abilities limit the token, not the user: still check your policies.

## Listing and revoking tokens

```go
tokens, err := apitoken.Tokens(r, user)          // newest first, hashes never serialized
revoked, err := apitoken.Revoke(r, user, id)     // only deletes user's own token
deleted, err := apitoken.RevokeAll(r, user)
revoked, err := apitoken.RevokeCurrent(r)        // the token of this request, e.g. "log out"
unused, err := apitoken.OwnedBy(user).WhereNull("last_used_at").Get(r)
```

## Token expiration and pruning

A token stops working when its `expires_at` passes, or when `APITOKEN_EXPIRATION` minutes have passed since it was created. Delete expired tokens with:

```shell
laravel apitoken:prune-expired --hours=24
```

Set `APITOKEN_SCHEDULE_PRUNE=true` to run it every day, or schedule it yourself:

```go
s.Command("apitoken:prune-expired --hours=48").Daily()
```

## Testing

`apitokentest.ActingAs` sends requests as a user with a transient token that grants the abilities you list. Like `ActingAs`, it skips the guard, and nothing is stored:

```go
import "github.com/crenspire/laravel-go-apitoken/apitokentest"

func TestDeployNeedsTheAbility(t *testing.T) {
	client := tests.New(t)
	user := client.Create(factories.User)

	apitokentest.ActingAs(client, &user, "servers:read").
		Post("/api/servers/1/deploy", nil).
		AssertForbidden()
}
```

Without abilities, the token grants none; pass `"*"` for all. To test the real guard, create a token and send it:

```go
token, _ := apitoken.Create(client.Context(), &user, "test")
client.WithToken(token.PlainText).GetJSON("/api/me").AssertOK()
```

In queued jobs, `apitoken.WithToken(ctx, token)` gives code a current token, next to `auth.WithUser`.

The repository's own tests need SQLite only. Run `go mod tidy` once to resolve dependencies, then `go test ./...`.

## Roadmap

- Pluggable user lookup through the application's `auth.Users` provider (Laravel Go doesn't expose it to packages yet; the guard uses `model.Find`).
- Events for token creation and authentication.
- A CRC32 checksum suffix in tokens for offline secret-scanner validation.

## More packages

This package is one of crenspire's community packages for Laravel Go. See them all at [github.com/crenspire](https://github.com/crenspire).

## License

MIT. See [LICENSE](LICENSE).
