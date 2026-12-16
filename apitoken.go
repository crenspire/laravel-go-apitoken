// Package apitoken issues personal access tokens for a Laravel Go
// application's API, in the spirit of Laravel Sanctum.
//
// Any model, usually your User, can hold tokens. Creating one returns its
// plain text once; the database keeps only a SHA-256 hash of it:
//
//	token, err := apitoken.Create(r, user, "deploy-bot", "servers:read", "servers:deploy")
//	if err != nil {
//		return web.Fail(err)
//	}
//
//	return web.JSON(map[string]string{"token": token.PlainText})
//
// Protect API routes with the package's request guard, then check what the
// token may do:
//
//	route.Middleware(apitoken.Via[models.User]()).Group(func(route *routing.Router) {
//		route.Get("/servers", servers.Index).
//			Middleware(apitoken.CheckAbilities{Abilities: []string{"servers:read"}})
//	})
//
// Install it by listing it in laravel.Options.Packages:
//
//	Packages: []laravel.Package{apitoken.New()},
package apitoken

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	laravel "go.laravel.com"
	"go.laravel.com/schedule"

	"github.com/crenspire/laravel-go-apitoken/migrations"
)

// Key types for the tokenable_id column of the personal_access_tokens table.
// Pick the one that matches the primary key of the models that hold tokens.
const (
	// KeyInt stores model keys in a big integer column, for int64 IDs.
	KeyInt = "int"
	// KeyUUID stores model keys in a UUID column, for uuid.UUID IDs.
	KeyUUID = "uuid"
	// KeyString stores model keys in a string column, for ULIDs and other
	// string IDs.
	KeyString = "string"
)

// Config is the package's settings.
type Config struct {
	// KeyType is the column type of tokenable_id: KeyInt, KeyUUID, or
	// KeyString. APITOKEN_KEY_TYPE sets it, and it is KeyInt unless set.
	// Changing it after the migrations have run needs a migration of your
	// own.
	KeyType string
	// Expiration is how long a token works after it was created, in
	// minutes, on top of any expiry the token itself carries. Zero means
	// tokens don't expire unless created with one. APITOKEN_EXPIRATION sets
	// it, and it is 0 unless set.
	Expiration int
	// Prefix starts every new token's secret, such as "myapp_", so secret
	// scanners (like GitHub's) can recognise leaked tokens. It may hold
	// letters, digits, underscores, and dashes. APITOKEN_PREFIX sets it, and
	// it is empty unless set.
	Prefix string
	// SchedulePrune runs apitoken:prune-expired every day when the
	// application runs its scheduler. APITOKEN_SCHEDULE_PRUNE sets it, and
	// it is off unless set.
	SchedulePrune bool
	// PruneHours is how many hours an expired token is kept before
	// apitoken:prune-expired deletes it, and the default of its --hours
	// flag. APITOKEN_PRUNE_HOURS sets it, and it is 24 unless set.
	PruneHours int
}

// Lifetime returns Expiration as a duration, or zero when tokens don't
// expire by age.
func (cfg Config) Lifetime() time.Duration {
	return time.Duration(cfg.Expiration) * time.Minute
}

// APITokens is the package. Install it with laravel.Options.Packages.
type APITokens struct {
	configure []func(cfg *Config)
	cfg       Config
}

// New returns the package. Each configure function changes the settings that
// the package read from the environment:
//
//	apitoken.New(func(cfg *apitoken.Config) {
//		cfg.Prefix = "acme_"
//	})
func New(configure ...func(cfg *Config)) *APITokens {
	return &APITokens{configure: configure}
}

// Register installs the package in an application: its service, migration,
// the middleware that carries each request's token, the prune command, and
// optionally the daily prune.
func (p *APITokens) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := Config{
		KeyType:       env.String("APITOKEN_KEY_TYPE", KeyInt),
		Expiration:    env.Int("APITOKEN_EXPIRATION", 0),
		Prefix:        env.String("APITOKEN_PREFIX", ""),
		SchedulePrune: env.Bool("APITOKEN_SCHEDULE_PRUNE", false),
		PruneHours:    env.Int("APITOKEN_PRUNE_HOURS", 24),
	}
	for _, change := range p.configure {
		change(&cfg)
	}
	if err := cfg.check(); err != nil {
		return err
	}
	p.cfg = cfg

	app.Services(p)
	app.Migrations(migrations.For(cfg.KeyType)...)
	app.Middleware(func(m *laravel.Middleware) {
		m.Global.Append(TokenContext{})
	})
	app.Commands(&PruneCommand{tokens: p})
	if cfg.SchedulePrune {
		app.Schedule(func(ctx context.Context, s *schedule.Schedule) {
			s.Command("apitoken:prune-expired").Daily()
		})
	}

	return nil
}

// check returns a descriptive error for each setting that can't work.
func (cfg Config) check() error {
	var errs []error
	if !slices.Contains([]string{KeyInt, KeyUUID, KeyString}, cfg.KeyType) {
		errs = append(errs, fmt.Errorf("apitoken: the key type %q isn't one of int, uuid, or string: set APITOKEN_KEY_TYPE to the type of your users' IDs", cfg.KeyType))
	}
	if cfg.Expiration < 0 {
		errs = append(errs, fmt.Errorf("apitoken: the expiration is %d minutes: set APITOKEN_EXPIRATION to 0 for tokens that don't expire, or to a number of minutes", cfg.Expiration))
	}
	if cfg.PruneHours < 0 {
		errs = append(errs, fmt.Errorf("apitoken: the prune delay is %d hours: set APITOKEN_PRUNE_HOURS to 0 or more", cfg.PruneHours))
	}
	if i := strings.IndexFunc(cfg.Prefix, func(c rune) bool {
		return c > unicode.MaxASCII || !(c == '_' || c == '-' || unicode.IsLetter(c) || unicode.IsDigit(c))
	}); i >= 0 {
		errs = append(errs, fmt.Errorf("apitoken: the prefix %q has the character %q: use only ASCII letters, digits, underscores, and dashes in APITOKEN_PREFIX", cfg.Prefix, cfg.Prefix[i]))
	}
	if len(cfg.Prefix) > 32 {
		errs = append(errs, fmt.Errorf("apitoken: the prefix %q is longer than 32 characters: shorten APITOKEN_PREFIX", cfg.Prefix))
	}

	return errors.Join(errs...)
}

// Config returns the settings the package registered with.
func (p *APITokens) Config() Config {
	return p.cfg
}

// From returns the Tokens that ctx's application installed. It panics if the
// application didn't list the package in laravel.Options.Packages.
func From(ctx context.Context) *APITokens {
	return laravel.ServicesOf[*APITokens](ctx)
}
