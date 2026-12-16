package apitoken_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	"github.com/crenspire/laravel-go-apitoken"
)

// User is the test application's user model.
type User struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AuthIdentifier implements auth.Authenticatable.
func (u User) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }

// AuthPassword implements auth.Authenticatable. Test users have no password.
func (u User) AuthPassword() string { return "" }

// AuthRememberToken implements auth.Authenticatable.
func (u User) AuthRememberToken() string { return "" }

// Robot is another model that holds tokens, to check that a token of one
// type doesn't log in a model of another.
type Robot struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AuthIdentifier implements auth.Authenticatable.
func (r Robot) AuthIdentifier() string { return strconv.FormatInt(r.ID, 10) }

// AuthPassword implements auth.Authenticatable.
func (Robot) AuthPassword() string { return "" }

// AuthRememberToken implements auth.Authenticatable.
func (Robot) AuthRememberToken() string { return "" }

func createTestTables(ctx context.Context) error {
	if err := schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("name")
		table.Timestamps()
	}); err != nil {
		return err
	}

	return schema.Create(ctx, "robots", func(table *schema.Blueprint) {
		table.ID()
		table.String("name")
		table.Timestamps()
	})
}

func newApp(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	with = append([]laraveltest.Option{
		laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite::memory:"}),
		laraveltest.RefreshDatabase,
	}, with...)

	return laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{apitoken.New()},
		Migrations: []db.Migration{
			{Name: "0001_01_01_000000_create_test_tables", Run: createTestTables},
		},
		Routes: laravel.Routes{API: apiRoutes},
	}, with...)
}

func apiRoutes(route *routing.Router, _ *config.Config) {
	route.Middleware(apitoken.Via[User]()).Group(func(route *routing.Router) {
		route.Get("/me", func(r *web.Request) *web.Response {
			token := apitoken.Current(r)
			name := "none"
			if token != nil {
				name = token.Name
			}

			return web.Text(r.User[User]().Name + " via " + name)
		})
		route.Get("/servers", ok).
			Middleware(apitoken.CheckAbilities{Abilities: []string{"servers:read"}})
		route.Get("/deploy", ok).
			Middleware(apitoken.CheckAbilities{Abilities: []string{"servers:read", "servers:deploy"}})
		route.Get("/reports", ok).
			Middleware(apitoken.CheckForAnyAbility{Abilities: []string{"reports:read", "admin"}})
		route.Delete("/token", func(r *web.Request) *web.Response {
			revoked, err := apitoken.RevokeCurrent(r)
			if err != nil {
				return web.Fail(err)
			}

			return web.Text(strconv.FormatBool(revoked))
		})
	})

	route.Middleware(apitoken.Optional[User]()).Get("/feed", func(r *web.Request) *web.Response {
		if user := r.User[User](); user != nil {
			return web.Text("feed for " + user.Name)
		}

		return web.Text("public feed")
	})

	route.Middleware(apitoken.Via[Robot]()).Get("/robot", func(r *web.Request) *web.Response {
		return web.Text("robot " + r.User[Robot]().Name)
	})
}

func ok(*web.Request) *web.Response { return web.Text("ok") }

func createUser(t testing.TB, ctx context.Context, name string) User {
	t.Helper()

	user := User{Name: name}
	must(t, model.Create(ctx, &user))

	return user
}

func must(t testing.TB, err error) {
	t.Helper()

	if err != nil {
		t.Fatal(err)
	}
}

// mustFind loads the model with key, failing the test if it can't.
func mustFind[T any](t testing.TB, client *laraveltest.Client, key any) T {
	t.Helper()

	found, err := model.Find[T](client.Context(), key)
	if err != nil {
		t.Fatal(err)
	}

	return found
}
