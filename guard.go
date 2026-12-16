package apitoken

import (
	"context"
	"crypto/subtle"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/web"
)

// lastUsedEvery is how often a token's last_used_at is written at most.
const lastUsedEvery = time.Minute

// Via returns the package's request guard as auth.Via middleware, so routes
// it protects accept "Authorization: Bearer <token>" for users of type U:
//
//	route.Middleware(apitoken.Via[models.User]()).Get("/me", users.Me)
//
// It is auth.Via(apitoken.User[U]).
func Via[U auth.Authenticatable]() web.Middleware {
	return auth.Via(User[U])
}

// User is a request guard for auth.Via. It reads the bearer token, finds
// the stored token by its ID and compares the secret's hash in constant
// time, rejects expired tokens and tokens of other model types than U, loads
// the token's owner with model.Find, and records the token as the request's
// current token. It writes last_used_at at most once a minute.
//
// User returns nil, nil when the request has no valid token, so auth.Via
// answers with a 401.
func User[U auth.Authenticatable](r *web.Request) (*U, error) {
	plain := r.BearerToken()
	if plain == "" {
		return nil, nil
	}
	h, ok := r.Context().Value(holderKey{}).(*holder)
	if !ok {
		return nil, errors.New("apitoken: the request has no apitoken.TokenContext middleware: list apitoken.New() in laravel.Options.Packages, and don't remove its middleware")
	}

	token, err := FindToken(r, plain)
	if err != nil || token == nil {
		return nil, err
	}
	now := date.Now(r)
	if token.TokenableType != model.MorphName[U]() || token.Expired(now, From(r).cfg.Lifetime()) {
		return nil, nil
	}

	user, err := model.Find[U](r, token.TokenableID)
	found, err := auth.Found(&user, err)
	if err != nil || found == nil {
		return nil, err
	}

	if token.LastUsedAt == nil || now.Sub(*token.LastUsedAt) >= lastUsedEvery {
		used := now.UTC()
		_, err := model.Query[Token]().WhereEq("id", token.ID).Update(r, db.Values{"last_used_at": used})
		if err != nil {
			return nil, err
		}
		token.LastUsedAt = &used
	}
	h.set(token)

	return found, nil
}

// FindToken returns the stored token whose plain text is plain, or nil if
// none matches. It accepts "<id>|<secret>", looking the token up by its ID
// and comparing the secret's hash in constant time, and a bare secret,
// looking the token up by its hash. FindToken doesn't check expiry or the
// owner's type: [User] does.
func FindToken(ctx context.Context, plain string) (*Token, error) {
	id, secret, hasID := strings.Cut(plain, "|")
	if !hasID {
		token, err := model.Query[Token]().WhereEq("token", Hash(plain)).First(ctx)
		found, err := auth.Found(&token, err)
		if err != nil || found == nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare([]byte(found.Hash), []byte(Hash(plain))) != 1 {
			return nil, nil
		}

		return found, nil
	}

	key, err := strconv.ParseInt(id, 10, 64)
	if err != nil || key <= 0 || secret == "" {
		return nil, nil
	}
	token, err := model.Find[Token](ctx, key)
	found, err := auth.Found(&token, err)
	if err != nil || found == nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(found.Hash), []byte(Hash(secret))) != 1 {
		return nil, nil
	}

	return found, nil
}

// TokenContext is global middleware that gives each request a place for its
// current token, which [User] fills in. The package appends it to the
// global middleware, so applications don't add it themselves.
type TokenContext struct{}

// Handle adds the place for the token to the request's context, unless the
// context already carries one, such as from [WithToken].
func (TokenContext) Handle(r *web.Request, next web.Next) *web.Response {
	if _, ok := r.Context().Value(holderKey{}).(*holder); ok {
		return next(r)
	}

	return next(r.WithContext(context.WithValue(r.Context(), holderKey{}, &holder{})))
}

// Current returns a copy of the token that authenticated ctx's request, or
// nil when no token did, such as for a guest or a session user.
func Current(ctx context.Context) *Token {
	h, ok := ctx.Value(holderKey{}).(*holder)
	if !ok {
		return nil
	}

	return h.get()
}

// WithToken returns a copy of ctx whose current token is token, so
// [Current], [TokenCan], and the ability middleware read it. Pair it with
// auth.WithUser for the token's owner, such as in a queued job that acts
// with the abilities of the token that dispatched it. A token with ID 0 is
// transient: [RevokeCurrent] leaves the database alone for it.
func WithToken(ctx context.Context, token *Token) context.Context {
	h := &holder{}
	if token != nil {
		h.set(token)
	}

	return context.WithValue(ctx, holderKey{}, h)
}

type holderKey struct{}

// holder carries one request's current token. Middleware may run the guard
// before the handler on another copy of the request, so the context holds a
// pointer that the guard fills in.
type holder struct {
	mu    sync.Mutex
	token *Token
}

func (h *holder) set(token *Token) {
	copied := *token
	h.mu.Lock()
	defer h.mu.Unlock()

	h.token = &copied
}

func (h *holder) get() *Token {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.token == nil {
		return nil
	}
	copied := *h.token

	return &copied
}

func (h *holder) clear() {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.token = nil
}

// Optional returns middleware that authenticates requests carrying a bearer
// token like [Via], and lets requests without one through as guests, so a
// route can serve both:
//
//	route.Middleware(apitoken.Optional[models.User]()).Get("/feed", feed.Index)
//
// A request whose token is invalid or expired still gets a 401.
func Optional[U auth.Authenticatable]() web.Middleware {
	return optional[U]{via: Via[U]()}
}

type optional[U auth.Authenticatable] struct {
	via web.Middleware
}

// Handle runs the middleware.
func (m optional[U]) Handle(r *web.Request, next web.Next) *web.Response {
	if r.BearerToken() == "" {
		// A guard with no user, so r.User and auth.User report a guest
		// instead of panicking on a route without authentication.
		return next(r.WithContext(auth.WithUser[U](r.Context(), nil)))
	}

	return m.via.Handle(r, next)
}
