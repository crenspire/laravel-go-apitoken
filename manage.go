package apitoken

import (
	"context"
	"fmt"

	"go.laravel.com/model"
)

// Tokens returns m's tokens, newest first:
//
//	tokens, err := apitoken.Tokens(r, r.User[models.User]())
//
// Token never shows its hash in JSON, so you may return the list as is.
func Tokens[M any](ctx context.Context, m *M) ([]Token, error) {
	return OwnedBy(m).OrderByDesc("id").Get(ctx)
}

// OwnedBy returns a query for m's tokens, to filter further:
//
//	unused, err := apitoken.OwnedBy(user).WhereNull("last_used_at").Get(r)
func OwnedBy[M any](m *M) *model.Builder[Token] {
	return model.Query[Token]().
		WhereEq("tokenable_type", model.MorphName[M]()).
		WhereEq("tokenable_id", keyValue(m))
}

// Revoke deletes m's token with ID id, and reports whether m had one. It
// leaves other owners' tokens alone, so a handler may pass an ID from the
// request:
//
//	revoked, err := apitoken.Revoke(r, r.User[models.User](), id)
func Revoke[M any](ctx context.Context, m *M, id int64) (bool, error) {
	deleted, err := OwnedBy(m).WhereEq("id", id).Delete(ctx)

	return deleted > 0, err
}

// RevokeAll deletes every token of m and returns how many it deleted, such
// as when the user changes their password.
func RevokeAll[M any](ctx context.Context, m *M) (int64, error) {
	return OwnedBy(m).Delete(ctx)
}

// RevokeCurrent deletes the token that authenticated ctx's request, such as
// for a "log out" endpoint of a mobile app, and reports whether there was
// one. Later calls to [Current] in the request return nil. A transient token,
// such as one from WithToken, is only forgotten.
func RevokeCurrent(ctx context.Context) (bool, error) {
	h, ok := ctx.Value(holderKey{}).(*holder)
	if !ok {
		return false, nil
	}
	token := h.get()
	if token == nil {
		return false, nil
	}
	h.clear()
	if token.Transient() {
		return true, nil
	}

	deleted, err := model.Query[Token]().WhereEq("id", token.ID).Delete(ctx)
	if err != nil {
		return false, fmt.Errorf("apitoken: revoking the current token: %w", err)
	}

	return deleted > 0, nil
}
