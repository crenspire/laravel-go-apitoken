// Package migrations creates the personal_access_tokens table.
package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// All are the package's migrations with a big integer tokenable_id column,
// as apitoken registers them when APITOKEN_KEY_TYPE is unset.
var All = For("int")

// For returns the package's migrations, with the tokenable_id column created
// as keyType ("int", "uuid", or "string").
func For(keyType string) []db.Migration {
	return []db.Migration{
		{Name: "2026_12_15_000001_create_personal_access_tokens_table", Run: createPersonalAccessTokensTable(keyType)},
	}
}

func createPersonalAccessTokensTable(keyType string) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		return schema.Create(ctx, "personal_access_tokens", func(table *schema.Blueprint) {
			table.ID()
			table.String("tokenable_type")
			switch keyType {
			case "uuid":
				table.UUID("tokenable_id")
			case "string":
				table.String("tokenable_id")
			default:
				table.BigInteger("tokenable_id")
			}
			table.Text("name")
			table.String("token").Length(64).Unique()
			table.JSON("abilities")
			table.Timestamp("last_used_at").Nullable()
			table.Timestamp("expires_at").Nullable().Index()
			table.Timestamps()

			table.Index("tokenable_type", "tokenable_id")
		})
	}
}
