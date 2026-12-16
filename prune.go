package apitoken

import (
	"context"
	"flag"
	"time"

	"go.laravel.com/console"
	"go.laravel.com/date"
	"go.laravel.com/model"
)

// PruneCommand deletes tokens that expired some hours ago. It is
// apitoken:prune-expired:
//
//	laravel apitoken:prune-expired
//	laravel apitoken:prune-expired --hours=0
//
// Set APITOKEN_SCHEDULE_PRUNE=true to run it every day.
type PruneCommand struct {
	tokens *APITokens
	hours  int
}

// Name returns apitoken:prune-expired.
func (*PruneCommand) Name() string { return "apitoken:prune-expired" }

// Description returns the command's summary.
func (*PruneCommand) Description() string { return "Delete API tokens that expired some hours ago" }

// Flags declares --hours.
func (c *PruneCommand) Flags(flags *flag.FlagSet) {
	flags.IntVar(&c.hours, "hours", c.tokens.cfg.PruneHours, "Delete tokens that expired more than this many `hours` ago (APITOKEN_PRUNE_HOURS)")
}

// Run deletes the tokens.
func (c *PruneCommand) Run(ctx context.Context, cmd *console.Console) error {
	if c.hours < 0 {
		return console.Usagef("`--hours` must be 0 or more, not %d", c.hours)
	}
	deleted, err := PruneExpired(ctx, c.hours)
	if err != nil {
		return err
	}
	cmd.Successf("Deleted %d tokens that expired more than %d hours ago.", deleted, c.hours)

	return nil
}

// PruneExpired deletes the tokens that expired more than hours hours ago,
// through their expires_at or through APITOKEN_EXPIRATION, and returns how
// many it deleted.
func PruneExpired(ctx context.Context, hours int) (int64, error) {
	cutoff := date.Now(ctx).UTC().Add(-time.Duration(hours) * time.Hour)
	deleted, err := model.Query[Token]().Where("expires_at", "<", cutoff).Delete(ctx)
	if err != nil {
		return 0, err
	}

	lifetime := From(ctx).cfg.Lifetime()
	if lifetime <= 0 {
		return deleted, nil
	}
	aged, err := model.Query[Token]().Where("created_at", "<", cutoff.Add(-lifetime)).Delete(ctx)

	return deleted + aged, err
}
