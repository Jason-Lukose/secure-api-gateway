package store

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	// startWait is how long a starting program tries to reach Postgres. On Cloud
	// Run the private network can need a minute after a program starts.
	startWait    = time.Minute
	startRetry   = time.Second
	startingUp   = "57P03" // Postgres is there but not ready yet
	pingDeadline = 5 * time.Second
)

// untilReachable calls ping until it works, for at most limit. An answer from
// Postgres, such as a wrong password, ends it at once.
func untilReachable(ctx context.Context, limit time.Duration, ping func(context.Context) error) error {
	end := time.Now().Add(limit)
	for first := true; ; first = false {
		try, cancel := context.WithTimeout(ctx, pingDeadline)
		err := ping(try)
		cancel()
		var answer *pgconn.PgError
		if err == nil || ctx.Err() != nil || (errors.As(err, &answer) && answer.Code != startingUp) || time.Now().After(end) {
			return err
		}
		if first {
			slog.Warn("the database does not answer yet; trying again", "for", limit.String(), "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(startRetry):
		}
	}
}
