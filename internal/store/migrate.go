package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Migrate brings the schema up to date, connected as gateway_owner. It is safe
// to run again, and at the same time as another: a Postgres advisory lock lets
// one caller work while the others wait.
func Migrate(ctx context.Context, ownerURL string) error {
	if err := checkURL(ownerURL); err != nil {
		return err
	}
	cfg, err := pgx.ParseConfig(ownerURL)
	if err != nil {
		return errBadURL
	}
	conn := stdlib.OpenDB(*cfg)
	defer func() { _ = conn.Close() }()

	if err := untilReachable(ctx, startWait, conn.PingContext); err != nil {
		return fmt.Errorf("store: connect: %w", err)
	}
	if err := up(ctx, conn); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	return nil
}

func up(ctx context.Context, conn *sql.DB) error {
	files, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return err
	}
	// Try the lock every second, for up to two minutes.
	locker, err := lock.NewPostgresSessionLocker(lock.WithLockTimeout(1, 120))
	if err != nil {
		return err
	}
	p, err := goose.NewProvider(goose.DialectPostgres, conn, files, goose.WithSessionLocker(locker))
	if err != nil {
		return err
	}
	_, err = p.Up(ctx)
	return err
}
