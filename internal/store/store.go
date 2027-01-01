// Package store keeps everything that must survive a restart in Postgres: tenants,
// routes, clients, key hashes, webhooks, console users, the audit log, and counts.
//
// Tenants are kept apart twice (S-13): every query on a tenant's clients or keys
// filters by tenant, and row-level security does the same inside the database in
// case a query forgets.
package store

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/store/db"
)

const (
	appMaxConns     = 10 // the gateway: snapshot reloads and uncached key lookups
	adminMaxConns   = 2  // gatewayctl runs one command at a time
	consoleMaxConns = 5
)

// errBadURL replaces the parser's error, which could quote the password.
var errBadURL = errors.New("store: need a full Postgres URL with user, host, and database")

// Store is the gateway's view, connected as gateway_app.
type Store struct{ pool *pgxpool.Pool }

// Open connects as gateway_app and checks that the database answers.
func Open(ctx context.Context, appURL string) (*Store, error) {
	pool, err := openPool(ctx, appURL, appMaxConns)
	if err != nil {
		return nil, err
	}
	return &Store{pool: pool}, nil
}

// Close closes the connection pool.
func (s *Store) Close() { s.pool.Close() }

// checkURL requires a full URL. Without one, the driver would quietly use PG*
// variables or the machine's default database, which may be someone else's.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Hostname() == "" || u.User == nil || len(u.Path) < 2 {
		return errBadURL
	}
	return nil
}

func openPool(ctx context.Context, rawURL string, maxConns int32) (*pgxpool.Pool, error) {
	if err := checkURL(rawURL); err != nil {
		return nil, err
	}
	cfg, err := pgxpool.ParseConfig(rawURL)
	if err != nil {
		return nil, errBadURL
	}
	cfg.MaxConns = maxConns
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	// The server gives up on slow work, even if the caller's context does not.
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "5s"
	cfg.ConnConfig.RuntimeParams["lock_timeout"] = "3s"
	cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "10s"

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("store: create pool: %w", err)
	}
	if err := untilReachable(ctx, startWait, pool.Ping); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: connect: %w", err)
	}
	return pool, nil
}

// inTenant runs fn in a transaction that row security limits to one tenant.
// SetTenant is local to the transaction, so the tenant cannot reach the next user
// of the pooled connection (T-39).
func inTenant(ctx context.Context, pool *pgxpool.Pool, tenant string, fn func(*db.Queries) error) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := q.SetTenant(ctx, tenant); err != nil {
			return fmt.Errorf("set tenant: %w", err)
		}
		return fn(q)
	})
}

// Snapshot returns every tenant and route. Listen and Limits are left empty:
// they are not stored. The database checks less than config does, so pass each
// tenant to config.CheckTenant before use. All tables are read at the same moment, so a concurrent
// Apply is seen completely or not at all.
func (s *Store) Snapshot(ctx context.Context) (*config.Snapshot, error) {
	snap := &config.Snapshot{Tenants: map[string]config.Tenant{}}
	opts := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	err := pgx.BeginTxFunc(ctx, s.pool, opts, func(tx pgx.Tx) error {
		q := db.New(tx)
		tenants, err := q.ListTenants(ctx)
		if err != nil {
			return fmt.Errorf("list tenants: %w", err)
		}
		for _, id := range tenants {
			snap.Tenants[id] = config.Tenant{ID: id}
		}
		issuers, err := q.ListIssuers(ctx)
		if err != nil {
			return fmt.Errorf("list issuers: %w", err)
		}
		for _, i := range issuers {
			snap.Tenants[i.TenantID] = config.Tenant{ID: i.TenantID, Issuer: toIssuer(i)}
		}
		routes, err := q.ListRoutes(ctx)
		if err != nil {
			return fmt.Errorf("list routes: %w", err)
		}
		for _, r := range routes {
			snap.Routes = append(snap.Routes, toRoute(r))
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: snapshot: %w", err)
	}
	return snap, nil
}

// APIKey returns one of tenant's keys, revoked and expired ones included: the
// caller decides. It is an identity.KeyLookup.
func (s *Store) APIKey(ctx context.Context, tenant, keyID string) (identity.KeyRecord, error) {
	var rec identity.KeyRecord
	err := inTenant(ctx, s.pool, tenant, func(q *db.Queries) error {
		row, err := q.GetKey(ctx, db.GetKeyParams{TenantID: tenant, ID: keyID})
		if err != nil {
			return err
		}
		rec, err = toKeyRecord(row.ApiKey)
		if rec.RevokedAt.IsZero() {
			rec.RevokedAt = toTime(row.DisabledAt)
		}
		return err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return identity.KeyRecord{}, identity.ErrNotFound
	case err != nil:
		return identity.KeyRecord{}, fmt.Errorf("store: look up key: %w: %w", identity.ErrUnavailable, err)
	}
	return rec, nil
}

func toIssuer(i db.Issuer) *config.Issuer {
	return &config.Issuer{
		URL: i.Url, JWKSURL: i.JwksUrl, Audience: i.Audience,
		Algorithms: i.Algorithms, AllowPlainJWTType: i.AllowPlainJwtType,
	}
}

func toRoute(r db.Route) config.Route {
	// A bad URL gives nil, which config.CheckTenant refuses for this tenant only.
	backend, _ := url.Parse(r.Backend)
	return config.Route{
		ID:           r.ID,
		Tenant:       r.TenantID,
		Host:         r.Host,
		PathPrefix:   r.PathPrefix,
		Policy:       config.Policy(r.Policy),
		Scopes:       nilIfEmpty(r.Scopes),
		RateLimit:    config.RateLimit{PerMinute: int(r.RatePerMinute), Burst: int(r.RateBurst)},
		RedisDown:    config.RedisDown(r.RedisDown),
		Backend:      backend,
		HealthPath:   r.HealthPath,
		MaxBodyBytes: r.MaxBodyBytes,
		Timeouts: config.Timeouts{
			Connect:      time.Duration(r.ConnectTimeoutNs),
			FirstByte:    time.Duration(r.FirstByteTimeoutNs),
			ResponseIdle: time.Duration(r.ResponseIdleTimeoutNs),
			Total:        time.Duration(r.TotalTimeoutNs),
		},
	}
}

func toKeyRecord(k db.ApiKey) (identity.KeyRecord, error) {
	if len(k.Hash) != 32 {
		return identity.KeyRecord{}, fmt.Errorf("key %q: stored hash is not 32 bytes", k.ID)
	}
	return identity.KeyRecord{
		ID:        k.ID,
		Tenant:    k.TenantID,
		ClientID:  k.ClientID,
		Hash:      [32]byte(k.Hash),
		Scopes:    nilIfEmpty(k.Scopes),
		ExpiresAt: toTime(k.ExpiresAt),
		RevokedAt: toTime(k.RevokedAt),
		CreatedAt: toTime(k.CreatedAt),
	}, nil
}

// NULL in the database is the zero time in Go, and the other way round.
func toTime(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}

func fromTime(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t, Valid: !t.IsZero()}
}

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

// orEmpty avoids sending NULL to a NOT NULL array column.
func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
