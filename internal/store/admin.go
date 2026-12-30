package store

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/store/db"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

// Postgres error codes.
const (
	foreignKeyViolation = "23503"
	uniqueViolation     = "23505"
	exclusionViolation  = "23P01"
)

// Admin changes tenants, routes, clients, and keys, connected as gateway_admin.
type Admin struct{ pool *pgxpool.Pool }

// OpenAdmin connects as gateway_admin and checks that the database answers.
func OpenAdmin(ctx context.Context, adminURL string) (*Admin, error) {
	pool, err := openPool(ctx, adminURL, adminMaxConns)
	if err != nil {
		return nil, err
	}
	return &Admin{pool: pool}, nil
}

// Close closes the connection pool.
func (a *Admin) Close() { a.pool.Close() }

// Apply makes the routes and issuer of every tenant in snap.Tenants match snap,
// all or nothing. A listed tenant with no routes or no issuer ends up with none.
// Other tenants, and all clients and keys, are left alone.
//
// To move a host from one tenant to another, list both.
func (a *Admin) Apply(ctx context.Context, snap *config.Snapshot) error {
	for _, r := range snap.Routes {
		if _, ok := snap.Tenants[r.Tenant]; !ok {
			return fmt.Errorf("store: apply: route %q: tenant %q is not listed", r.ID, r.Tenant)
		}
		if r.Backend == nil {
			return fmt.Errorf("store: apply: route %q: no backend", r.ID)
		}
	}
	tenants := slices.Sorted(maps.Keys(snap.Tenants))

	err := pgx.BeginFunc(ctx, a.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := q.LockApply(ctx); err != nil {
			return fmt.Errorf("lock: %w", err)
		}
		// Remove every listed tenant's old rows before adding any new ones, so
		// that a host can move between two of them.
		for _, id := range tenants {
			if err := q.InsertTenant(ctx, id); err != nil {
				return fmt.Errorf("tenant %q: %w", id, err)
			}
			if err := q.DeleteRoutes(ctx, id); err != nil {
				return fmt.Errorf("tenant %q: delete routes: %w", id, err)
			}
			if err := q.DeleteIssuer(ctx, id); err != nil {
				return fmt.Errorf("tenant %q: delete issuer: %w", id, err)
			}
		}
		for _, id := range tenants {
			i := snap.Tenants[id].Issuer
			if i == nil {
				continue
			}
			err := q.InsertIssuer(ctx, db.InsertIssuerParams{
				TenantID: id, Url: i.URL, JwksUrl: i.JWKSURL, Audience: i.Audience,
				Algorithms: orEmpty(i.Algorithms), AllowPlainJwtType: i.AllowPlainJWTType,
			})
			if err != nil {
				return fmt.Errorf("tenant %q: issuer: %w", id, err)
			}
		}
		for _, r := range snap.Routes {
			if err := insertRoute(ctx, q, r); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("store: apply: %w", err)
	}
	return nil
}

func insertRoute(ctx context.Context, q *db.Queries, r config.Route) error {
	err := q.InsertRoute(ctx, db.InsertRouteParams{
		ID:                    r.ID,
		TenantID:              r.Tenant,
		Host:                  r.Host,
		PathPrefix:            r.PathPrefix,
		Policy:                string(r.Policy),
		Scopes:                orEmpty(r.Scopes),
		RatePerMinute:         int64(r.RateLimit.PerMinute),
		RateBurst:             int64(r.RateLimit.Burst),
		RedisDown:             string(r.RedisDown),
		Backend:               r.Backend.String(),
		MaxBodyBytes:          r.MaxBodyBytes,
		ConnectTimeoutNs:      int64(r.Timeouts.Connect),
		FirstByteTimeoutNs:    int64(r.Timeouts.FirstByte),
		ResponseIdleTimeoutNs: int64(r.Timeouts.ResponseIdle),
		TotalTimeoutNs:        int64(r.Timeouts.Total),
	})
	switch {
	case hasCode(err, exclusionViolation):
		return fmt.Errorf("route %q: host %q belongs to another tenant: %w", r.ID, r.Host, err)
	case err != nil:
		return fmt.Errorf("route %q: %w", r.ID, err)
	}
	return nil
}

// CreateClient adds a partner application to a tenant.
func (a *Admin) CreateClient(ctx context.Context, tenant, clientID string) error {
	err := inTenant(ctx, a.pool, tenant, func(q *db.Queries) error {
		return q.InsertClient(ctx, db.InsertClientParams{TenantID: tenant, ID: clientID})
	})
	switch {
	case hasCode(err, foreignKeyViolation):
		return fmt.Errorf("store: create client: tenant %q does not exist: %w", tenant, err)
	case hasCode(err, uniqueViolation):
		return fmt.Errorf("store: create client: %q already exists: %w", clientID, err)
	case err != nil:
		return fmt.Errorf("store: create client: %w", err)
	}
	return nil
}

// SetClientEnabled switches a client off or on for the operator. It returns
// identity.ErrNotFound if the tenant has no such client.
//
// Off, its API keys are refused, it gets no new events, and its endpoints are
// turned off, all at once. On again, the keys work, but the endpoints stay off
// until the partner enables them.
func (a *Admin) SetClientEnabled(ctx context.Context, tenant, clientID string, enabled bool) error {
	err := inTenant(ctx, a.pool, tenant, func(q *db.Queries) error {
		// Waits for publishes and endpoint changes under way, and holds off new ones.
		if err := q.LockClient(ctx, db.LockClientParams{TenantID: tenant, ClientID: clientID}); err != nil {
			return err
		}
		n, err := q.SetClientDisabled(ctx, db.SetClientDisabledParams{TenantID: tenant, ID: clientID, Disabled: !enabled})
		if err != nil {
			return err
		}
		if n == 0 {
			return identity.ErrNotFound
		}
		if enabled {
			return nil
		}
		endpoints, err := q.LockClientEndpointRows(ctx, db.LockClientEndpointRowsParams{TenantID: tenant, ClientID: clientID})
		if err != nil {
			return err
		}
		left := failBatch // across all endpoints; Claim fails the rest
		for _, id := range endpoints {
			err := q.DisableEndpoint(ctx, db.DisableEndpointParams{
				TenantID: tenant, ClientID: clientID, ID: id, Reason: string(webhook.DisabledByOperator),
			})
			if err != nil {
				return err
			}
			failed, err := failPending(ctx, q, tenant, id, left)
			if err != nil {
				return err
			}
			left -= int32(failed) //nolint:gosec // failed is at most left
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("store: set client enabled: %w", err)
	}
	return nil
}

// CreateKey stores a key's hash. Times are kept to the microsecond, and a zero
// CreatedAt means now.
func (a *Admin) CreateKey(ctx context.Context, rec identity.KeyRecord) error {
	err := inTenant(ctx, a.pool, rec.Tenant, func(q *db.Queries) error {
		return q.InsertKey(ctx, db.InsertKeyParams{
			TenantID:  rec.Tenant,
			ID:        rec.ID,
			ClientID:  rec.ClientID,
			Hash:      rec.Hash[:],
			Scopes:    orEmpty(rec.Scopes),
			ExpiresAt: fromTime(rec.ExpiresAt),
			RevokedAt: fromTime(rec.RevokedAt),
			CreatedAt: fromTime(rec.CreatedAt),
		})
	})
	switch {
	case hasCode(err, foreignKeyViolation):
		return fmt.Errorf("store: create key: tenant %q has no client %q: %w", rec.Tenant, rec.ClientID, err)
	case err != nil:
		// A *pgconn.PgError message names the constraint, not the values.
		return fmt.Errorf("store: create key: %w", err)
	}
	return nil
}

// RevokeKey marks a key as revoked. It returns identity.ErrNotFound if the
// tenant has no such key.
func (a *Admin) RevokeKey(ctx context.Context, tenant, keyID string) error {
	err := inTenant(ctx, a.pool, tenant, func(q *db.Queries) error {
		n, err := q.RevokeKey(ctx, db.RevokeKeyParams{TenantID: tenant, ID: keyID})
		if err == nil && n == 0 {
			return identity.ErrNotFound
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("store: revoke key: %w", err)
	}
	return nil
}

// ListKeys returns a tenant's keys, oldest first.
func (a *Admin) ListKeys(ctx context.Context, tenant string) ([]identity.KeyRecord, error) {
	var out []identity.KeyRecord
	err := inTenant(ctx, a.pool, tenant, func(q *db.Queries) error {
		rows, err := q.ListKeys(ctx, tenant)
		if err != nil {
			return err
		}
		for _, row := range rows {
			rec, err := toKeyRecord(row)
			if err != nil {
				return err
			}
			out = append(out, rec)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: list keys: %w", err)
	}
	return out, nil
}

func hasCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}
