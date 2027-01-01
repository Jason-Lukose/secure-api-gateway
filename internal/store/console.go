package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/console"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/store/db"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

// errNotAdmin refuses a change by someone who was removed, or is a viewer now.
var errNotAdmin = fmt.Errorf("the user is not an admin any more: %w", console.ErrNotInvited)

// ConsoleStore is the admin console's view, connected as gateway_console. Row
// security limits it to one tenant, and before sign-in to one person or session.
type ConsoleStore struct{ pool *pgxpool.Pool }

var _ console.Store = (*ConsoleStore)(nil)

// OpenConsole connects as gateway_console and checks that the database answers.
func OpenConsole(ctx context.Context, consoleURL string) (*ConsoleStore, error) {
	pool, err := openPool(ctx, consoleURL, consoleMaxConns)
	if err != nil {
		return nil, err
	}
	return &ConsoleStore{pool: pool}, nil
}

// Close closes the connection pool.
func (s *ConsoleStore) Close() { s.pool.Close() }

// run does fn in one tenant's transaction and names the operation in any error.
func (s *ConsoleStore) run(ctx context.Context, op, tenant string, fn func(*db.Queries) error) error {
	return consoleError(op, inTenant(ctx, s.pool, tenant, fn))
}

func consoleError(op string, err error) error {
	if err == nil {
		return nil
	}
	// An ID that cannot be stored names nothing.
	if errors.Is(err, pgx.ErrNoRows) || hasCode(err, badText) {
		err = console.ErrNotFound
	}
	return fmt.Errorf("store: %s: %w", op, err)
}

// change runs fn for an admin and writes the entry it returns, all in one
// transaction. No entry means that nothing changed. The role is checked first, so
// that others learn and lock nothing, and again by the statement that writes the
// entry, because fn may have waited.
func (s *ConsoleStore) change(ctx context.Context, op string, c console.Change, fn func(*db.Queries) (*entry, error)) error {
	return s.run(ctx, op, c.By.Tenant, func(q *db.Queries) error {
		admin, err := q.IsAdmin(ctx, db.IsAdminParams{TenantID: c.By.Tenant, ID: c.By.UserID})
		if err != nil {
			return fmt.Errorf("check the role: %w", err)
		}
		if !admin {
			return errNotAdmin
		}
		e, err := fn(q)
		if err != nil || e == nil {
			return err
		}
		details, err := e.json()
		if err != nil {
			return err
		}
		n, err := q.InsertConsoleAudit(ctx, db.InsertConsoleAuditParams{
			TenantID: c.By.Tenant, UserID: c.By.UserID,
			Action: e.action, Target: e.target, Details: details, RequestID: c.RequestID,
		})
		if err != nil {
			return fmt.Errorf("audit log: %w", err)
		}
		if n == 0 {
			return errNotAdmin
		}
		return nil
	})
}

// SignIn implements console.Store. It also deletes the user's ended sessions.
func (s *ConsoleStore) SignIn(ctx context.Context, l console.Login, session [32]byte) (console.Principal, error) {
	if l.Issuer == "" || l.Subject == "" || l.Email == "" {
		return console.Principal{}, fmt.Errorf("store: sign in: incomplete login: %w", console.ErrNotInvited)
	}
	var out console.Principal
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := q.SetLogin(ctx, db.SetLoginParams{Issuer: l.Issuer, Email: l.Email}); err != nil {
			return err
		}
		if err := q.FixSubject(ctx, db.FixSubjectParams{Subject: l.Subject, Issuer: l.Issuer, Email: l.Email}); err != nil {
			return err
		}
		u, err := q.FindLogin(ctx, db.FindLoginParams{Issuer: l.Issuer, Email: l.Email, Subject: l.Subject})
		if err != nil {
			return err
		}
		if err := q.SetTenant(ctx, u.TenantID); err != nil {
			return err
		}
		err = q.PurgeSessions(ctx, db.PurgeSessionsParams{
			TenantID: u.TenantID, UserID: u.ID,
			MaxSeconds: console.SessionMax.Seconds(), IdleSeconds: console.SessionIdle.Seconds(),
		})
		if err != nil {
			return err
		}
		out = console.Principal{Tenant: u.TenantID, UserID: u.ID, Email: u.Email, Role: console.Role(u.Role)}
		return q.InsertSession(ctx, db.InsertSessionParams{Hash: session[:], TenantID: u.TenantID, UserID: u.ID})
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows), hasCode(err, badText),
		isConstraint(err, "console_users_issuer_subject_key"), // this subject signed in before with another address
		hasCode(err, foreignKeyViolation):                     // removed a moment ago
		return console.Principal{}, fmt.Errorf("store: sign in: %w", console.ErrNotInvited)
	case err != nil:
		return console.Principal{}, fmt.Errorf("store: sign in: %w", err)
	}
	return out, nil
}

// Session implements console.Store. All times are the database's.
func (s *ConsoleStore) Session(ctx context.Context, session [32]byte) (console.Principal, error) {
	var out console.Principal
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := q.SetSession(ctx, session[:]); err != nil {
			return err
		}
		row, err := q.LiveSession(ctx, db.LiveSessionParams{
			Hash: session[:], MaxSeconds: console.SessionMax.Seconds(), IdleSeconds: console.SessionIdle.Seconds(),
		})
		if err != nil {
			return err
		}
		if err := q.SetTenant(ctx, row.TenantID); err != nil {
			return err
		}
		u, err := q.GetUser(ctx, db.GetUserParams{TenantID: row.TenantID, ID: row.UserID})
		if err != nil {
			return err
		}
		out = console.Principal{Tenant: row.TenantID, UserID: u.ID, Email: u.Email, Role: console.Role(u.Role)}
		return q.TouchSession(ctx, session[:])
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return console.Principal{}, fmt.Errorf("store: session: %w", console.ErrNoSession)
	case err != nil:
		return console.Principal{}, fmt.Errorf("store: session: %w", err)
	}
	return out, nil
}

// SignOut implements console.Store. Ending an unknown session is not an error.
func (s *ConsoleStore) SignOut(ctx context.Context, session [32]byte) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := q.SetSession(ctx, session[:]); err != nil {
			return err
		}
		return q.DeleteSession(ctx, session[:])
	})
	if err != nil {
		return fmt.Errorf("store: sign out: %w", err)
	}
	return nil
}

// list runs one query of a tenant and converts its rows.
func list[Row, T any](ctx context.Context, s *ConsoleStore, op, tenant string, query func(*db.Queries) ([]Row, error), to func(Row) (T, error)) ([]T, error) {
	var out []T
	err := s.run(ctx, op, tenant, func(q *db.Queries) error {
		rows, err := query(q)
		if err != nil {
			return err
		}
		for _, r := range rows {
			v, err := to(r)
			if err != nil {
				return err
			}
			out = append(out, v)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Users implements console.Store.
func (s *ConsoleStore) Users(ctx context.Context, tenant string) ([]console.User, error) {
	return list(ctx, s, "list users", tenant,
		func(q *db.Queries) ([]db.ListUsersRow, error) { return q.ListUsers(ctx, tenant) },
		func(r db.ListUsersRow) (console.User, error) {
			return console.User{ID: r.ID, Email: r.Email, Role: console.Role(r.Role), SignedIn: r.SignedIn, CreatedAt: toTime(r.CreatedAt)}, nil
		})
}

// Hosts implements console.Store.
func (s *ConsoleStore) Hosts(ctx context.Context, tenant string) ([]string, error) {
	return list(ctx, s, "list hosts", tenant,
		func(q *db.Queries) ([]string, error) { return q.TenantHosts(ctx, tenant) },
		func(h string) (string, error) { return h, nil })
}

// Routes implements console.Store.
func (s *ConsoleStore) Routes(ctx context.Context, tenant string) ([]config.Route, error) {
	return list(ctx, s, "list routes", tenant,
		func(q *db.Queries) ([]db.Route, error) { return q.TenantRoutes(ctx, tenant) },
		func(r db.Route) (config.Route, error) { return toRoute(r), nil })
}

// Clients implements console.Store.
func (s *ConsoleStore) Clients(ctx context.Context, tenant string) ([]console.Client, error) {
	return list(ctx, s, "list clients", tenant,
		func(q *db.Queries) ([]db.ListClientsRow, error) { return q.ListClients(ctx, tenant) },
		func(r db.ListClientsRow) (console.Client, error) {
			return console.Client{ID: r.ID, CreatedAt: toTime(r.CreatedAt), DisabledAt: toTime(r.DisabledAt)}, nil
		})
}

// Keys implements console.Store. Hash stays zero: this role may not read it.
func (s *ConsoleStore) Keys(ctx context.Context, tenant string) ([]identity.KeyRecord, error) {
	return list(ctx, s, "list keys", tenant,
		func(q *db.Queries) ([]db.ListKeysWithoutHashRow, error) { return q.ListKeysWithoutHash(ctx, tenant) },
		func(r db.ListKeysWithoutHashRow) (identity.KeyRecord, error) {
			return identity.KeyRecord{
				ID: r.ID, Tenant: tenant, ClientID: r.ClientID, Scopes: nilIfEmpty(r.Scopes),
				ExpiresAt: toTime(r.ExpiresAt), RevokedAt: toTime(r.RevokedAt), CreatedAt: toTime(r.CreatedAt),
			}, nil
		})
}

// Endpoints implements console.Store. Secrets stays empty: this role may not read
// even their IDs.
func (s *ConsoleStore) Endpoints(ctx context.Context, tenant string, p webhook.Page) ([]webhook.Endpoint, error) {
	return list(ctx, s, "list endpoints", tenant,
		func(q *db.Queries) ([]db.WebhookEndpoint, error) {
			return q.ListTenantEndpoints(ctx, db.ListTenantEndpointsParams{
				TenantID: tenant, AfterAt: fromTime(p.After.CreatedAt), AfterID: p.After.ID, MaxRows: maxRows(p),
			})
		},
		func(r db.WebhookEndpoint) (webhook.Endpoint, error) { return toEndpoint(r), nil })
}

// Deliveries implements console.Store.
func (s *ConsoleStore) Deliveries(ctx context.Context, tenant string, f webhook.DeliveryFilter, p webhook.Page) ([]webhook.Delivery, error) {
	out, err := list(ctx, s, "list deliveries", tenant,
		func(q *db.Queries) ([]db.ListTenantDeliveriesRow, error) {
			return q.ListTenantDeliveries(ctx, db.ListTenantDeliveriesParams{
				TenantID: tenant, EndpointID: f.EndpointID, EventID: f.EventID, State: string(f.State),
				AfterAt: fromTime(p.After.CreatedAt), AfterID: p.After.ID, MaxRows: maxRows(p),
			})
		},
		func(r db.ListTenantDeliveriesRow) (webhook.Delivery, error) {
			return toDelivery(r.WebhookDelivery, r.EventType), nil
		})
	// A filter that cannot be stored matches nothing.
	if errors.Is(err, console.ErrNotFound) {
		return nil, nil
	}
	return out, err
}

// Delivery implements console.Store.
func (s *ConsoleStore) Delivery(ctx context.Context, tenant, id string) (webhook.Delivery, []webhook.Attempt, error) {
	var (
		out      webhook.Delivery
		attempts []webhook.Attempt
	)
	err := s.run(ctx, "get delivery", tenant, func(q *db.Queries) error {
		client, err := q.DeliveryClient(ctx, db.DeliveryClientParams{TenantID: tenant, ID: id})
		if err != nil {
			return err
		}
		out, attempts, err = getDelivery(ctx, q, tenant, client, id)
		return err
	})
	if err != nil {
		return webhook.Delivery{}, nil, err
	}
	return out, attempts, nil
}

// Audit implements console.Store.
func (s *ConsoleStore) Audit(ctx context.Context, tenant string, before int64, limit int) ([]console.AuditEntry, error) {
	return list(ctx, s, "list audit log", tenant,
		func(q *db.Queries) ([]db.ListAuditRow, error) {
			return q.ListAudit(ctx, db.ListAuditParams{TenantID: tenant, Before: before, MaxRows: clampInt32(limit)})
		},
		func(r db.ListAuditRow) (console.AuditEntry, error) {
			e := console.AuditEntry{ID: r.ID, At: toTime(r.At), Actor: r.Actor, Action: r.Action, Target: r.Target, RequestID: r.RequestID}
			if err := json.Unmarshal(r.Details, &e.Details); err != nil {
				return e, fmt.Errorf("entry %d: %w", r.ID, err)
			}
			return e, nil
		})
}
