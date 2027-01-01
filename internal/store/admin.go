package store

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/console"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/store/db"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

// Postgres error codes.
const (
	foreignKeyViolation = "23503"
	uniqueViolation     = "23505"
	checkViolation      = "23514"
	exclusionViolation  = "23P01"
)

// Admin changes tenants, routes, clients, keys, and console users, connected as
// gateway_admin. Every change writes the audit log in the same transaction (S-28).
type Admin struct {
	pool     *pgxpool.Pool
	operator string
}

// OpenAdmin connects as gateway_admin and checks that the database answers. The
// audit log names operator as "operator:<name>".
func OpenAdmin(ctx context.Context, adminURL, operator string) (*Admin, error) {
	if operator == "" {
		return nil, errors.New("store: the operator needs a name for the audit log")
	}
	pool, err := openPool(ctx, adminURL, adminMaxConns)
	if err != nil {
		return nil, err
	}
	return &Admin{pool: pool, operator: operator}, nil
}

// Close closes the connection pool.
func (a *Admin) Close() { a.pool.Close() }

// change runs fn for one tenant and writes the entry it returns. No entry means
// that nothing changed.
func (a *Admin) change(ctx context.Context, tenant string, fn func(*db.Queries) (*entry, error)) error {
	return inTenant(ctx, a.pool, tenant, func(q *db.Queries) error {
		e, err := fn(q)
		if err != nil || e == nil {
			return err
		}
		return a.audit(ctx, q, tenant, *e)
	})
}

// audit needs the transaction's tenant to be set.
func (a *Admin) audit(ctx context.Context, q *db.Queries, tenant string, e entry) error {
	details, err := e.json()
	if err != nil {
		return err
	}
	err = q.InsertOperatorAudit(ctx, db.InsertOperatorAuditParams{
		TenantID: tenant, Operator: a.operator, Action: e.action, Target: e.target, Details: details,
	})
	if err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	return nil
}

// Apply makes the routes, hosts, and issuer of every tenant in snap.Tenants match
// snap, all or nothing. A listed tenant with no routes or no issuer ends up with
// none; its hosts are those of its routes. Other tenants, and all clients and
// keys, are left alone. Each tenant that really changed gets one audit entry.
//
// To move a host from one tenant to another, list both.
func (a *Admin) Apply(ctx context.Context, snap *config.Snapshot) error {
	want := map[string]settings{}
	for id, t := range snap.Tenants {
		want[id] = settings{issuer: t.Issuer}
	}
	for _, r := range snap.Routes {
		t, ok := want[r.Tenant]
		if !ok {
			return fmt.Errorf("store: apply: route %q: tenant %q is not listed", r.ID, r.Tenant)
		}
		if r.Backend == nil {
			return fmt.Errorf("store: apply: route %q: no backend", r.ID)
		}
		t.routes = append(t.routes, r)
		t.hosts = append(t.hosts, r.Host)
		want[r.Tenant] = t
	}
	tenants := slices.Sorted(maps.Keys(want))

	err := pgx.BeginFunc(ctx, a.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := q.LockApply(ctx); err != nil {
			return fmt.Errorf("lock: %w", err)
		}
		// All locks first, in one order, so that a console change can never wait for
		// us while we wait for it.
		for _, id := range tenants {
			if err := q.LockRoutes(ctx, id); err != nil {
				return fmt.Errorf("lock routes: %w", err)
			}
		}
		// Remove every listed tenant's old rows before adding any new ones, so
		// that a host can move between two of them.
		details := map[string]map[string]any{}
		for _, id := range tenants {
			old, isNew, err := clearTenant(ctx, q, id)
			if err != nil {
				return fmt.Errorf("tenant %q: %w", id, err)
			}
			details[id] = diffSettings(old, want[id])
			if isNew {
				details[id]["tenant_created"] = true
			}
		}
		for _, id := range tenants {
			if err := insertSettings(ctx, q, id, want[id]); err != nil {
				return err
			}
			if len(details[id]) == 0 {
				continue
			}
			if err := q.SetTenant(ctx, id); err != nil {
				return fmt.Errorf("set tenant: %w", err)
			}
			if err := a.audit(ctx, q, id, entry{action: "config.apply", target: id, details: details[id]}); err != nil {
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

// settings is what Apply replaces for one tenant.
type settings struct {
	routes []config.Route
	hosts  []string // may repeat
	issuer *config.Issuer
}

// clearTenant creates the tenant if it is new, and otherwise returns and removes
// its settings. The caller holds the lock on its routes.
func clearTenant(ctx context.Context, q *db.Queries, id string) (old settings, isNew bool, err error) {
	n, err := q.InsertTenant(ctx, id)
	if err != nil {
		return old, false, err
	}
	rows, err := q.TenantRoutes(ctx, id)
	if err != nil {
		return old, false, fmt.Errorf("read routes: %w", err)
	}
	for _, r := range rows {
		old.routes = append(old.routes, toRoute(r))
	}
	if old.hosts, err = q.TenantHosts(ctx, id); err != nil {
		return old, false, fmt.Errorf("read hosts: %w", err)
	}
	switch i, err := q.GetIssuer(ctx, id); {
	case err == nil:
		old.issuer = toIssuer(i)
	case !errors.Is(err, pgx.ErrNoRows):
		return old, false, fmt.Errorf("read issuer: %w", err)
	}
	if err := q.DeleteRoutes(ctx, id); err != nil {
		return old, false, fmt.Errorf("delete routes: %w", err)
	}
	if err := q.DeleteHosts(ctx, id); err != nil {
		return old, false, fmt.Errorf("delete hosts: %w", err)
	}
	if err := q.DeleteIssuer(ctx, id); err != nil {
		return old, false, fmt.Errorf("delete issuer: %w", err)
	}
	return old, n == 1, nil
}

func insertSettings(ctx context.Context, q *db.Queries, id string, s settings) error {
	if i := s.issuer; i != nil {
		err := q.InsertIssuer(ctx, db.InsertIssuerParams{
			TenantID: id, Url: i.URL, JwksUrl: i.JWKSURL, Audience: i.Audience,
			Algorithms: orEmpty(i.Algorithms), AllowPlainJwtType: i.AllowPlainJWTType,
		})
		if err != nil {
			return fmt.Errorf("tenant %q: issuer: %w", id, err)
		}
	}
	for _, h := range sortedUnique(s.hosts) {
		err := q.InsertHost(ctx, db.InsertHostParams{Host: h, TenantID: id})
		if hasCode(err, uniqueViolation) {
			return fmt.Errorf("tenant %q: host %q belongs to another tenant: %w", id, h, err)
		}
		if err != nil {
			return fmt.Errorf("tenant %q: host %q: %w", id, h, err)
		}
	}
	for _, r := range s.routes {
		if err := q.InsertRoute(ctx, routeParams(r)); err != nil {
			return fmt.Errorf("route %q: %w", r.ID, err)
		}
	}
	return nil
}

// diffSettings lists what differs. It is empty if nothing does.
func diffSettings(old, now settings) map[string]any {
	out := map[string]any{}
	add := func(name string, ids []string) {
		if len(ids) > 0 {
			slices.Sort(ids)
			out[name] = ids
		}
	}
	oldRoutes, newRoutes := map[string]config.Route{}, map[string]config.Route{}
	for _, r := range old.routes {
		oldRoutes[r.ID] = r
	}
	for _, r := range now.routes {
		newRoutes[r.ID] = r
	}
	var added, changed []string
	for id, r := range newRoutes {
		was, ok := oldRoutes[id]
		if !ok {
			added = append(added, id)
		} else if before, _ := diffRoutes(was, r); len(before) > 0 {
			changed = append(changed, id)
		}
	}
	add("routes_added", added)
	add("routes_changed", changed)
	add("routes_removed", missing(slices.Collect(maps.Keys(oldRoutes)), slices.Collect(maps.Keys(newRoutes))))
	add("hosts_added", missing(sortedUnique(now.hosts), old.hosts))
	add("hosts_removed", missing(old.hosts, now.hosts))
	if !reflect.DeepEqual(old.issuer, now.issuer) {
		out["issuer_changed"] = true
	}
	return out
}

// missing returns the items of from that are not in in.
func missing(from, in []string) []string {
	var out []string
	for _, s := range from {
		if !slices.Contains(in, s) {
			out = append(out, s)
		}
	}
	return out
}

func routeParams(r config.Route) db.InsertRouteParams {
	return db.InsertRouteParams{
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
		HealthPath:            r.HealthPath,
		MaxBodyBytes:          r.MaxBodyBytes,
		ConnectTimeoutNs:      int64(r.Timeouts.Connect),
		FirstByteTimeoutNs:    int64(r.Timeouts.FirstByte),
		ResponseIdleTimeoutNs: int64(r.Timeouts.ResponseIdle),
		TotalTimeoutNs:        int64(r.Timeouts.Total),
	}
}

// CreateClient adds a partner application to a tenant.
func (a *Admin) CreateClient(ctx context.Context, tenant, clientID string) error {
	err := a.change(ctx, tenant, func(q *db.Queries) (*entry, error) {
		err := q.InsertClient(ctx, db.InsertClientParams{TenantID: tenant, ID: clientID})
		return &entry{action: "client.create", target: clientID}, err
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
	err := a.change(ctx, tenant, func(q *db.Queries) (*entry, error) {
		return switchClient(ctx, q, tenant, clientID, enabled)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		err = identity.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: set client enabled: %w", err)
	}
	return nil
}

// switchClient returns pgx.ErrNoRows for an unknown client, and no entry if the
// client already was as wanted.
func switchClient(ctx context.Context, q *db.Queries, tenant, clientID string, enabled bool) (*entry, error) {
	// Waits for publishes and endpoint changes under way, and holds off new ones.
	if err := q.LockClient(ctx, db.LockClientParams{TenantID: tenant, ClientID: clientID}); err != nil {
		return nil, err
	}
	was, err := q.GetClient(ctx, db.GetClientParams{TenantID: tenant, ID: clientID})
	if err != nil {
		return nil, err
	}
	if was.DisabledAt.Valid != enabled {
		return nil, nil
	}
	if _, err := q.SetClientDisabled(ctx, db.SetClientDisabledParams{TenantID: tenant, ID: clientID, Disabled: !enabled}); err != nil {
		return nil, err
	}
	if enabled {
		return switchEntry(clientID, true), nil
	}
	endpoints, err := q.LockClientEndpointRows(ctx, db.LockClientEndpointRowsParams{TenantID: tenant, ClientID: clientID})
	if err != nil {
		return nil, err
	}
	left := failBatch // across all endpoints; Claim fails the rest
	for _, id := range endpoints {
		err := q.DisableEndpoint(ctx, db.DisableEndpointParams{
			TenantID: tenant, ClientID: clientID, ID: id, Reason: string(webhook.DisabledByOperator),
		})
		if err != nil {
			return nil, err
		}
		failed, err := failPending(ctx, q, tenant, id, left)
		if err != nil {
			return nil, err
		}
		left -= int32(failed) //nolint:gosec // failed is at most left
	}
	return switchEntry(clientID, false), nil
}

// CreateKey stores a key's hash. Times are kept to the microsecond, and a zero
// CreatedAt means now.
func (a *Admin) CreateKey(ctx context.Context, rec identity.KeyRecord) error {
	err := a.change(ctx, rec.Tenant, func(q *db.Queries) (*entry, error) {
		err := q.InsertKey(ctx, db.InsertKeyParams{
			TenantID:  rec.Tenant,
			ID:        rec.ID,
			ClientID:  rec.ClientID,
			Hash:      rec.Hash[:],
			Scopes:    orEmpty(rec.Scopes),
			ExpiresAt: fromTime(rec.ExpiresAt),
			RevokedAt: fromTime(rec.RevokedAt),
			CreatedAt: fromTime(rec.CreatedAt),
		})
		return &entry{action: "key.create", target: rec.ID, details: keyDetails(rec.ClientID, rec.Scopes, rec.ExpiresAt)}, err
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
	err := a.change(ctx, tenant, func(q *db.Queries) (*entry, error) { return revokeKey(ctx, q, tenant, keyID) })
	if errors.Is(err, pgx.ErrNoRows) {
		err = identity.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: revoke key: %w", err)
	}
	return nil
}

// revokeKey returns pgx.ErrNoRows for an unknown key, and no entry if the key was
// revoked before.
func revokeKey(ctx context.Context, q *db.Queries, tenant, keyID string) (*entry, error) {
	k, err := q.LockKey(ctx, db.LockKeyParams{TenantID: tenant, ID: keyID})
	if err != nil || k.RevokedAt.Valid {
		return nil, err
	}
	if _, err := q.RevokeKey(ctx, db.RevokeKeyParams{TenantID: tenant, ID: keyID}); err != nil {
		return nil, err
	}
	return &entry{action: "key.revoke", target: keyID, details: keyDetails(k.ClientID, k.Scopes, toTime(k.ExpiresAt))}, nil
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

// InviteUser lets a person sign in to the console of one tenant, if issuer vouches
// for their email address.
func (a *Admin) InviteUser(ctx context.Context, tenant, issuer, email string, role console.Role) error {
	if err := checkRole(role); err != nil {
		return err
	}
	email = strings.ToLower(email)
	id := newUserID()
	err := a.change(ctx, tenant, func(q *db.Queries) (*entry, error) {
		err := q.InsertUser(ctx, db.InsertUserParams{TenantID: tenant, ID: id, Issuer: issuer, Email: email, Role: string(role)})
		return &entry{action: "user.invite", target: id, details: map[string]any{"email": email, "role": string(role), "issuer": issuer}}, err
	})
	switch {
	case hasCode(err, foreignKeyViolation):
		return fmt.Errorf("store: invite user: tenant %q does not exist: %w", tenant, err)
	case hasCode(err, uniqueViolation):
		return fmt.Errorf("store: invite user: %s was already invited, by this or another tenant: %w", email, err)
	case hasCode(err, checkViolation):
		return fmt.Errorf("store: invite user: the email address or issuer is not valid: %w", err)
	case err != nil:
		return fmt.Errorf("store: invite user: %w", err)
	}
	return nil
}

// RemoveUser takes a person's access away and ends their sessions. It returns
// console.ErrNotFound if the tenant has no such user.
func (a *Admin) RemoveUser(ctx context.Context, tenant, email string) error {
	email = strings.ToLower(email)
	err := a.change(ctx, tenant, func(q *db.Queries) (*entry, error) {
		u, err := q.DeleteUser(ctx, db.DeleteUserParams{TenantID: tenant, Email: email})
		return &entry{action: "user.remove", target: u.ID, details: map[string]any{"email": email, "role": u.Role}}, err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		err = console.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: remove user: %w", err)
	}
	return nil
}

// SetUserRole counts from the user's next request on. It returns
// console.ErrNotFound if the tenant has no such user.
func (a *Admin) SetUserRole(ctx context.Context, tenant, email string, role console.Role) error {
	if err := checkRole(role); err != nil {
		return err
	}
	email = strings.ToLower(email)
	err := a.change(ctx, tenant, func(q *db.Queries) (*entry, error) {
		u, err := q.LockUser(ctx, db.LockUserParams{TenantID: tenant, Email: email})
		if err != nil || u.Role == string(role) {
			return nil, err
		}
		err = q.SetUserRole(ctx, db.SetUserRoleParams{TenantID: tenant, ID: u.ID, Role: string(role)})
		return &entry{action: "user.role", target: u.ID, details: map[string]any{"email": email, "before": u.Role, "after": string(role)}}, err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		err = console.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: set user role: %w", err)
	}
	return nil
}

func checkRole(r console.Role) error {
	if r != console.Admin && r != console.Viewer {
		return fmt.Errorf("store: role %q must be admin or viewer", r)
	}
	return nil
}

// newUserID returns "usr_" and 26 lower-case base32 characters, the shape the
// table requires.
func newUserID() string { return "usr_" + strings.ToLower(rand.Text()) }

func isConstraint(err error, name string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.ConstraintName == name
}

func hasCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}
