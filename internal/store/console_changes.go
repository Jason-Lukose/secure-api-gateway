package store

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/console"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/router"
	"github.com/Jason-Lukose/secure-api-gateway/internal/store/db"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

// What one tenant may make in the console. All tenants share the gateway's memory,
// its reloads, and its health checks, which run without any caller (T-86). The
// operator's Apply is not limited.
const (
	maxRoutes       = 200
	maxHealthChecks = 10
)

// CreateRoute implements console.Store.
func (s *ConsoleStore) CreateRoute(ctx context.Context, c console.Change, r config.Route) error {
	return s.change(ctx, "create route", c, func(q *db.Queries) (*entry, error) {
		routes, i, err := lockRoutes(ctx, q, c.By.Tenant, r.ID)
		if err != nil {
			return nil, err
		}
		if i >= 0 {
			return nil, console.ErrExists
		}
		if r, err = checkRoute(ctx, q, c.By.Tenant, routes, len(routes), r); err != nil {
			return nil, err
		}
		if err := q.InsertRoute(ctx, routeParams(r)); err != nil {
			return nil, routeError(err)
		}
		return &entry{action: "route.create", target: r.ID, details: map[string]any{"after": routeFields(r)}}, nil
	})
}

// UpdateRoute implements console.Store.
func (s *ConsoleStore) UpdateRoute(ctx context.Context, c console.Change, r config.Route) error {
	return s.change(ctx, "update route", c, func(q *db.Queries) (*entry, error) {
		routes, i, err := lockRoutes(ctx, q, c.By.Tenant, r.ID)
		if err != nil {
			return nil, err
		}
		if i < 0 {
			return nil, console.ErrNotFound
		}
		was := routes[i]
		if r, err = checkRoute(ctx, q, c.By.Tenant, routes, i, r); err != nil {
			return nil, err
		}
		before, after := diffRoutes(was, r)
		if len(before) == 0 {
			return nil, nil
		}
		p := routeParams(r)
		_, err = q.UpdateRoute(ctx, db.UpdateRouteParams{
			TenantID: p.TenantID, ID: p.ID, Host: p.Host, PathPrefix: p.PathPrefix, Policy: p.Policy, Scopes: p.Scopes,
			RatePerMinute: p.RatePerMinute, RateBurst: p.RateBurst, RedisDown: p.RedisDown,
			Backend: p.Backend, HealthPath: p.HealthPath, MaxBodyBytes: p.MaxBodyBytes,
			ConnectTimeoutNs: p.ConnectTimeoutNs, FirstByteTimeoutNs: p.FirstByteTimeoutNs,
			ResponseIdleTimeoutNs: p.ResponseIdleTimeoutNs, TotalTimeoutNs: p.TotalTimeoutNs,
		})
		if err != nil {
			return nil, routeError(err)
		}
		return &entry{action: "route.update", target: r.ID, details: map[string]any{"before": before, "after": after}}, nil
	})
}

// DeleteRoute implements console.Store. The entry keeps the whole route, so that
// it can be made again.
func (s *ConsoleStore) DeleteRoute(ctx context.Context, c console.Change, id string) error {
	return s.change(ctx, "delete route", c, func(q *db.Queries) (*entry, error) {
		routes, i, err := lockRoutes(ctx, q, c.By.Tenant, id)
		if err != nil {
			return nil, err
		}
		if i < 0 {
			return nil, console.ErrNotFound
		}
		if err := q.DeleteRoute(ctx, db.DeleteRouteParams{TenantID: c.By.Tenant, ID: id}); err != nil {
			return nil, err
		}
		return &entry{action: "route.delete", target: id, details: map[string]any{"before": routeFields(routes[i])}}, nil
	})
}

// lockRoutes returns a tenant's routes and the place of the one called id, or -1.
// Nobody else can change them until the transaction ends.
func lockRoutes(ctx context.Context, q *db.Queries, tenant, id string) ([]config.Route, int, error) {
	if err := q.LockRoutes(ctx, tenant); err != nil {
		return nil, 0, err
	}
	rows, err := q.TenantRoutes(ctx, tenant)
	if err != nil {
		return nil, 0, err
	}
	routes := make([]config.Route, len(rows))
	for i, r := range rows {
		routes[i] = toRoute(r)
	}
	return routes, slices.IndexFunc(routes, func(r config.Route) bool { return r.ID == id }), nil
}

// checkRoute puts r at place i of the tenant's routes, checks them together, and
// returns r as the route file would have loaded it.
func checkRoute(ctx context.Context, q *db.Queries, tenant string, routes []config.Route, i int, r config.Route) (config.Route, error) {
	r.Tenant = tenant
	if i == len(routes) && len(routes) >= maxRoutes {
		return config.Route{}, &console.InvalidError{Message: fmt.Sprintf("this company already has %d routes, the most it can have", maxRoutes)}
	}
	next := append(slices.Clone(routes[:i]), r)
	if i < len(routes) {
		next = append(next, routes[i+1:]...)
	}
	checked, err := config.CheckTenant(config.Tenant{ID: tenant}, next)
	if err == nil {
		// Also refuses /a next to /A, which the gateway could not load.
		_, err = router.New(checked)
	}
	if err != nil {
		return config.Route{}, &console.InvalidError{Message: err.Error()}
	}
	if n := healthChecks(checked); n > maxHealthChecks && n > healthChecks(routes) {
		return config.Route{}, &console.InvalidError{Message: fmt.Sprintf("health_path: routes can have at most %d different health checks", maxHealthChecks)}
	}
	hosts, err := q.TenantHosts(ctx, tenant)
	if err != nil {
		return config.Route{}, err
	}
	if !slices.Contains(hosts, checked[i].Host) {
		return config.Route{}, console.ErrHost
	}
	return checked[i], nil
}

// healthChecks counts what the gateway would ask regularly. Routes with the same
// backend and path share one check.
func healthChecks(routes []config.Route) int {
	seen := map[string]bool{}
	for _, r := range routes {
		if r.HealthPath != "" {
			seen[strings.ToLower(r.Backend.Scheme+"://"+r.Backend.Host)+r.HealthPath] = true
		}
	}
	return len(seen)
}

func routeError(err error) error {
	switch {
	case hasCode(err, uniqueViolation):
		return console.ErrExists
	case hasCode(err, foreignKeyViolation), hasCode(err, exclusionViolation):
		return console.ErrHost
	}
	return err
}

// CreateClient implements console.Store.
func (s *ConsoleStore) CreateClient(ctx context.Context, c console.Change, id string) error {
	return s.change(ctx, "create client", c, func(q *db.Queries) (*entry, error) {
		if !config.ValidName(id) {
			return nil, &console.InvalidError{Message: `id: may only contain a-z, 0-9, "-" and "_", and must start with a letter or digit`}
		}
		err := q.InsertClient(ctx, db.InsertClientParams{TenantID: c.By.Tenant, ID: id})
		if hasCode(err, uniqueViolation) {
			err = console.ErrExists
		}
		return &entry{action: "client.create", target: id}, err
	})
}

// SetClientEnabled implements console.Store. It does what the operator's switch does.
func (s *ConsoleStore) SetClientEnabled(ctx context.Context, c console.Change, id string, enabled bool) error {
	return s.change(ctx, "set client enabled", c, func(q *db.Queries) (*entry, error) {
		return switchClient(ctx, q, c.By.Tenant, id, enabled)
	})
}

// CreateKey implements console.Store. The tenant is that of c and the key starts
// active, whatever k says. A zero CreatedAt means now.
func (s *ConsoleStore) CreateKey(ctx context.Context, c console.Change, k identity.KeyRecord) error {
	return s.change(ctx, "create key", c, func(q *db.Queries) (*entry, error) {
		if err := q.ShareClient(ctx, db.ShareClientParams{TenantID: c.By.Tenant, ClientID: k.ClientID}); err != nil {
			return nil, err
		}
		client, err := q.GetClient(ctx, db.GetClientParams{TenantID: c.By.Tenant, ID: k.ClientID})
		if err != nil {
			return nil, err
		}
		if client.DisabledAt.Valid {
			return nil, console.ErrClientOff
		}
		err = q.InsertNewKey(ctx, db.InsertNewKeyParams{
			TenantID: c.By.Tenant, ID: k.ID, ClientID: k.ClientID, Hash: k.Hash[:],
			Scopes: orEmpty(k.Scopes), ExpiresAt: fromTime(k.ExpiresAt), CreatedAt: fromTime(k.CreatedAt),
		})
		if hasCode(err, uniqueViolation) {
			err = console.ErrExists
		}
		return &entry{action: "key.create", target: k.ID, details: keyDetails(k.ClientID, k.Scopes, k.ExpiresAt)}, err
	})
}

// RevokeKey implements console.Store.
func (s *ConsoleStore) RevokeKey(ctx context.Context, c console.Change, id string) error {
	return s.change(ctx, "revoke key", c, func(q *db.Queries) (*entry, error) {
		return revokeKey(ctx, q, c.By.Tenant, id)
	})
}

// SetEndpointEnabled implements console.Store.
func (s *ConsoleStore) SetEndpointEnabled(ctx context.Context, c console.Change, id string, enabled bool) (webhook.Endpoint, error) {
	set := s.disableEndpoint
	if enabled {
		set = s.enableEndpoint
	}
	out, err := set(ctx, c, id)
	if err != nil {
		return webhook.Endpoint{}, err
	}
	return out, nil
}

func (s *ConsoleStore) disableEndpoint(ctx context.Context, c console.Change, id string) (out webhook.Endpoint, err error) {
	err = s.change(ctx, "disable endpoint", c, func(q *db.Queries) (*entry, error) {
		client, err := q.EndpointClient(ctx, db.EndpointClientParams{TenantID: c.By.Tenant, ID: id})
		if err != nil {
			return nil, err
		}
		// The lock waits for publishes under way, as in the partner's disable.
		row, err := q.LockEndpoint(ctx, db.LockEndpointParams{TenantID: c.By.Tenant, ClientID: client, ID: id})
		if err != nil {
			return nil, err
		}
		out = toEndpoint(row)
		was := out.Disabled
		if was == webhook.DisabledByCompany {
			return nil, nil
		}
		if err := q.DisableEndpointByCompany(ctx, db.DisableEndpointByCompanyParams{TenantID: c.By.Tenant, ID: id}); err != nil {
			return nil, err
		}
		if _, err := failPending(ctx, q, c.By.Tenant, id, failBatch); err != nil {
			return nil, err
		}
		out.Disabled = webhook.DisabledByCompany
		return endpointEntry("endpoint.disable", row, was), nil
	})
	return out, err
}

func (s *ConsoleStore) enableEndpoint(ctx context.Context, c console.Change, id string) (out webhook.Endpoint, err error) {
	recorded := false
	err = untilEnabled(ctx, func() (done bool, failed int64, err error) {
		err = s.change(ctx, "enable endpoint", c, func(q *db.Queries) (*entry, error) {
			client, err := q.EndpointClient(ctx, db.EndpointClientParams{TenantID: c.By.Tenant, ID: id})
			if err != nil {
				return nil, err
			}
			row, err := lockToEnable(ctx, q, c.By.Tenant, client, id)
			if errors.Is(err, webhook.ErrNoClient) {
				return nil, console.ErrClientOff
			}
			if err != nil {
				return nil, err
			}
			out = toEndpoint(row)
			was := out.Disabled
			if was == "" {
				done = true
				return nil, nil
			}
			if done, failed, err = enableStep(ctx, q, row); err != nil {
				return nil, err
			}
			if !done {
				if failed == 0 || recorded {
					return nil, nil
				}
				// Old deliveries were given up. Say who did it even if the rest never happens.
				recorded = true
				e := endpointEntry("endpoint.enable", row, was)
				e.details["finished"] = false
				return e, nil
			}
			out.Disabled, out.FailingSince = "", time.Time{}
			return endpointEntry("endpoint.enable", row, was), nil
		})
		return done, failed, err
	})
	return out, err
}

// endpointEntry names only the URL's host: the rest may hold a partner's token.
func endpointEntry(action string, e db.WebhookEndpoint, was webhook.DisabledReason) *entry {
	host := ""
	if u, err := url.Parse(e.Url); err == nil {
		host = u.Host
	}
	d := map[string]any{"client_id": e.ClientID, "url_host": host}
	if was != "" {
		d["was_disabled"] = string(was)
	}
	return &entry{action: action, target: e.ID, details: d}
}

// DeleteEndpoint implements console.Store.
func (s *ConsoleStore) DeleteEndpoint(ctx context.Context, c console.Change, id string) error {
	return s.change(ctx, "delete endpoint", c, func(q *db.Queries) (*entry, error) {
		if err := q.ShareWithPurge(ctx); err != nil {
			return nil, err
		}
		client, err := q.EndpointClient(ctx, db.EndpointClientParams{TenantID: c.By.Tenant, ID: id})
		if err != nil {
			return nil, err
		}
		row, err := q.GetEndpoint(ctx, db.GetEndpointParams{TenantID: c.By.Tenant, ClientID: client, ID: id})
		if err != nil {
			return nil, err
		}
		n, err := q.DeleteEndpoint(ctx, db.DeleteEndpointParams{TenantID: c.By.Tenant, ClientID: client, ID: id})
		if err == nil && n == 0 {
			err = console.ErrNotFound
		}
		return endpointEntry("endpoint.delete", row, webhook.DisabledReason(row.DisabledReason.String)), err
	})
}

// Replay implements console.Store.
func (s *ConsoleStore) Replay(ctx context.Context, c console.Change, id string) (webhook.Delivery, error) {
	var out webhook.Delivery
	err := s.change(ctx, "replay", c, func(q *db.Queries) (*entry, error) {
		client, err := q.DeliveryClient(ctx, db.DeliveryClientParams{TenantID: c.By.Tenant, ID: id})
		if err != nil {
			return nil, err
		}
		out, err = replay(ctx, q, c.By.Tenant, client, id)
		if errors.Is(err, webhook.ErrStillPending) || errors.Is(err, webhook.ErrEndpointDisabled) {
			err = console.ErrConflict
		}
		return &entry{action: "delivery.replay", target: id, details: map[string]any{
			"client_id": client, "endpoint_id": out.EndpointID, "event_id": out.EventID,
		}}, err
	})
	if err != nil {
		return webhook.Delivery{}, err
	}
	return out, nil
}
