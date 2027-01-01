package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/console"
	"github.com/Jason-Lukose/secure-api-gateway/internal/store/db"
)

// A company cannot block or discover the route IDs of another one.
func TestT84_RouteIDsBelongToTheTenant(t *testing.T) {
	d := newDesk(t)
	second := d.newTenant()
	theirs := route(t, second, d.assign(second), "/x")
	mine := d.newRoute(d.host)
	mine.ID = theirs.ID
	c := d.as(d.tenant, console.Admin)
	if err := d.cs.CreateRoute(d.ctx, c, mine); err != nil {
		t.Fatal(err)
	}
	d.apply(snapshot([]config.Route{theirs}, config.Tenant{ID: second}))
	if err := d.cs.DeleteRoute(d.ctx, c, mine.ID); err != nil {
		t.Fatal(err)
	}
	if _, routes, _ := d.loaded(second); len(routes) != 1 || routes[0].ID != theirs.ID {
		t.Errorf("the other tenant now has %+v", routes)
	}
}

func TestT86_TenantLimits(t *testing.T) {
	d := newDesk(t)
	c := d.as(d.tenant, console.Admin)
	var routes []config.Route
	for i := range maxRoutes {
		r := route(t, d.tenant, d.host, fmt.Sprintf("/r%d", i))
		if i < maxHealthChecks {
			r.HealthPath = fmt.Sprintf("/health%d", i)
		}
		routes = append(routes, r)
	}
	d.apply(snapshot(routes, config.Tenant{ID: d.tenant}))
	refused := func(err error, text string) {
		t.Helper()
		var inv *console.InvalidError
		if !errors.As(err, &inv) || !strings.Contains(inv.Message, text) {
			t.Errorf("got %v, want %q", err, text)
		}
	}
	refused(d.cs.CreateRoute(d.ctx, c, d.newRoute(d.host)), "200 routes")

	r := routes[maxRoutes-1]
	r.HealthPath = "/health0"
	if err := d.cs.UpdateRoute(d.ctx, c, r); err != nil {
		t.Errorf("a health check that exists already: %v", err)
	}
	r.HealthPath = "/another"
	refused(d.cs.UpdateRoute(d.ctx, c, r), "health checks")
	if err := d.cs.DeleteRoute(d.ctx, c, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.cs.CreateRoute(d.ctx, c, d.newRoute(d.host)); err != nil {
		t.Errorf("after one was deleted: %v", err)
	}
}

// Turning on an endpoint first gives up its old deliveries, in batches. If that
// stops half way, the log must still say who began it.
func TestS28_HalfFinishedEnableIsRecorded(t *testing.T) {
	smallBatches(t, 2)
	d := newDesk(t)
	c := d.as(d.tenant, console.Admin)
	ep := d.endpoint()
	d.publish(7)
	if _, err := d.cs.SetEndpointEnabled(d.ctx, c, ep.ID, false); err != nil {
		t.Fatal(err)
	}
	tx, err := connect(t, d.url(t, "worker")).Begin(d.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(d.ctx) }()
	if _, err := tx.Exec(d.ctx, "SELECT 1 FROM webhook_deliveries WHERE state = 'pending' LIMIT 1 FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	was := len(d.entries(d.tenant))
	ctx, cancel := context.WithTimeout(d.ctx, time.Second)
	defer cancel()
	if _, err := d.cs.SetEndpointEnabled(ctx, c, ep.ID, true); err == nil {
		t.Fatal("it finished although one delivery was locked")
	}
	got := d.entries(d.tenant)
	if len(got) != was+1 || got[0].Action != "endpoint.enable" || got[0].Actor != c.By.Email || got[0].Details["finished"] != false {
		t.Errorf("%d new entries, last %+v", len(got)-was, got[0])
	}
	if d.get(ep.ID).Disabled == "" || d.pending() != 1 {
		t.Errorf("reason %q, %d pending", d.get(ep.ID).Disabled, d.pending())
	}
}

// Changes that must take turns wait for the same lock.
func TestS13_ChangesTakeTurns(t *testing.T) {
	d := newDesk(t)
	c := d.as(d.tenant, console.Admin)
	for name, tc := range map[string]struct {
		lock func(*db.Queries) error
		call func(context.Context) error
	}{
		"apply waits for the console": {
			func(q *db.Queries) error { return q.LockRoutes(d.ctx, d.tenant) },
			func(ctx context.Context) error {
				return d.admin.Apply(ctx, snapshot([]config.Route{route(t, d.tenant, d.host, "/"+random())}, config.Tenant{ID: d.tenant}))
			},
		},
		"a new key waits for its client's switch": {
			func(q *db.Queries) error {
				return q.LockClient(d.ctx, db.LockClientParams{TenantID: d.tenant, ClientID: "acme"})
			},
			func(ctx context.Context) error { return d.cs.CreateKey(ctx, c, newKey("acme")) },
		},
	} {
		tx, err := d.su.Begin(d.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := tc.lock(db.New(tx)); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(d.ctx, 500*time.Millisecond)
		if err := tc.call(ctx); err == nil {
			t.Errorf("%s: it did not", name)
		}
		cancel()
		if err := tx.Rollback(d.ctx); err != nil {
			t.Fatal(err)
		}
		if err := tc.call(d.ctx); err != nil {
			t.Errorf("%s: afterwards: %v", name, err)
		}
	}
}

// Second layer: even a query without its tenant filter cannot write a route for
// another tenant.
func TestS13_ConsoleCannotWriteAnotherTenantsRoute(t *testing.T) {
	d := newDesk(t)
	second := d.newTenant()
	theirs := d.assign(second)
	asTenant(t, connect(t, d.url(t, "console")), d.tenant, func(tx pgx.Tx) {
		_, err := tx.Exec(d.ctx, `INSERT INTO routes SELECT 'raw', $1, $2, '/raw', policy, scopes, rate_per_minute, rate_burst, redis_down, backend,
			max_body_bytes, connect_timeout_ns, first_byte_timeout_ns, response_idle_timeout_ns, total_timeout_ns FROM routes`, second, theirs)
		wantCode(t, err, "42501", "a route for another tenant")
	})
}

// Only the operator decides which hosts a company has.
func TestS13_ConsoleCannotAssignHosts(t *testing.T) {
	d := newDesk(t)
	conn := connect(t, d.url(t, "console"))
	for _, q := range []string{
		"INSERT INTO tenant_hosts (host, tenant_id) VALUES ('new.test', $1)",
		"UPDATE tenant_hosts SET host = 'new.test' WHERE tenant_id = $1",
		"DELETE FROM tenant_hosts WHERE tenant_id = $1",
	} {
		asTenant(t, conn, d.tenant, func(tx pgx.Tx) {
			_, err := tx.Exec(d.ctx, q, d.tenant)
			wantCode(t, err, "42501", q)
		})
	}
}
