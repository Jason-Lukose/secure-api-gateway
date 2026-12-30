package store

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

// perKey counts jobs by endpoint or by tenant and fails on a delivery claimed twice.
func perKey(t *testing.T, jobs []webhook.Job, key func(webhook.Job) string) map[string]int {
	t.Helper()
	seen, out := map[string]bool{}, map[string]int{}
	for _, j := range jobs {
		if seen[j.DeliveryID] {
			t.Errorf("%s claimed twice", j.DeliveryID)
		}
		seen[j.DeliveryID] = true
		out[key(j)]++
	}
	return out
}

func byEndpoint(j webhook.Job) string { return j.EndpointID }
func byTenant(j webhook.Job) string   { return j.Tenant }

func TestS18_ConcurrencyIsCapped(t *testing.T) {
	h := newHooks(t)
	for range 3 {
		h.endpoint()
	}
	h.publish(20)

	jobs := h.claim(100, 4, 10)
	got := perKey(t, jobs, byEndpoint)
	if len(jobs) != 10 || len(got) != 3 {
		t.Fatalf("claimed %d over %v, want 10 over 3 endpoints", len(jobs), got)
	}
	for id, n := range got {
		if n > 4 {
			t.Errorf("%s has %d", id, n)
		}
	}
	if more := h.claim(100, 4, 10); len(more) != 0 {
		t.Fatalf("the tenant cap forgot %d running attempts", len(more))
	}
	// Raising the tenant cap leaves only the endpoint cap: 2 more.
	more := h.claim(100, 4, 100)
	if total := perKey(t, append(jobs, more...), byEndpoint); len(more) != 2 || len(total) != 3 {
		t.Fatalf("claimed %d more, totals %v", len(more), total)
	}
	h.finish(jobs[0], ok200)
	if next := h.claim(100, 4, 100); len(next) != 1 || next[0].EndpointID != jobs[0].EndpointID {
		t.Errorf("after one finished: %+v", next)
	}
	if few := h.claim(0, 4, 10); len(few) != 0 {
		t.Errorf("limit 0 claimed %d", len(few))
	}

	t.Run("many workers at once", func(t *testing.T) {
		for name, caps := range map[string]struct{ endpoint, tenant, want int }{
			"endpoint cap": {4, 100, 12},
			"tenant cap":   {4, 7, 7},
		} {
			h.exec("UPDATE webhook_deliveries SET lease_until = NULL, next_attempt_at = now() WHERE state = 'pending'")
			workers := []*WorkerStore{h.worker, h.openWorker(), h.openWorker()}
			var mu sync.Mutex
			var all []webhook.Job
			for range 5 {
				for _, err := range parallel(12, func(i int) error {
					jobs, err := workers[i%len(workers)].Claim(h.ctx, 3, caps.endpoint, caps.tenant, lease)
					mu.Lock()
					defer mu.Unlock()
					all = append(all, jobs...)
					return err
				}) {
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			perKey(t, all, byEndpoint)
			if len(all) != caps.want {
				t.Errorf("%s: %d running, want %d", name, len(all), caps.want)
			}
		}
	})

	t.Run("requests still running after a disable count", func(t *testing.T) {
		h := newHooks(t)
		ep := h.endpoint()
		h.publish(4)
		running := h.claim(100, 4, 16)
		for _, on := range []bool{false, true} {
			if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, on); err != nil {
				t.Fatal(err)
			}
		}
		h.publish(4)
		if jobs := h.claim(100, 4, 16); len(jobs) != 0 {
			t.Fatalf("claimed %d beside 4 running requests", len(jobs))
		}
		h.finish(running[0], ok200)
		if jobs := h.claim(100, 4, 16); len(jobs) != 1 {
			t.Errorf("claimed %d after one ended", len(jobs))
		}
	})
}

// With an unchanging backlog, two claims pick the same rows and SKIP LOCKED
// alone keeps the caps. Older work appearing during a claim is what needs the
// claim lock: the second claim must not count without seeing the first's leases.
func TestS18_ConcurrencyIsCappedWhenOlderWorkAppears(t *testing.T) {
	h := newHooks(t)
	h.endpoint()
	h.publish(8)
	h.slowInserts("webhook_attempts", 150*time.Millisecond) // the first claim stays open while it logs

	var (
		first []webhook.Job
		err   error
		wg    sync.WaitGroup
	)
	wg.Go(func() { first, err = h.worker.Claim(h.ctx, 4, 4, 16, lease) })
	for h.count("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'PgSleep'") == 0 {
		if h.ctx.Err() != nil {
			t.Fatal("the first claim never got to its log rows")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Make the rows the first claim did not take the oldest.
	h.exec(`UPDATE webhook_deliveries SET next_attempt_at = now() - interval '1 hour' WHERE id IN
		(SELECT id FROM webhook_deliveries FOR UPDATE SKIP LOCKED)`)
	second := h.claim(4, 4, 16)
	wg.Wait()
	if err != nil || len(first) != 4 || len(second) != 0 {
		t.Errorf("claimed %d and then %d (%v), want 4 and 0", len(first), len(second), err)
	}
}

// A delivery that another transaction is changing is left for later.
func TestClaimDoesNotWaitForLockedRows(t *testing.T) {
	h := newHooks(t)
	h.endpoint()
	h.publish(3)
	tx, err := h.su.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var held string
	err = tx.QueryRow(h.ctx, `SELECT id FROM webhook_deliveries ORDER BY next_attempt_at, id LIMIT 1 FOR UPDATE`).Scan(&held)
	if err != nil {
		t.Fatal(err)
	}
	jobs := h.claim(10, 4, 16) // waiting would end in a lock timeout
	if len(jobs) != 2 {
		t.Fatalf("claimed %d, want the 2 that are free", len(jobs))
	}
	for _, j := range jobs {
		if j.DeliveryID == held {
			t.Error("claimed the locked delivery")
		}
	}
}

func TestClaimIsFair(t *testing.T) {
	t.Run("over tenants", func(t *testing.T) {
		h := newHooks(t)
		h.endpoint()
		h.endpoint()
		h.publish(30) // the busy tenant's work is the oldest
		quiet := []string{h.newTenant(), h.newTenant()}
		for _, tenant := range quiet {
			h.endpointFor(tenant, "acme")
			h.publishFor(tenant, "acme", 2)
		}
		got := perKey(t, h.claim(3, 4, 16), byTenant)
		if got[h.tenant] != 1 || got[quiet[0]] != 1 || got[quiet[1]] != 1 {
			t.Errorf("first round: %v", got)
		}
	})

	t.Run("a tenant with attempts running waits its turn", func(t *testing.T) {
		h := newHooks(t)
		h.endpoint()
		h.publish(10)
		h.claim(2, 4, 16)
		quiet := h.newTenant()
		h.endpointFor(quiet, "acme")
		h.publishFor(quiet, "acme", 1)
		if j := h.claimOne(); j.Tenant != quiet {
			t.Errorf("the busy tenant went first")
		}
	})

	t.Run("over endpoints of one tenant", func(t *testing.T) {
		h := newHooks(t)
		busy := h.endpoint()
		h.publish(30)
		quiet := h.endpointFor(h.tenant, "other")
		h.publishFor(h.tenant, "other", 1)
		got := perKey(t, h.claim(100, 4, 2), byEndpoint)
		if got[busy.ID] != 1 || got[quiet.ID] != 1 {
			t.Errorf("shares: %v", got)
		}
	})
}

// captured keeps the last statement a connection sent that claims deliveries.
type captured struct {
	sql  string
	args []any
}

func (c *captured) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.Contains(d.SQL, "name: ClaimDue") {
		c.sql, c.args = d.SQL, d.Args
	}
	return ctx
}

func (*captured) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type planNode struct {
	Type     string     `json:"Node Type"`
	Relation string     `json:"Relation Name"`
	Rows     float64    `json:"Actual Rows"`
	Loops    float64    `json:"Actual Loops"`
	Removed  float64    `json:"Rows Removed by Filter"`
	Plans    []planNode `json:"Plans"`
}

// A claim must not read a whole backlog to take a few rows of it.
func TestClaimStaysSmallWithALargeBacklog(t *testing.T) {
	h := newHooks(t)
	ep := h.endpoint()
	h.publish(1)
	const backlog = 20000
	h.exec(`INSERT INTO webhook_deliveries (tenant_id, id, client_id, event_id, endpoint_id)
		SELECT tenant_id, 'dlv_' || lpad(translate(g::text, '0189', 'abcd'), 26, 'a'), client_id, event_id, endpoint_id
		FROM webhook_deliveries, generate_series(1, $1) g`, backlog)
	h.exec("ANALYZE")

	cfg, err := pgxpool.ParseConfig(h.url(t, "worker"))
	if err != nil {
		t.Fatal(err)
	}
	seen := &captured{}
	cfg.ConnConfig.Tracer = seen
	pool, err := pgxpool.NewWithConfig(h.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	start := time.Now()
	jobs, err := (&WorkerStore{pool: pool}).Claim(h.ctx, 64, 4, 16, lease)
	if err != nil || len(jobs) != 4 || jobs[0].EndpointID != ep.ID {
		t.Fatalf("claim: %d, %v", len(jobs), err)
	}
	t.Logf("claim with %d pending took %s", backlog, time.Since(start))

	// The same statement again, explained.
	h.exec("UPDATE webhook_deliveries SET lease_until = NULL, next_attempt_at = now() WHERE lease_until IS NOT NULL")
	h.exec("DELETE FROM webhook_attempts")
	h.exec("UPDATE webhook_deliveries SET attempts = 0 WHERE attempts > 0")
	var raw []byte
	if err := pool.QueryRow(h.ctx, "EXPLAIN (ANALYZE, FORMAT JSON) "+seen.sql, seen.args...).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var plans []struct{ Plan planNode }
	if err := json.Unmarshal(raw, &plans); err != nil {
		t.Fatal(err)
	}
	var walk func(planNode)
	walk = func(n planNode) {
		if n.Relation == "webhook_deliveries" {
			if read := (n.Rows + n.Removed) * n.Loops; read > 100 {
				t.Errorf("%s reads %.0f deliveries", n.Type, read)
			}
		}
		for _, p := range n.Plans {
			walk(p)
		}
	}
	walk(plans[0].Plan)
}

func TestS18_OldEventsArePurged(t *testing.T) {
	h := newHooks(t)
	ep := h.endpoint()
	h.publish(2)
	old, young := h.claimOne(), h.claimOne()
	h.finish(old, ok200)
	h.exec("UPDATE webhook_events SET created_at = now() - interval '31 days' WHERE id = $1", old.EventID)
	h.exec("UPDATE webhook_events SET created_at = now() - interval '29 days' WHERE id = $1", young.EventID)

	// Secrets: one expired two days ago, one an hour ago, and the newest.
	for range 2 {
		if _, err := h.st.AddSecret(h.ctx, h.tenant, "acme", ep.ID, newSecret(), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	h.exec("UPDATE webhook_secrets SET expires_at = now() - interval '2 days' WHERE id = $1", ep.Secrets[0].ID)
	h.exec("UPDATE webhook_secrets SET expires_at = now() - interval '1 hour' WHERE id <> $1 AND expires_at IS NOT NULL", ep.Secrets[0].ID)

	// More old events than one batch takes.
	h.exec(`INSERT INTO webhook_events (tenant_id, id, client_id, publisher_id, type, body, idempotency_key, request_hash, created_at)
		SELECT tenant_id, 'evt_' || lpad(translate(g::text, '0189', 'abcd'), 26, 'a'), client_id, publisher_id, type, body,
		       'bulk-' || g, request_hash, now() - interval '40 days'
		FROM webhook_events, generate_series(1, $2) g WHERE id = $1`, young.EventID, 2*purgeBatch+1)

	if err := h.worker.Purge(h.ctx, 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	for what, c := range map[string]struct {
		query string
		want  int
	}{
		"events":     {"SELECT count(*) FROM webhook_events", 1},
		"deliveries": {"SELECT count(*) FROM webhook_deliveries", 1},
		"attempts":   {"SELECT count(*) FROM webhook_attempts", 1},
		"secrets":    {"SELECT count(*) FROM webhook_secrets", 2},
		"endpoints":  {"SELECT count(*) FROM webhook_endpoints", 1},
	} {
		if n := h.count(c.query); n != c.want {
			t.Errorf("%s: %d, want %d", what, n, c.want)
		}
	}
	if d, _ := h.delivery(young.DeliveryID); d.EventID != young.EventID {
		t.Errorf("the wrong event stayed: %+v", d)
	}
	if err := h.worker.Purge(h.ctx, 0); err == nil {
		t.Error("Purge(0) would delete everything")
	}
}
