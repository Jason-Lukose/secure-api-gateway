package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/testenv"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

const lease = time.Minute

// hooks is a database of its own, so that claiming and purging see only this
// test's rows, with one tenant that has two partners and a publisher.
type hooks struct {
	*env
	st     webhook.Store
	worker *WorkerStore
	su     *pgx.Conn // superuser: past row security, to arrange and to inspect
	db     string
	tenant string
}

func newHooks(t *testing.T) *hooks {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)

	name := "wh_test_" + random()
	root := superuser(t, "")
	if _, err := root.Exec(ctx, "CREATE DATABASE "+name+" OWNER gateway_owner"); err != nil {
		t.Fatal(err)
	}
	// Registered first, so it runs after the pools below have closed.
	t.Cleanup(func() {
		if _, err := root.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Errorf("drop %s: %v", name, err)
		}
	})

	h := &hooks{db: name}
	if err := Migrate(ctx, h.url(t, "owner")); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, h.url(t, "app"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	a, err := OpenAdmin(ctx, h.url(t, "admin"), "tester")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	h.env = &env{t: t, ctx: ctx, store: s, admin: a}
	h.st = s.Webhooks()
	h.worker = h.openWorker()
	h.su = superuser(t, name)
	h.tenant = h.newTenant()
	return h
}

func (h *hooks) url(t *testing.T, role string) string {
	t.Helper()
	u, err := url.Parse(testenv.Postgres(t, role))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + h.db
	return u.String()
}

func (h *hooks) openWorker() *WorkerStore {
	h.t.Helper()
	w, err := OpenWorker(h.ctx, h.url(h.t, "worker"))
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(w.Close)
	return w
}

// newTenant makes a tenant with the partners "acme" and "other" and a publisher.
func (h *hooks) newTenant() string {
	h.t.Helper()
	tenant := "t-" + random()
	h.apply(snapshot(nil, config.Tenant{ID: tenant}))
	for _, c := range []string{"acme", "other", "publisher", "publisher2"} {
		if err := h.admin.CreateClient(h.ctx, tenant, c); err != nil {
			h.t.Fatal(err)
		}
	}
	return tenant
}

func newID(prefix string) string { return prefix + strings.TrimPrefix(newDeliveryID(), "dlv_") }

func newSecret() webhook.Secret {
	id := newID("ws_")
	return webhook.Secret{ID: id, Sealed: []byte("sealed " + id)}
}

func newEndpoint(tenant, client string, types ...string) webhook.Endpoint {
	return webhook.Endpoint{Tenant: tenant, ID: newID("we_"), ClientID: client, URL: "https://partner.test/hook", EventTypes: types}
}

func (h *hooks) endpointFor(tenant, client string, types ...string) webhook.Endpoint {
	h.t.Helper()
	got, err := h.st.CreateEndpoint(h.ctx, newEndpoint(tenant, client, types...), newSecret())
	if err != nil {
		h.t.Fatal(err)
	}
	return got
}

func (h *hooks) endpoint(types ...string) webhook.Endpoint {
	h.t.Helper()
	return h.endpointFor(h.tenant, "acme", types...)
}

func newEvent(tenant, client, key, typ string) webhook.Event {
	id := newID("evt_")
	return webhook.Event{
		Tenant: tenant, ID: id, ClientID: client, PublisherID: "publisher", Type: typ,
		Body: []byte(`{"id":"` + id + `"}`), IdempotencyKey: key,
		RequestHash: sha256.Sum256([]byte(client + " " + typ + " " + key)),
	}
}

func (h *hooks) publishFor(tenant, client string, n int) {
	h.t.Helper()
	for range n {
		if _, _, _, err := h.st.Publish(h.ctx, newEvent(tenant, client, random(), "order.shipped")); err != nil {
			h.t.Fatal(err)
		}
	}
}

func (h *hooks) publish(n int) {
	h.t.Helper()
	h.publishFor(h.tenant, "acme", n)
}

func (h *hooks) claim(limit, perEndpoint, perTenant int) []webhook.Job {
	h.t.Helper()
	jobs, err := h.worker.Claim(h.ctx, limit, perEndpoint, perTenant, lease)
	if err != nil {
		h.t.Fatal(err)
	}
	return jobs
}

func (h *hooks) claimOne() webhook.Job {
	h.t.Helper()
	jobs := h.claim(1, 100, 100)
	if len(jobs) != 1 {
		h.t.Fatalf("claimed %d jobs, want 1", len(jobs))
	}
	return jobs[0]
}

var (
	ok200   = webhook.Result{StatusCode: 200, Duration: 12 * time.Millisecond}
	failed  = webhook.Result{Outcome: webhook.OutcomeStatus, StatusCode: 500, Duration: time.Millisecond, Retry: time.Hour}
	dead    = webhook.Result{Outcome: webhook.OutcomeTimeout, Duration: time.Second}
	goneNow = webhook.Result{Outcome: webhook.OutcomeStatus, StatusCode: 410, Disable: webhook.DisabledGone}
)

// finish uses thresholds that no test reaches by accident.
func (h *hooks) finish(j webhook.Job, r webhook.Result) {
	h.t.Helper()
	if err := h.worker.Finish(h.ctx, j, r, 1000, 24*time.Hour); err != nil {
		h.t.Fatal(err)
	}
}

func (h *hooks) delivery(id string) (webhook.Delivery, []webhook.Attempt) {
	h.t.Helper()
	d, a, err := h.st.Delivery(h.ctx, h.tenant, "acme", id)
	if err != nil {
		h.t.Fatal(err)
	}
	return d, a
}

func (h *hooks) get(id string) webhook.Endpoint {
	h.t.Helper()
	e, err := h.st.Endpoint(h.ctx, h.tenant, "acme", id)
	if err != nil {
		h.t.Fatal(err)
	}
	return e
}

func (h *hooks) exec(query string, args ...any) {
	h.t.Helper()
	if _, err := h.su.Exec(h.ctx, query, args...); err != nil {
		h.t.Fatalf("%s: %v", query, err)
	}
}

func (h *hooks) count(query string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.su.QueryRow(h.ctx, query, args...).Scan(&n); err != nil {
		h.t.Fatalf("%s: %v", query, err)
	}
	return n
}

func (h *hooks) now() (at time.Time) {
	h.t.Helper()
	if err := h.su.QueryRow(h.ctx, "SELECT clock_timestamp()").Scan(&at); err != nil {
		h.t.Fatal(err)
	}
	return at
}

// expireLeases does what time does to a worker that died.
func (h *hooks) expireLeases() {
	h.t.Helper()
	h.exec(`UPDATE webhook_deliveries SET lease_until = now() - interval '1 second',
		next_attempt_at = CASE WHEN state = 'pending' THEN now() - interval '1 second' END
		WHERE lease_until IS NOT NULL`)
}

// parallel runs fn n times at once and returns the errors.
func parallel(n int, fn func(i int) error) []error {
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() {
			<-start
			errs[i] = fn(i)
		})
	}
	close(start)
	wg.Wait()
	return errs
}

// waitForLockWait returns once another session of this database waits for a lock.
func (h *hooks) waitForLockWait() {
	h.t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if h.count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`) > 0 {
			return
		}
	}
	h.t.Error("nothing waited for the lock")
}

// slowInserts makes every insert into table take a while, so that transactions
// which are meant to take turns would otherwise surely overlap.
func (h *hooks) slowInserts(table string, delay time.Duration) {
	h.t.Helper()
	h.exec(`CREATE OR REPLACE FUNCTION slow_insert() RETURNS trigger LANGUAGE plpgsql
		AS $$ BEGIN PERFORM pg_sleep(TG_ARGV[0]::float8); RETURN NEW; END $$`)
	h.exec(fmt.Sprintf("CREATE TRIGGER slow_insert BEFORE INSERT ON %s FOR EACH ROW EXECUTE FUNCTION slow_insert('%f')", table, delay.Seconds()))
}
