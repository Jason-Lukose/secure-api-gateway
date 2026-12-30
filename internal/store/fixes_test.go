package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

// smallBatches makes a disable fail only n pending deliveries at a time.
func smallBatches(t *testing.T, n int32) {
	t.Helper()
	old := failBatch
	failBatch = n
	t.Cleanup(func() { failBatch = old })
}

func (h *hooks) pending() int {
	h.t.Helper()
	return h.count("SELECT count(*) FROM webhook_deliveries WHERE state = 'pending'")
}

// slowSetup gives one tenant 20 endpoints with old backlogs, ten each for two partners.
func slowSetup(h *hooks) {
	h.t.Helper()
	for _, client := range []string{"other", "publisher2"} {
		for range webhook.MaxEndpointsPerClient {
			h.endpointFor(h.tenant, client)
		}
		h.publishFor(h.tenant, client, 8)
	}
}

func TestS18_ManySlowEndpointsDoNotDelayAHealthyOne(t *testing.T) {
	t.Run("slow but succeeding", func(t *testing.T) {
		h := newHooks(t)
		slowSetup(h)
		healthy := h.endpoint()
		running := h.claim(64, 4, 16)
		if got := perKey(t, running, byEndpoint); len(running) != 16 || len(got) != 16 {
			t.Fatalf("first round: %d over %d endpoints", len(running), len(got))
		}
		for _, j := range running[:4] {
			h.finish(j, ok200)
		}
		// The four that have had no turn go before those that just had one.
		next := h.claim(64, 4, 16)
		seen := perKey(t, append(running, next...), byEndpoint)
		if len(next) != 4 || len(seen) != 20 {
			t.Fatalf("second round: %d jobs, %d endpoints served so far", len(next), len(seen))
		}
		h.publish(1)
		h.finish(running[4], ok200) // one slot frees
		if got := h.claim(64, 4, 16); len(got) != 1 || got[0].EndpointID != healthy.ID {
			t.Errorf("the freed slot went to %v, want the healthy endpoint", perKey(t, got, byEndpoint))
		}
	})

	t.Run("failing", func(t *testing.T) {
		h := newHooks(t)
		healthy := h.endpoint()
		h.publish(1)
		h.finish(h.claimOne(), ok200) // it has had a turn; the slow ones have not
		slowSetup(h)
		h.exec("UPDATE webhook_endpoints SET failures = 1 WHERE id <> $1", healthy.ID)
		h.publish(1)

		jobs := h.claim(64, 4, 16)
		got := perKey(t, jobs, byEndpoint)
		if len(jobs) != 9 || got[healthy.ID] != 1 {
			t.Fatalf("claimed %d, %d for the healthy endpoint; want 8 failing and 1", len(jobs), got[healthy.ID])
		}
		if more := h.claim(64, 4, 16); len(more) != 0 {
			t.Errorf("running failing attempts were forgotten: %d more", len(more))
		}
		h.publish(3)
		if more := h.claim(64, 4, 16); len(more) != 3 {
			t.Errorf("healthy work behind failing backlogs: claimed %d, want 3", len(more))
		}
	})

	t.Run("the failing share is rounded up", func(t *testing.T) {
		for perTenant, want := range map[int]int{1: 1, 3: 2, 16: 4} { // 16: the endpoint cap
			h := newHooks(t)
			h.endpoint()
			h.publish(10)
			h.exec("UPDATE webhook_endpoints SET failures = 1")
			if got := len(h.claim(64, 4, perTenant)); got != want {
				t.Errorf("per tenant %d: claimed %d, want %d", perTenant, got, want)
			}
		}
	})
}

func TestS21_DisableWorksWithALargeBacklog(t *testing.T) {
	sources := map[string]struct {
		reason  webhook.DisabledReason
		disable func(h *hooks, ep webhook.Endpoint)
	}{
		"owner": {webhook.DisabledByOwner, func(h *hooks, ep webhook.Endpoint) {
			if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, false); err != nil {
				h.t.Fatal(err)
			}
		}},
		"gone": {webhook.DisabledGone, func(h *hooks, _ webhook.Endpoint) { h.finish(h.claimOne(), goneNow) }},
		"failing": {webhook.DisabledFailing, func(h *hooks, _ webhook.Endpoint) {
			if err := h.worker.Finish(h.ctx, h.claimOne(), failed, 1, 0); err != nil {
				h.t.Fatal(err)
			}
		}},
		"operator": {webhook.DisabledByOperator, func(h *hooks, _ webhook.Endpoint) {
			if err := h.admin.SetClientEnabled(h.ctx, h.tenant, "acme", false); err != nil {
				h.t.Fatal(err)
			}
		}},
	}
	for name, source := range sources {
		t.Run(name, func(t *testing.T) {
			smallBatches(t, 3)
			h := newHooks(t)
			ep := h.endpoint()
			h.publish(10)
			source.disable(h, ep)
			if got := h.get(ep.ID).Disabled; got != source.reason {
				t.Fatalf("reason %q, want %q", got, source.reason)
			}
			left := h.pending()
			if left < 6 || left > 7 {
				t.Fatalf("%d pending after the disable, want one batch of 3 failed", left)
			}
			if jobs := h.claim(64, 4, 16); len(jobs) != 0 {
				t.Fatalf("claimed %d for a disabled endpoint", len(jobs))
			}
			if got := h.pending(); got != left-3 {
				t.Errorf("a claim left %d pending of %d", got, left)
			}
		})
	}

	t.Run("a locked delivery is left for later", func(t *testing.T) {
		h := newHooks(t)
		ep := h.endpoint()
		h.publish(3)
		tx, err := h.su.Begin(h.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if _, err := tx.Exec(h.ctx, "SELECT 1 FROM webhook_deliveries LIMIT 1 FOR UPDATE"); err != nil {
			t.Fatal(err)
		}
		// Waiting for the row would end in a lock timeout.
		if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, false); err != nil {
			t.Fatal(err)
		}
		if jobs := h.claim(64, 4, 16); len(jobs) != 0 {
			t.Errorf("claimed %d", len(jobs))
		}
		if err := tx.Commit(h.ctx); err != nil {
			t.Fatal(err)
		}
		h.claim(64, 4, 16)
		if n := h.pending(); n != 0 {
			t.Errorf("%d still pending", n)
		}
	})

	// A sweep takes several statements. An endpoint it has listed must not be
	// enabled before it is done, or it would fail that endpoint's new deliveries.
	t.Run("an enable waits for a sweep under way", func(t *testing.T) {
		smallBatches(t, 1)
		h := newHooks(t)
		slow, quick := h.endpoint(), h.endpoint()
		h.publish(5)
		for _, id := range []string{slow.ID, quick.ID} {
			if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", id, false); err != nil {
				t.Fatal(err)
			}
		}
		failBatch = 100 // one sweep now takes all that is left
		h.exec(`CREATE FUNCTION slow_update() RETURNS trigger LANGUAGE plpgsql
			AS $$ BEGIN PERFORM pg_sleep(0.2); RETURN NEW; END $$`)
		h.exec("CREATE TRIGGER slow_update BEFORE UPDATE ON webhook_deliveries FOR EACH ROW " +
			"WHEN (OLD.endpoint_id = '" + slow.ID + "') EXECUTE FUNCTION slow_update()")

		swept := make(chan error, 1)
		go func() {
			_, err := h.worker.Claim(h.ctx, 1, 1, 1, lease)
			swept <- err
		}()
		for h.count("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'PgSleep'") == 0 {
			if h.ctx.Err() != nil {
				t.Fatal("the sweep never started")
			}
			time.Sleep(5 * time.Millisecond)
		}
		if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", quick.ID, true); err != nil {
			t.Fatal(err)
		}
		h.publish(1) // to the enabled endpoint only
		if err := <-swept; err != nil {
			t.Fatal(err)
		}
		h.claim(1, 1, 1)
		if n := h.pending(); n != 1 {
			t.Errorf("%d pending, want the new delivery", n)
		}
	})

	t.Run("enabling fails the leftovers first", func(t *testing.T) {
		smallBatches(t, 3)
		h := newHooks(t)
		ep := h.endpoint()
		h.publish(10)
		if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, false); err != nil {
			t.Fatal(err)
		}
		got, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, true)
		if err != nil || got.Disabled != "" {
			t.Fatalf("enable: %+v, %v", got, err)
		}
		if n := h.pending(); n != 0 || len(h.claim(64, 4, 16)) != 0 {
			t.Errorf("%d old deliveries revived", n)
		}
		// Enabling what is already on touches no delivery.
		h.publish(2)
		if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, true); err != nil || h.pending() != 2 {
			t.Errorf("enable again: %d pending, %v", h.pending(), err)
		}
	})

	t.Run("an enable that runs out of time leaves it off", func(t *testing.T) {
		smallBatches(t, 1)
		h := newHooks(t)
		ep := h.endpoint()
		h.publish(20)
		if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, false); err != nil {
			t.Fatal(err)
		}
		h.exec(`CREATE FUNCTION slow_update() RETURNS trigger LANGUAGE plpgsql
			AS $$ BEGIN PERFORM pg_sleep(0.05); RETURN NEW; END $$`)
		h.exec("CREATE TRIGGER slow_update BEFORE UPDATE ON webhook_deliveries FOR EACH ROW EXECUTE FUNCTION slow_update()")
		ctx, cancel := context.WithTimeout(h.ctx, 300*time.Millisecond)
		defer cancel()
		_, err := h.st.SetEnabled(ctx, h.tenant, "acme", ep.ID, true)
		wantErr(t, err, context.DeadlineExceeded, "enable")
		if n := h.pending(); h.get(ep.ID).Disabled == "" || n == 0 || n >= 19 {
			t.Errorf("disabled %q with %d pending", h.get(ep.ID).Disabled, n)
		}
	})

	t.Run("a failure reported for a leftover changes nothing else", func(t *testing.T) {
		smallBatches(t, 1)
		h := newHooks(t)
		ep := h.endpoint()
		h.publish(6)
		jobs := h.claim(4, 4, 16)
		if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, false); err != nil {
			t.Fatal(err)
		}
		for _, j := range jobs {
			h.finish(j, failed)
			if d, a := h.delivery(j.DeliveryID); d.State != webhook.Failed || !a[0].Finished {
				t.Errorf("%s: %s", d.ID, d.State)
			}
		}
		if n := h.count("SELECT failures FROM webhook_endpoints"); n != 0 {
			t.Errorf("%d failures counted on a disabled endpoint", n)
		}
	})
}

func TestS18_CrashesCountAsTries(t *testing.T) {
	h := newHooks(t)
	h.endpoint()
	h.publish(1)
	crash := func(round string) string {
		t.Helper()
		var id string
		for try := 1; try <= webhook.MaxTries; try++ {
			j := h.claimOne()
			if j.Try != try {
				t.Fatalf("%s: try %d, want %d", round, j.Try, try)
			}
			id = j.DeliveryID
			h.expireLeases()
		}
		if jobs := h.claim(64, 4, 16); len(jobs) != 0 {
			t.Fatalf("%s: claimed try %d", round, jobs[0].Try)
		}
		return id
	}
	id := crash("first round")
	d, a := h.delivery(id)
	if d.State != webhook.Failed || !d.NextAttemptAt.IsZero() || d.Attempts != webhook.MaxTries || len(a) != webhook.MaxTries {
		t.Errorf("delivery %+v with %d attempt rows", d, len(a))
	}
	if n := h.count("SELECT failures FROM webhook_endpoints"); n != 0 {
		t.Errorf("%d endpoint failures counted", n)
	}
	if _, err := h.st.Replay(h.ctx, h.tenant, "acme", id); err != nil {
		t.Fatal(err)
	}
	crash("after a replay")

	// Not a state the store produces, but it must still never be attempted.
	h.exec("UPDATE webhook_deliveries SET state = 'pending', next_attempt_at = now(), attempts = round_start + $1, lease_until = NULL", webhook.MaxTries)
	if jobs := h.claim(64, 4, 16); len(jobs) != 0 {
		t.Errorf("claimed try %d", jobs[0].Try)
	}

	t.Run("a retry asked for on the last try is refused", func(t *testing.T) {
		h := newHooks(t)
		h.endpoint()
		h.publish(1)
		h.exec("UPDATE webhook_deliveries SET attempts = $1", webhook.MaxTries-1)
		j := h.claimOne()
		h.finish(j, failed)
		if d, _ := h.delivery(j.DeliveryID); d.State != webhook.Failed {
			t.Errorf("state %s", d.State)
		}
	})
}

func TestS13_DisabledClientGetsNothing(t *testing.T) {
	h := newHooks(t)
	second := h.newTenant()
	on, off := h.endpoint(), h.endpoint()
	if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", off.ID, false); err != nil {
		t.Fatal(err)
	}
	h.publish(1)
	done := h.claimOne()
	h.finish(done, ok200)
	h.publish(2)
	neighbour := h.endpointFor(h.tenant, "other")
	namesake := h.endpointFor(second, "acme")
	h.publishFor(h.tenant, "other", 1)
	h.publishFor(second, "acme", 1)
	key := func(tenant, client, id string) {
		t.Helper()
		if err := h.admin.CreateKey(h.ctx, identity.KeyRecord{ID: id, Tenant: tenant, ClientID: client, Scopes: []string{"s"}}); err != nil {
			t.Fatal(err)
		}
	}
	revoked := func(tenant, id string) bool {
		t.Helper()
		rec, err := h.store.APIKey(h.ctx, tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		return !rec.RevokedAt.IsZero()
	}
	key(h.tenant, "acme", "k1")
	key(h.tenant, "acme", "k2")
	key(h.tenant, "other", "k3")
	key(second, "acme", "k4")
	if err := h.admin.RevokeKey(h.ctx, h.tenant, "k2"); err != nil {
		t.Fatal(err)
	}

	for range 2 { // switching off twice is fine
		if err := h.admin.SetClientEnabled(h.ctx, h.tenant, "acme", false); err != nil {
			t.Fatal(err)
		}
	}
	if h.get(on.ID).Disabled != webhook.DisabledByOperator || h.get(off.ID).Disabled != webhook.DisabledByOwner {
		t.Errorf("reasons: %q, %q", h.get(on.ID).Disabled, h.get(off.ID).Disabled)
	}
	if n := h.count("SELECT count(*) FROM webhook_deliveries WHERE state = 'pending' AND endpoint_id = $1", on.ID); n != 0 {
		t.Errorf("%d still pending", n)
	}
	if !revoked(h.tenant, "k1") || revoked(h.tenant, "k3") || revoked(second, "k4") {
		t.Errorf("keys refused: own %v, neighbour %v, namesake %v", revoked(h.tenant, "k1"), revoked(h.tenant, "k3"), revoked(second, "k4"))
	}
	_, _, _, err := h.st.Publish(h.ctx, newEvent(h.tenant, "acme", "new", "a"))
	wantErr(t, err, webhook.ErrNoClient, "publish")
	_, err = h.st.CreateEndpoint(h.ctx, newEndpoint(h.tenant, "acme"), newSecret())
	wantErr(t, err, webhook.ErrNoClient, "create")
	for _, id := range []string{on.ID, off.ID} {
		_, err = h.st.SetEnabled(h.ctx, h.tenant, "acme", id, true)
		wantErr(t, err, webhook.ErrEndpointDisabled, "enable")
	}
	_, err = h.st.Replay(h.ctx, h.tenant, "acme", done.DeliveryID)
	wantErr(t, err, webhook.ErrEndpointDisabled, "replay")
	for _, ep := range []webhook.Endpoint{neighbour, namesake} {
		got, err := h.st.Endpoint(h.ctx, ep.Tenant, ep.ClientID, ep.ID)
		if err != nil || got.Disabled != "" {
			t.Errorf("another client: %+v, %v", got, err)
		}
	}
	if jobs := h.claim(64, 4, 16); len(jobs) != 2 {
		t.Errorf("claimed %d, want the other two clients' deliveries", len(jobs))
	}
	wantErr(t, h.admin.SetClientEnabled(h.ctx, h.tenant, "nobody", false), identity.ErrNotFound, "unknown client")

	if err := h.admin.SetClientEnabled(h.ctx, h.tenant, "acme", true); err != nil {
		t.Fatal(err)
	}
	if revoked(h.tenant, "k1") || !revoked(h.tenant, "k2") {
		t.Errorf("after enabling: k1 refused %v, revoked k2 refused %v", revoked(h.tenant, "k1"), revoked(h.tenant, "k2"))
	}
	if got := h.get(on.ID); got.Disabled != webhook.DisabledByOperator {
		t.Errorf("the endpoint turned on by itself: %q", got.Disabled)
	}
	if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", on.ID, true); err != nil {
		t.Errorf("the partner enables: %v", err)
	}
}

// Whatever a partner does at the moment of the switch-off, nothing stays on.
func TestS13_DisabledClientGetsNothingInARace(t *testing.T) {
	h := newHooks(t)
	ep := h.endpoint()
	h.slowInserts("webhook_endpoints", 50*time.Millisecond)
	for range 10 {
		for _, err := range parallel(8, func(i int) error {
			var err error
			switch i {
			case 0:
				return h.admin.SetClientEnabled(h.ctx, h.tenant, "acme", false)
			case 1, 2:
				_, err = h.st.CreateEndpoint(h.ctx, newEndpoint(h.tenant, "acme"), newSecret())
			case 3:
				_, err = h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, true)
			default:
				_, _, _, err = h.st.Publish(h.ctx, newEvent(h.tenant, "acme", random(), "a"))
			}
			if errors.Is(err, webhook.ErrNoClient) || errors.Is(err, webhook.ErrEndpointDisabled) {
				return nil
			}
			return err
		}) {
			if err != nil {
				t.Fatal(err)
			}
		}
		if n := h.count("SELECT count(*) FROM webhook_endpoints WHERE disabled_reason IS NULL"); n != 0 || h.pending() != 0 {
			t.Fatalf("%d endpoints on, %d pending", n, h.pending())
		}
		h.exec("DELETE FROM webhook_endpoints WHERE id <> $1", ep.ID)
		if err := h.admin.SetClientEnabled(h.ctx, h.tenant, "acme", true); err != nil {
			t.Fatal(err)
		}
	}
}

// The same, without leaving it to chance: each side waits for the other.
func TestS13_DisabledClientGetsNothingWhileASwitchOffIsUnderWay(t *testing.T) {
	h := newHooks(t)
	ep := h.endpoint()
	if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, false); err != nil {
		t.Fatal(err)
	}
	watch := &hooks{env: h.env, su: superuser(t, h.db)}
	const key = "hashtextextended('webhook.client:' || $1 || ':acme', 0)"

	// whileHeld starts op while another transaction has the client's lock.
	whileHeld := func(lock string, change bool, op func() error) error {
		t.Helper()
		tx, err := h.su.Begin(h.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if _, err := tx.Exec(h.ctx, "SELECT "+lock+"("+key+")", h.tenant); err != nil {
			t.Fatal(err)
		}
		if change {
			if _, err := tx.Exec(h.ctx, "UPDATE clients SET disabled_at = now() WHERE tenant_id = $1", h.tenant); err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan error, 1)
		go func() { done <- op() }()
		watch.waitForLockWait()
		if err := tx.Commit(h.ctx); err != nil {
			t.Fatal(err)
		}
		return <-done
	}

	for name, c := range map[string]struct {
		op   func() error
		want error
	}{
		"publish": {func() error {
			_, _, _, err := h.st.Publish(h.ctx, newEvent(h.tenant, "acme", random(), "a"))
			return err
		}, webhook.ErrNoClient},
		"create": {func() error {
			_, err := h.st.CreateEndpoint(h.ctx, newEndpoint(h.tenant, "acme"), newSecret())
			return err
		}, webhook.ErrNoClient},
		"enable": {func() error {
			_, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, true)
			return err
		}, webhook.ErrEndpointDisabled},
	} {
		h.exec("UPDATE clients SET disabled_at = NULL")
		wantErr(t, whileHeld("pg_advisory_xact_lock", true, c.op), c.want, name)
	}

	h.exec("UPDATE clients SET disabled_at = NULL")
	err := whileHeld("pg_advisory_xact_lock_shared", false, func() error {
		return h.admin.SetClientEnabled(h.ctx, h.tenant, "acme", false)
	})
	if err != nil {
		t.Error(err)
	}
}

func TestS18_LateSuccessCounts(t *testing.T) {
	for name, enabledAgain := range map[string]bool{"still off": false, "on again": true} {
		t.Run(name, func(t *testing.T) {
			h := newHooks(t)
			ep := h.endpoint()
			h.publish(2)
			good, bad := h.claimOne(), h.claimOne()
			if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, false); err != nil {
				t.Fatal(err)
			}
			if enabledAgain {
				if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, true); err != nil {
					t.Fatal(err)
				}
			}
			h.finish(good, ok200)
			h.finish(bad, failed)
			if d, _ := h.delivery(good.DeliveryID); d.State != webhook.Succeeded || !d.NextAttemptAt.IsZero() {
				t.Errorf("late success: %s", d.State)
			}
			if d, _ := h.delivery(bad.DeliveryID); d.State != webhook.Failed {
				t.Errorf("late failure: %s", d.State)
			}
			if got := h.get(ep.ID); (got.Disabled == "") != enabledAgain || !got.FailingSince.IsZero() {
				t.Errorf("endpoint: %+v", got)
			}
		})
	}
}

// Deleting an endpoint and purging old events lock the same delivery rows from
// opposite ends. Slow deletes and reversed row order make them deadlock every
// time, unless the two are kept apart. Each goes first once, so that each waits.
func TestPurgeAndDeleteDoNotDeadlock(t *testing.T) {
	h := newHooks(t)
	h.exec(`CREATE FUNCTION slow_delete() RETURNS trigger LANGUAGE plpgsql
		AS $$ BEGIN PERFORM pg_sleep(0.1); RETURN OLD; END $$`)
	h.exec("CREATE TRIGGER slow_delete BEFORE DELETE ON webhook_deliveries FOR EACH ROW EXECUTE FUNCTION slow_delete()")
	for round := range 4 {
		ep := h.endpoint()
		h.publish(4)
		h.exec("UPDATE webhook_events SET created_at = now() - interval '31 days'")
		// An update writes a new row version at the end of the table.
		h.exec(`DO $$ DECLARE d record; BEGIN
			FOR d IN SELECT x.id FROM webhook_deliveries x JOIN webhook_events e ON e.id = x.event_id ORDER BY e.ctid DESC LOOP
				UPDATE webhook_deliveries SET state = 'failed', next_attempt_at = NULL WHERE id = d.id;
			END LOOP; END $$`)
		for _, err := range parallel(2, func(i int) error {
			if i != round%2 {
				time.Sleep(50 * time.Millisecond)
			}
			if i == 0 {
				return h.worker.Purge(h.ctx, 30*24*time.Hour)
			}
			return h.st.DeleteEndpoint(h.ctx, h.tenant, "acme", ep.ID)
		}) {
			if err != nil {
				t.Fatal(err)
			}
		}
		h.exec("DELETE FROM webhook_events")
	}
}
