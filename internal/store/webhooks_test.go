package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

func wantErr(t *testing.T, err, want error, what string) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: got %v, want %v", what, err, want)
	}
}

func TestS13_GatewayCannotReadSealedSecrets(t *testing.T) {
	h := newHooks(t)
	ep := h.endpoint()
	if len(ep.Secrets) != 1 || ep.Secrets[0].Sealed != nil {
		t.Errorf("secrets returned by the API store: %+v", ep.Secrets)
	}
	c := connect(t, h.url(t, "app"))
	for _, q := range []string{
		"SELECT sealed FROM webhook_secrets",
		"SELECT * FROM webhook_secrets",
		"SELECT 1 FROM webhook_secrets WHERE sealed = ''",
		"UPDATE webhook_secrets SET expires_at = now() RETURNING sealed",
		"UPDATE webhook_secrets SET sealed = ''",
		"INSERT INTO webhook_secrets (tenant_id, endpoint_id, id, sealed) SELECT tenant_id, id, id, ''::bytea FROM webhook_endpoints RETURNING sealed",
	} {
		asTenant(t, c, h.tenant, func(tx pgx.Tx) {
			_, err := tx.Exec(h.ctx, q)
			wantCode(t, err, denied, q)
		})
	}
}

func TestS13_WebhooksAreScopedToTheClient(t *testing.T) {
	h := newHooks(t)
	second := h.newTenant()
	ep := h.endpoint()
	h.publish(1)
	job := h.claimOne()
	h.finish(job, dead)
	other := h.endpointFor(h.tenant, "other")

	for name, who := range map[string]struct{ tenant, client string }{
		"another client": {h.tenant, "other"},
		"another tenant": {second, "acme"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := h.st.Endpoint(h.ctx, who.tenant, who.client, ep.ID)
			wantErr(t, err, webhook.ErrNotFound, "get endpoint")
			wantErr(t, h.st.DeleteEndpoint(h.ctx, who.tenant, who.client, ep.ID), webhook.ErrNotFound, "delete")
			for _, on := range []bool{true, false} {
				_, err = h.st.SetEnabled(h.ctx, who.tenant, who.client, ep.ID, on)
				wantErr(t, err, webhook.ErrNotFound, "set enabled")
			}
			for _, expires := range []time.Time{time.Now(), time.Now().Add(time.Hour)} {
				_, err = h.st.AddSecret(h.ctx, who.tenant, who.client, ep.ID, newSecret(), expires)
				wantErr(t, err, webhook.ErrNotFound, "add secret")
			}
			_, _, err = h.st.Delivery(h.ctx, who.tenant, who.client, job.DeliveryID)
			wantErr(t, err, webhook.ErrNotFound, "get delivery")
			_, err = h.st.Replay(h.ctx, who.tenant, who.client, job.DeliveryID)
			wantErr(t, err, webhook.ErrNotFound, "replay")

			eps, err := h.st.Endpoints(h.ctx, who.tenant, who.client, webhook.Page{Limit: 100})
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range eps {
				if e.ID == ep.ID {
					t.Error("the endpoint is listed")
				}
			}
			for _, f := range []webhook.DeliveryFilter{{}, {EndpointID: ep.ID}, {EventID: job.EventID}, {State: webhook.Failed}} {
				got, err := h.st.Deliveries(h.ctx, who.tenant, who.client, f, webhook.Page{Limit: 100})
				if err != nil || len(got) != 0 {
					t.Errorf("deliveries with %+v: %d, %v", f, len(got), err)
				}
			}
		})
	}
	if got := h.get(ep.ID); got.Disabled != "" || len(got.Secrets) != 1 || got.Secrets[0].ID != ep.Secrets[0].ID {
		t.Errorf("another caller changed the endpoint: %+v", got)
	}
	if d, _ := h.delivery(job.DeliveryID); d.State != webhook.Failed {
		t.Errorf("another caller changed the delivery: %+v", d)
	}

	t.Run("an event reaches only its client", func(t *testing.T) {
		_, n, _, err := h.st.Publish(h.ctx, newEvent(h.tenant, "other", "k", "a"))
		if err != nil || n != 1 {
			t.Fatalf("publish: %d deliveries, %v", n, err)
		}
		got, err := h.st.Deliveries(h.ctx, h.tenant, "other", webhook.DeliveryFilter{}, webhook.Page{Limit: 10})
		if err != nil || len(got) != 1 || got[0].EndpointID != other.ID {
			t.Errorf("deliveries: %+v, %v", got, err)
		}
	})

	t.Run("the database refuses a delivery across clients", func(t *testing.T) {
		_, err := h.su.Exec(h.ctx, `INSERT INTO webhook_deliveries (tenant_id, id, client_id, event_id, endpoint_id)
			VALUES ($1, $2, 'acme', $3, $4)`, h.tenant, newDeliveryID(), job.EventID, other.ID)
		wantCode(t, err, foreignKeyViolation, "cross-client delivery")
	})

	t.Run("unknown receiving client", func(t *testing.T) {
		for _, client := range []string{"nobody", "a\x00b"} {
			_, _, _, err := h.st.Publish(h.ctx, newEvent(h.tenant, client, random(), "a"))
			wantErr(t, err, webhook.ErrNoClient, client)
		}
		_, err := h.st.CreateEndpoint(h.ctx, newEndpoint(h.tenant, "nobody"), newSecret())
		wantErr(t, err, webhook.ErrNoClient, "create endpoint")
	})

	t.Run("an ID that cannot be stored is not found", func(t *testing.T) {
		_, err := h.st.Endpoint(h.ctx, h.tenant, "acme", "we_\x00")
		wantErr(t, err, webhook.ErrNotFound, "endpoint")
		got, err := h.st.Deliveries(h.ctx, h.tenant, "acme", webhook.DeliveryFilter{EventID: "\x00"}, webhook.Page{Limit: 5})
		if err != nil || len(got) != 0 {
			t.Errorf("filter: %v, %v", got, err)
		}
	})

	t.Run("row security backs the queries up", func(t *testing.T) {
		c := connect(t, h.url(t, "app"))
		for _, table := range []string{"webhook_endpoints", "webhook_events", "webhook_deliveries", "webhook_attempts", "webhook_secrets", "clients"} {
			asTenant(t, c, second, func(tx pgx.Tx) {
				for _, got := range column(t, tx, "SELECT tenant_id FROM "+table) {
					if got != second {
						t.Errorf("%s shows tenant %s", table, got)
					}
				}
			})
			if got := column(t, c, "SELECT tenant_id FROM "+table); len(got) != 0 {
				t.Errorf("%s without a tenant shows %d rows", table, len(got))
			}
		}
	})
}

func TestS18_PublishIsIdempotent(t *testing.T) {
	h := newHooks(t)
	h.endpoint()
	h.endpoint()

	first := newEvent(h.tenant, "acme", "order-1", "order.shipped")
	got, n, repeated, err := h.st.Publish(h.ctx, first)
	if err != nil || n != 2 || repeated || got.ID != first.ID || got.CreatedAt.IsZero() {
		t.Fatalf("first: %+v, %d, %v, %v", got, n, repeated, err)
	}
	again := newEvent(h.tenant, "acme", "order-1", "order.shipped")
	got, n, repeated, err = h.st.Publish(h.ctx, again)
	if err != nil || n != 2 || !repeated || got.ID != first.ID || string(got.Body) != string(first.Body) || got.RequestHash != first.RequestHash {
		t.Errorf("repeat: %+v, %d, %v, %v", got, n, repeated, err)
	}
	changed := newEvent(h.tenant, "acme", "order-1", "order.cancelled")
	_, _, _, err = h.st.Publish(h.ctx, changed)
	wantErr(t, err, webhook.ErrIdempotencyReused, "different request")
	elsewhere := newEvent(h.tenant, "other", "order-1", "order.shipped")
	elsewhere.RequestHash = first.RequestHash
	_, _, _, err = h.st.Publish(h.ctx, elsewhere)
	wantErr(t, err, webhook.ErrIdempotencyReused, "different client")

	mine := newEvent(h.tenant, "acme", "order-1", "order.shipped")
	mine.PublisherID = "publisher2"
	if _, _, repeated, err = h.st.Publish(h.ctx, mine); err != nil || repeated {
		t.Errorf("another publisher's key: repeated %v, %v", repeated, err)
	}

	t.Run("at the same time", func(t *testing.T) {
		ids := make([]string, 16)
		var fresh int
		results := make([]bool, len(ids))
		for _, err := range parallel(len(ids), func(i int) error {
			got, n, repeated, err := h.st.Publish(h.ctx, newEvent(h.tenant, "acme", "order-2", "order.shipped"))
			ids[i], results[i] = got.ID, repeated
			if err == nil && n != 2 {
				err = errors.New("wrong delivery count")
			}
			return err
		}) {
			if err != nil {
				t.Error(err)
			}
		}
		for _, r := range results {
			if !r {
				fresh++
			}
		}
		if fresh != 1 || len(slices.Compact(ids)) != 1 {
			t.Errorf("%d publishes were new, IDs %v", fresh, slices.Compact(ids))
		}
		if n := h.count("SELECT count(*) FROM webhook_events WHERE idempotency_key = 'order-2'"); n != 1 {
			t.Errorf("%d events stored", n)
		}
		if n := h.count("SELECT count(*) FROM webhook_deliveries WHERE event_id = $1", ids[0]); n != 2 {
			t.Errorf("%d deliveries stored", n)
		}
	})
}

func TestPublishReachesOnlySubscribedEnabledEndpoints(t *testing.T) {
	h := newHooks(t)
	all := h.endpoint()
	shipped := h.endpoint("order.shipped", "order.paid")
	h.endpoint("order.paid")
	off := h.endpoint()
	if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", off.ID, false); err != nil {
		t.Fatal(err)
	}
	_, n, _, err := h.st.Publish(h.ctx, newEvent(h.tenant, "acme", "k", "order.shipped"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.st.Deliveries(h.ctx, h.tenant, "acme", webhook.DeliveryFilter{}, webhook.Page{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	var to []string
	for _, d := range got {
		to = append(to, d.EndpointID)
		if d.State != webhook.Pending || d.Attempts != 0 || d.NextAttemptAt.IsZero() || d.EventType != "order.shipped" {
			t.Errorf("delivery: %+v", d)
		}
	}
	want := []string{all.ID, shipped.ID}
	slices.Sort(to)
	slices.Sort(want)
	if n != 2 || !slices.Equal(to, want) {
		t.Errorf("%d deliveries to %v, want %v", n, to, want)
	}
	// No endpoint at all is still a stored event.
	if _, n, _, err := h.st.Publish(h.ctx, newEvent(h.tenant, "other", "k2", "x")); err != nil || n != 0 {
		t.Errorf("no endpoints: %d, %v", n, err)
	}
}

func TestS18_EveryAttemptIsRecorded(t *testing.T) {
	h := newHooks(t)
	ep := h.endpoint()
	h.publish(1)
	before := h.now() // the database's clock, which may differ from this one
	j := h.claimOne()
	if j.Attempt != 1 || j.Try != 1 || j.URL != ep.URL || j.EndpointID != ep.ID || !strings.Contains(string(j.Body), j.EventID) {
		t.Errorf("job: %+v", j)
	}
	if len(j.Sealed) != 1 || string(j.Sealed[0].Sealed) != "sealed "+ep.Secrets[0].ID {
		t.Errorf("secrets: %+v", j.Sealed)
	}

	d, a := h.delivery(j.DeliveryID)
	if len(a) != 1 || a[0].Number != 1 || a[0].Finished || a[0].Replay || a[0].Outcome != "" || a[0].StartedAt.IsZero() {
		t.Fatalf("before the result: %+v", a)
	}
	if d.Attempts != 1 || d.NextAttemptAt.Sub(before) < lease-5*time.Second {
		t.Errorf("claimed delivery: %+v", d)
	}

	h.finish(j, failed)
	d, a = h.delivery(j.DeliveryID)
	if d.State != webhook.Pending || d.NextAttemptAt.Sub(before) < time.Hour-5*time.Second {
		t.Errorf("after a failure: %+v", d)
	}
	if !a[0].Finished || a[0].StatusCode != 500 || a[0].Outcome != webhook.OutcomeStatus || a[0].Duration != time.Millisecond {
		t.Errorf("first attempt: %+v", a[0])
	}
	if jobs := h.claim(10, 10, 10); len(jobs) != 0 {
		t.Fatalf("claimed before the retry is due: %+v", jobs)
	}

	h.exec("UPDATE webhook_deliveries SET next_attempt_at = now()")
	j = h.claimOne()
	if j.Attempt != 2 || j.Try != 2 {
		t.Errorf("retry: %+v", j)
	}
	_, err := h.st.Replay(h.ctx, h.tenant, "acme", j.DeliveryID)
	wantErr(t, err, webhook.ErrStillPending, "replay while pending")
	h.finish(j, dead)
	if d, a = h.delivery(j.DeliveryID); d.State != webhook.Failed || !d.NextAttemptAt.IsZero() {
		t.Errorf("after the last try: %+v", d)
	}
	if a[1].StatusCode != 0 || a[1].Outcome != webhook.OutcomeTimeout {
		t.Errorf("second attempt: %+v", a[1])
	}

	for round, want := range []int{3, 4} { // from failed, then from succeeded
		d, err = h.st.Replay(h.ctx, h.tenant, "acme", j.DeliveryID)
		if err != nil || d.State != webhook.Pending || d.Attempts != want-1 || d.NextAttemptAt.IsZero() {
			t.Fatalf("replay %d: %+v, %v", round, d, err)
		}
		j = h.claimOne()
		if j.Attempt != want || j.Try != 1 {
			t.Errorf("replay %d job: %+v", round, j)
		}
		h.finish(j, ok200)
	}
	d, a = h.delivery(j.DeliveryID)
	if d.State != webhook.Succeeded || len(a) != 4 || a[2].Number != 3 || !a[2].Replay || !a[3].Replay || a[1].Replay ||
		a[3].Outcome != "" || !a[3].Finished || a[3].StatusCode != 200 {
		t.Errorf("end: %+v %+v", d, a)
	}
}

func TestS18_CrashedAttemptIsRetried(t *testing.T) {
	h := newHooks(t)
	h.endpoint()
	h.publish(1)
	jobs, err := h.worker.Claim(h.ctx, 10, 10, 10, 300*time.Millisecond)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim: %v, %v", jobs, err)
	}
	if again := h.claim(10, 10, 10); len(again) != 0 {
		t.Fatalf("claimed a running delivery: %+v", again)
	}
	time.Sleep(400 * time.Millisecond) // the worker never reports back
	j := h.claimOne()
	if j.DeliveryID != jobs[0].DeliveryID || j.Attempt != 2 || j.Try != 2 {
		t.Errorf("after the lease: %+v", j)
	}
	if _, a := h.delivery(j.DeliveryID); len(a) != 2 || a[0].Finished {
		t.Errorf("log: %+v", a)
	}
}

func TestS18_LateResultIsIgnored(t *testing.T) {
	for name, late := range map[string]webhook.Result{"success": ok200, "failure": dead, "gone": goneNow} {
		t.Run("claimed again, late "+name, func(t *testing.T) {
			h := newHooks(t)
			ep := h.endpoint()
			h.publish(1)
			first := h.claimOne()
			h.expireLeases()
			second := h.claimOne()

			h.finish(first, late)
			d, a := h.delivery(first.DeliveryID)
			if d.State != webhook.Pending || d.Attempts != 2 || !a[0].Finished || a[1].Finished {
				t.Errorf("delivery %+v, log %+v", d, a)
			}
			if got := h.get(ep.ID); got.Disabled != "" || !got.FailingSince.IsZero() {
				t.Errorf("endpoint: %+v", got)
			}
			if jobs := h.claim(10, 10, 10); len(jobs) != 0 {
				t.Errorf("the late result released the new lease: %+v", jobs)
			}
			h.finish(second, ok200)
			if d, _ := h.delivery(first.DeliveryID); d.State != webhook.Succeeded {
				t.Errorf("the current attempt: %+v", d)
			}
		})
	}

	t.Run("lease ran out but nothing claimed it", func(t *testing.T) {
		h := newHooks(t)
		h.endpoint()
		h.publish(1)
		j := h.claimOne()
		h.expireLeases()
		h.finish(j, ok200)
		if d, _ := h.delivery(j.DeliveryID); d.State != webhook.Succeeded {
			t.Errorf("delivery: %+v", d)
		}
	})

	t.Run("reported twice", func(t *testing.T) {
		h := newHooks(t)
		ep := h.endpoint()
		h.publish(1)
		j := h.claimOne()
		h.finish(j, failed)
		h.finish(j, ok200)
		d, a := h.delivery(j.DeliveryID)
		if d.State != webhook.Pending || a[0].Outcome != webhook.OutcomeStatus || h.get(ep.ID).FailingSince.IsZero() {
			t.Errorf("the second report changed things: %+v %+v", d, a)
		}
		if n := h.count("SELECT failures FROM webhook_endpoints"); n != 1 {
			t.Errorf("failures = %d", n)
		}
	})

	t.Run("disabled, enabled, and replayed during the attempt", func(t *testing.T) {
		h := newHooks(t)
		ep := h.endpoint()
		h.publish(1)
		j := h.claimOne()
		for _, on := range []bool{false, true} {
			if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, on); err != nil {
				t.Fatal(err)
			}
		}
		_, err := h.st.Replay(h.ctx, h.tenant, "acme", j.DeliveryID)
		wantErr(t, err, webhook.ErrStillPending, "replay while the request runs")
		h.finish(j, failed) // would set it pending again
		if d, a := h.delivery(j.DeliveryID); d.State != webhook.Failed || !a[0].Finished {
			t.Errorf("resurrected: %+v %+v", d, a)
		}
		if _, err := h.st.Replay(h.ctx, h.tenant, "acme", j.DeliveryID); err != nil {
			t.Errorf("replay after the request ended: %v", err)
		}
	})

	t.Run("replayed after the lease ran out", func(t *testing.T) {
		h := newHooks(t)
		ep := h.endpoint()
		h.publish(1)
		j := h.claimOne()
		for _, on := range []bool{false, true} {
			if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, on); err != nil {
				t.Fatal(err)
			}
		}
		h.expireLeases()
		if _, err := h.st.Replay(h.ctx, h.tenant, "acme", j.DeliveryID); err != nil {
			t.Fatal(err)
		}
		h.finish(j, ok200) // the replay has not been claimed, so attempts still match
		if d, _ := h.delivery(j.DeliveryID); d.State != webhook.Pending {
			t.Errorf("the old attempt decided the replay: %+v", d)
		}
	})

	t.Run("endpoint deleted during the attempt", func(t *testing.T) {
		h := newHooks(t)
		ep := h.endpoint()
		h.publish(1)
		j := h.claimOne()
		if err := h.st.DeleteEndpoint(h.ctx, h.tenant, "acme", ep.ID); err != nil {
			t.Fatal(err)
		}
		h.finish(j, ok200)
		if n := h.count("SELECT (SELECT count(*) FROM webhook_deliveries) + (SELECT count(*) FROM webhook_attempts) + (SELECT count(*) FROM webhook_secrets)"); n != 0 {
			t.Errorf("%d rows left", n)
		}
	})
}

func TestS21_FailingEndpointIsDisabled(t *testing.T) {
	h := newHooks(t)
	ep := h.endpoint()
	h.publish(10)
	finish := func(r webhook.Result) {
		t.Helper()
		j := h.claimOne()
		if err := h.worker.Finish(h.ctx, j, r, 3, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	state := func() webhook.Endpoint { t.Helper(); return h.get(ep.ID) }
	age := func() { h.exec("UPDATE webhook_endpoints SET failing_since = now() - interval '2 hours'") }

	finish(failed)
	finish(failed)
	age()
	finish(ok200) // resets both the count and the time
	if got := state(); got.Disabled != "" || !got.FailingSince.IsZero() {
		t.Fatalf("after a success: %+v", got)
	}
	finish(failed)
	since := state().FailingSince
	finish(failed)
	finish(failed)
	if got := state(); got.Disabled != "" || !got.FailingSince.Equal(since) {
		t.Fatalf("enough failures but too recent: %+v", got)
	}
	h.exec("UPDATE webhook_endpoints SET failures = 0")
	age()
	finish(failed)
	finish(failed)
	if got := state(); got.Disabled != "" {
		t.Fatalf("long enough but too few: %+v", got)
	}
	h.exec("UPDATE webhook_deliveries SET next_attempt_at = now() WHERE state = 'pending'")
	finish(failed) // the third: it was due a retry, and must not get one
	if got := state(); got.Disabled != webhook.DisabledFailing {
		t.Fatalf("not disabled: %+v", got)
	}
	if n := h.count("SELECT count(*) FROM webhook_deliveries WHERE state = 'pending' OR next_attempt_at IS NOT NULL"); n != 0 {
		t.Errorf("%d deliveries still pending", n)
	}

	got, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, true)
	if err != nil || got.Disabled != "" || !got.FailingSince.IsZero() || h.count("SELECT failures FROM webhook_endpoints") != 0 {
		t.Errorf("enable: %+v, %v", got, err)
	}

	h.publish(2)
	j := h.claimOne()
	h.finish(j, goneNow) // at once, whatever the thresholds
	if got := state(); got.Disabled != webhook.DisabledGone {
		t.Errorf("410: %+v", got)
	}
	if n := h.count("SELECT count(*) FROM webhook_deliveries WHERE state = 'pending'"); n != 0 {
		t.Errorf("%d deliveries still pending after 410", n)
	}
	// The owner turning it off later does not hide why it stopped.
	if got, err = h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, false); err != nil || got.Disabled != webhook.DisabledGone {
		t.Errorf("disable again: %+v, %v", got, err)
	}
}

func TestDisabledEndpointsAreNeverClaimed(t *testing.T) {
	h := newHooks(t)
	h.endpoint()
	h.publish(3)
	// Claiming must not depend on the leftovers of a disable having been failed.
	smallBatches(t, 1)
	h.exec("UPDATE webhook_endpoints SET disabled_reason = 'by_owner'")
	if jobs := h.claim(10, 10, 10); len(jobs) != 0 {
		t.Errorf("claimed: %+v", jobs)
	}
}

func TestPublishRacingDisableLeavesNothingPending(t *testing.T) {
	h := newHooks(t)
	ep := h.endpoint()

	t.Run("publish during a disable", func(t *testing.T) {
		tx, err := h.su.Begin(h.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if _, err := tx.Exec(h.ctx, "UPDATE webhook_endpoints SET disabled_reason = 'by_owner'"); err != nil {
			t.Fatal(err)
		}
		done := make(chan int)
		go func() {
			_, n, _, err := h.st.Publish(h.ctx, newEvent(h.tenant, "acme", "k", "a"))
			if err != nil {
				t.Error(err)
			}
			done <- n
		}()
		watch := &hooks{env: h.env, su: superuser(t, h.db)}
		watch.waitForLockWait()
		if err := tx.Commit(h.ctx); err != nil {
			t.Fatal(err)
		}
		if n := <-done; n != 0 {
			t.Errorf("%d deliveries to a disabled endpoint", n)
		}
	})

	t.Run("many at once", func(t *testing.T) {
		for range 10 {
			if _, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, true); err != nil {
				t.Fatal(err)
			}
			for _, err := range parallel(8, func(i int) error {
				if i == 0 {
					_, err := h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, false)
					return err
				}
				_, _, _, err := h.st.Publish(h.ctx, newEvent(h.tenant, "acme", random(), "a"))
				return err
			}) {
				if err != nil {
					t.Fatal(err)
				}
			}
			if n := h.count("SELECT count(*) FROM webhook_deliveries WHERE state = 'pending'"); n != 0 {
				t.Fatalf("%d deliveries pending on a disabled endpoint", n)
			}
		}
	})
}

// Every writer at once, to find deadlocks and broken rules under load.
func TestWebhookWritersDoNotDeadlock(t *testing.T) {
	h := newHooks(t)
	var eps []webhook.Endpoint
	for range 4 {
		eps = append(eps, h.endpoint())
	}
	h.publish(20)
	h.endpointFor(h.tenant, "other")
	smallBatches(t, 3) // so that sweeping and enabling take several steps
	deadline := time.Now().Add(3 * time.Second)
	for _, err := range parallel(12, func(i int) error {
		for n := 0; time.Now().Before(deadline); n++ {
			ep := eps[(i+n)%len(eps)]
			var err error
			switch i % 6 {
			case 0:
				_, _, _, err = h.st.Publish(h.ctx, newEvent(h.tenant, "acme", random(), "a"))
			case 1, 2:
				var jobs []webhook.Job
				jobs, err = h.worker.Claim(h.ctx, 8, 4, 16, lease)
				for k, j := range jobs {
					r := []webhook.Result{ok200, failed, dead, goneNow}[(n+k)%4]
					err = errors.Join(err, h.worker.Finish(h.ctx, j, r, 3, 0))
				}
			case 3:
				_, err = h.st.SetEnabled(h.ctx, h.tenant, "acme", ep.ID, n%3 != 0)
				_, errRotate := h.st.AddSecret(h.ctx, h.tenant, "acme", ep.ID, newSecret(), time.Now())
				err = errors.Join(err, errRotate)
			case 4:
				var list []webhook.Delivery
				list, err = h.st.Deliveries(h.ctx, h.tenant, "acme", webhook.DeliveryFilter{State: webhook.Failed}, webhook.Page{Limit: 5})
				for _, d := range list {
					_, errReplay := h.st.Replay(h.ctx, h.tenant, "acme", d.ID)
					if errReplay != nil && !errors.Is(errReplay, webhook.ErrEndpointDisabled) && !errors.Is(errReplay, webhook.ErrStillPending) &&
						!errors.Is(errReplay, webhook.ErrNotFound) { // purged or deleted since the list
						err = errors.Join(err, errReplay)
					}
				}
			case 5:
				if i == 5 { // delete an endpoint that has deliveries
					var doomed webhook.Endpoint
					doomed, err = h.st.CreateEndpoint(h.ctx, newEndpoint(h.tenant, "acme"), newSecret())
					if err == nil {
						_, _, _, err = h.st.Publish(h.ctx, newEvent(h.tenant, "acme", random(), "a"))
						err = errors.Join(err, h.st.DeleteEndpoint(h.ctx, h.tenant, "acme", doomed.ID))
					}
					break
				}
				// Purge old events, and switch the other client off and on.
				_, err = h.su.Exec(h.ctx, "UPDATE webhook_events SET created_at = now() - interval '31 days' WHERE random() < 0.2")
				_, _, _, errPublish := h.st.Publish(h.ctx, newEvent(h.tenant, "other", random(), "a"))
				err = errors.Join(err, errPublish,
					h.worker.Purge(h.ctx, 30*24*time.Hour),
					h.admin.SetClientEnabled(h.ctx, h.tenant, "other", false),
					h.admin.SetClientEnabled(h.ctx, h.tenant, "other", true))
				var theirs []webhook.Endpoint
				theirs, errList := h.st.Endpoints(h.ctx, h.tenant, "other", webhook.Page{Limit: 10})
				err = errors.Join(err, errList)
				for _, e := range theirs {
					_, errEnable := h.st.SetEnabled(h.ctx, h.tenant, "other", e.ID, true)
					err = errors.Join(err, errEnable)
				}
			}
			if err != nil {
				return err
			}
		}
		return nil
	}) {
		if err != nil {
			t.Error(err)
		}
	}
	h.claim(1, 1, 1) // fails anything a disable skipped because it was locked
	smallBatches(t, 5000)
	h.claim(1, 1, 1)
	if n := h.count(`SELECT count(*) FROM webhook_deliveries d JOIN webhook_endpoints e ON e.id = d.endpoint_id
		WHERE d.state = 'pending' AND e.disabled_reason IS NOT NULL`); n != 0 {
		t.Errorf("%d deliveries pending on disabled endpoints", n)
	}
}

func TestEndpointLimitHoldsAtTheSameTime(t *testing.T) {
	h := newHooks(t)
	h.slowInserts("webhook_endpoints", 50*time.Millisecond)
	errs := parallel(webhook.MaxEndpointsPerClient+8, func(int) error {
		_, err := h.st.CreateEndpoint(h.ctx, newEndpoint(h.tenant, "acme"), newSecret())
		return err
	})
	var made int
	for _, err := range errs {
		switch {
		case err == nil:
			made++
		case !errors.Is(err, webhook.ErrTooManyEndpoints):
			t.Error(err)
		}
	}
	if made != webhook.MaxEndpointsPerClient {
		t.Errorf("%d endpoints made", made)
	}
	h.endpointFor(h.tenant, "other") // the limit is each client's own
}

func TestS19_SecretRotation(t *testing.T) {
	h := newHooks(t)
	ep := h.endpoint()
	rotate := func(after time.Duration) (webhook.Secret, webhook.Endpoint, error) {
		s := newSecret()
		got, err := h.st.AddSecret(h.ctx, h.tenant, "acme", ep.ID, s, time.Now().Add(after))
		return s, got, err
	}
	ids := func(secrets []webhook.Secret) (out []string) {
		for _, s := range secrets {
			out = append(out, s.ID)
		}
		return out
	}

	second, got, err := rotate(24 * time.Hour)
	if err != nil || !slices.Equal(ids(got.Secrets), []string{second.ID, ep.Secrets[0].ID}) {
		t.Fatalf("rotate: %+v, %v", got.Secrets, err)
	}
	if !got.Secrets[0].ExpiresAt.IsZero() || time.Until(got.Secrets[1].ExpiresAt) < 23*time.Hour || got.Secrets[0].Sealed != nil {
		t.Errorf("expiry: %+v", got.Secrets)
	}
	_, _, err = rotate(time.Hour)
	wantErr(t, err, webhook.ErrTooManySecrets, "a third secret")

	h.publish(2)
	j := h.claimOne()
	if !slices.Equal(ids(j.Sealed), []string{second.ID, ep.Secrets[0].ID}) || string(j.Sealed[0].Sealed) != "sealed "+second.ID {
		t.Errorf("signing secrets: %+v", j.Sealed)
	}

	third, got, err := rotate(0)
	if err != nil || !slices.Equal(ids(got.Secrets), []string{third.ID}) {
		t.Fatalf("leaked secret: %+v, %v", got.Secrets, err)
	}
	if j = h.claimOne(); !slices.Equal(ids(j.Sealed), []string{third.ID}) {
		t.Errorf("an ended secret still signs: %+v", j.Sealed)
	}

	t.Run("expiry is honoured", func(t *testing.T) {
		if _, _, err := rotate(time.Hour); err != nil {
			t.Fatal(err)
		}
		h.exec("UPDATE webhook_secrets SET expires_at = now() - interval '1 second' WHERE expires_at > now()")
		if got := h.get(ep.ID); len(got.Secrets) != 1 {
			t.Errorf("secrets: %+v", got.Secrets)
		}
		if _, _, err := rotate(time.Hour); err != nil { // an expired one does not count
			t.Error(err)
		}
	})

	t.Run("cap at the same time", func(t *testing.T) {
		if _, _, err := rotate(0); err != nil {
			t.Fatal(err)
		}
		var made int
		for _, err := range parallel(8, func(int) error { _, _, err := rotate(time.Hour); return err }) {
			switch {
			case err == nil:
				made++
			case !errors.Is(err, webhook.ErrTooManySecrets):
				t.Error(err)
			}
		}
		if made != 1 || len(h.get(ep.ID).Secrets) != webhook.MaxActiveSecrets {
			t.Errorf("%d rotations succeeded, %d secrets", made, len(h.get(ep.ID).Secrets))
		}
	})

	t.Run("ending all at the same time", func(t *testing.T) {
		for _, err := range parallel(8, func(int) error { _, _, err := rotate(0); return err }) {
			if err != nil {
				t.Error(err)
			}
		}
		got := h.get(ep.ID)
		if len(got.Secrets) != 1 || !got.Secrets[0].ExpiresAt.IsZero() {
			t.Errorf("secrets: %+v", got.Secrets)
		}
	})
}

func TestPaginationWithEqualTimestamps(t *testing.T) {
	h := newHooks(t)
	var want []string
	for range webhook.MaxEndpointsPerClient {
		want = append(want, h.endpoint().ID)
	}
	h.exec("UPDATE webhook_endpoints SET created_at = '2026-01-01T00:00:00.123456Z'")
	slices.Sort(want)
	slices.Reverse(want)

	var got []string
	page := webhook.Page{Limit: 3}
	for range 10 {
		eps, err := h.st.Endpoints(h.ctx, h.tenant, "acme", page)
		if err != nil {
			t.Fatal(err)
		}
		if len(eps) == 0 {
			break
		}
		for _, e := range eps {
			got = append(got, e.ID)
			if len(e.Secrets) != 1 {
				t.Errorf("%s: secrets %+v", e.ID, e.Secrets)
			}
		}
		page.After = webhook.Position{CreatedAt: eps[len(eps)-1].CreatedAt, ID: eps[len(eps)-1].ID}
	}
	if !slices.Equal(got, want) {
		t.Errorf("endpoints: %v, want %v", got, want)
	}

	// One publish makes ten deliveries in one transaction, so they share a time.
	h.publish(1)
	h.publish(1)
	all, err := h.st.Deliveries(h.ctx, h.tenant, "acme", webhook.DeliveryFilter{}, webhook.Page{Limit: 100})
	if err != nil || len(all) != 20 {
		t.Fatalf("all: %d, %v", len(all), err)
	}
	var paged []webhook.Delivery
	page = webhook.Page{Limit: 3}
	for range 10 {
		list, err := h.st.Deliveries(h.ctx, h.tenant, "acme", webhook.DeliveryFilter{}, page)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) == 0 {
			break
		}
		paged = append(paged, list...)
		last := list[len(list)-1]
		page.After = webhook.Position{CreatedAt: last.CreatedAt, ID: last.ID}
	}
	if !slices.Equal(paged, all) {
		t.Errorf("paged %d deliveries, differing from the %d in one page", len(paged), len(all))
	}
	for i := 1; i < len(all); i++ {
		a, b := all[i-1], all[i]
		if c := a.CreatedAt.Compare(b.CreatedAt); c < 0 || c == 0 && a.ID <= b.ID {
			t.Errorf("not newest first at %d", i)
		}
	}
	for _, f := range []struct {
		filter webhook.DeliveryFilter
		n      int
	}{
		{webhook.DeliveryFilter{EndpointID: want[0]}, 2},
		{webhook.DeliveryFilter{EventID: all[0].EventID}, 10},
		{webhook.DeliveryFilter{EndpointID: want[0], EventID: all[0].EventID}, 1},
		{webhook.DeliveryFilter{State: webhook.Pending}, 20},
		{webhook.DeliveryFilter{State: webhook.Succeeded}, 0},
	} {
		list, err := h.st.Deliveries(h.ctx, h.tenant, "acme", f.filter, webhook.Page{Limit: 100})
		if err != nil || len(list) != f.n {
			t.Errorf("%+v: %d, %v, want %d", f.filter, len(list), err, f.n)
		}
	}
}

// A wrong sealing key makes every attempt fail on our side. That must not turn
// off partners' endpoints.
func TestS21_OurOwnFailuresDoNotDisable(t *testing.T) {
	h := newHooks(t)
	ep := h.endpoint()
	h.publish(4)
	for range 4 {
		r := webhook.Result{Outcome: webhook.OutcomeInternal, Retry: time.Hour}
		if err := h.worker.Finish(h.ctx, h.claimOne(), r, 1, 0); err != nil {
			t.Fatal(err)
		}
	}
	if got := h.get(ep.ID); got.Disabled != "" || !got.FailingSince.IsZero() {
		t.Errorf("counted against the endpoint: %+v", got)
	}
	if n := h.count("SELECT count(*) FROM webhook_deliveries WHERE state = 'pending'"); n != 4 {
		t.Errorf("%d deliveries will be retried, want 4", n)
	}
}
