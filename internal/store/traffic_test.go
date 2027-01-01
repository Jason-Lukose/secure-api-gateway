package store

import (
	"math"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Jason-Lukose/secure-api-gateway/internal/console"
	"github.com/Jason-Lukose/secure-api-gateway/internal/traffic"
)

// row counts n requests, all in the bucket up to 10 ms.
func row(tenant, route string, at time.Time, n int64) traffic.Row {
	r := traffic.Row{Tenant: tenant, Route: route, Minute: at.Truncate(time.Minute), Requests: n}
	r.Latency[3] = n
	return r
}

func (d *desk) addTraffic(rows ...traffic.Row) {
	d.t.Helper()
	if err := d.store.AddTraffic(d.ctx, rows); err != nil {
		d.t.Fatal(err)
	}
}

func TestS30_CountsAddUp(t *testing.T) {
	d := newDesk(t)
	second := d.newTenant()
	_, routes, _ := d.loaded(d.tenant)
	id := routes[0].ID
	start := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)

	a := traffic.Row{Tenant: d.tenant, Route: id, Minute: start, Requests: 10, Errors: 1, Refused: 2, Limited: 3}
	b := a
	for i := range a.Latency {
		a.Latency[i], b.Latency[i] = int64(i), int64(100*i)
	}
	want := a
	for range 2 { // two flushes, each with the same minute twice
		d.addTraffic(a, b, row(second, "_gateway", start, 4))
	}
	want.Requests, want.Errors, want.Refused, want.Limited = 40, 4, 8, 12
	for i := range want.Latency {
		want.Latency[i] = 2 * (a.Latency[i] + b.Latency[i])
	}
	var got traffic.Row
	var latency []int64
	err := d.su.QueryRow(d.ctx, "SELECT tenant_id, route_id, minute, requests, errors, refused, limited, latency FROM traffic_minutes WHERE tenant_id = $1", d.tenant).
		Scan(&got.Tenant, &got.Route, &got.Minute, &got.Requests, &got.Errors, &got.Refused, &got.Limited, &latency)
	if err != nil {
		t.Fatal(err)
	}
	copy(got.Latency[:], latency)
	got.Minute = got.Minute.UTC()
	if got != want || len(latency) != len(want.Latency) {
		t.Errorf("stored %+v, want %+v", got, want)
	}
	if n := d.count("SELECT requests FROM traffic_minutes WHERE tenant_id = $1", second); n != 8 {
		t.Errorf("the other tenant has %d", n)
	}
	if err := d.store.AddTraffic(d.ctx, nil); err != nil {
		t.Errorf("no rows: %v", err)
	}

	t.Run("many gateways at once", func(t *testing.T) {
		at := start.Add(time.Minute)
		rows := []traffic.Row{row(d.tenant, id, at, 1), row(d.tenant, "_gateway", at, 1), row(second, "_gateway", at, 1)}
		for _, err := range parallel(8, func(i int) error {
			mine := slices.Clone(rows)
			if i%2 == 0 {
				slices.Reverse(mine)
			}
			for range 10 {
				if err := d.store.AddTraffic(d.ctx, mine); err != nil {
					return err
				}
			}
			return nil
		}) {
			if err != nil {
				t.Error(err)
			}
		}
		if got := column(t, d.su, "SELECT requests::text FROM traffic_minutes WHERE minute = $1", at); !slices.Equal(got, []string{"80", "80", "80"}) {
			t.Errorf("counts %v", got)
		}
	})
}

func TestS30_UnknownRoutesAreDropped(t *testing.T) {
	d := newDesk(t)
	second := d.newTenant()
	d.assign(second)
	_, routes, _ := d.loaded(d.tenant)
	now := time.Now()
	d.addTraffic(
		row(d.tenant, routes[0].ID, now, 1), row(d.tenant, "_gateway", now, 1),
		row(d.tenant, "invented", now, 1), row(d.tenant, "", now, 1),
		row(second, routes[0].ID, now, 1), // another tenant's route
		row("t-gone", "_gateway", now, 1), row("", "_gateway", now, 1),
	)
	got := column(t, d.su, "SELECT tenant_id || ' ' || route_id FROM traffic_minutes")
	want := []string{d.tenant + " " + routes[0].ID, d.tenant + " _gateway"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("stored %v, want %v", got, want)
	}

	// All rows or none, so that a repeated call cannot count twice.
	d.exec("ALTER TABLE traffic_minutes ADD CHECK (requests < 100)")
	last := max(d.tenant, second)
	if err := d.store.AddTraffic(d.ctx, []traffic.Row{row(d.tenant, "_gateway", now, 5), row(second, "_gateway", now, 5), row(last, "_gateway", now, 200)}); err == nil {
		t.Fatal("stored a refused row")
	}
	if n := d.count("SELECT sum(requests) FROM traffic_minutes"); n != 2 {
		t.Errorf("a failed call left %d requests", n)
	}
}

func TestS30_OldCountsArePurged(t *testing.T) {
	d := newDesk(t)
	day := 24 * time.Hour
	d.addTraffic(row(d.tenant, "_gateway", time.Now().Add(-30*day+time.Hour), 1), row(d.tenant, "_gateway", time.Now(), 1))
	for i := range 5 { // with gaps longer than one batch
		d.addTraffic(row(d.tenant, "_gateway", time.Now().Add(-30*day-time.Duration(1+i*90)*time.Minute), 1))
	}
	c := connect(t, d.url(t, "worker"))
	// The worker's role cannot delete, or see, newer counts.
	tx, err := c.Begin(d.ctx)
	if err != nil {
		t.Fatal(err)
	}
	tag, err := tx.Exec(d.ctx, "DELETE FROM traffic_minutes")
	if err != nil || tag.RowsAffected() != 5 {
		t.Errorf("the worker can delete %d rows, want the 5 old ones: %v", tag.RowsAffected(), err)
	}
	_ = tx.Rollback(d.ctx)
	_, err = c.Exec(d.ctx, "SELECT requests FROM traffic_minutes")
	wantCode(t, err, denied, "the worker reads counts")

	if err := d.worker.Purge(d.ctx, 365*day); err != nil { // keep is for events
		t.Fatal(err)
	}
	if n := d.count("SELECT count(*) FROM traffic_minutes"); n != 2 {
		t.Errorf("%d rows left, want 2", n)
	}
}

func TestS13_GatewayCountsOneTenantAtATime(t *testing.T) {
	d := newDesk(t)
	second := d.newTenant()
	now := time.Now()
	d.addTraffic(row(d.tenant, "_gateway", now, 1), row(second, "_gateway", now, 1))
	c := connect(t, d.url(t, "app"))
	if got := column(t, c, "SELECT tenant_id FROM traffic_minutes"); len(got) != 0 {
		t.Errorf("without a tenant: %v", got)
	}
	asTenant(t, c, d.tenant, func(tx pgx.Tx) {
		tag, err := tx.Exec(d.ctx, "UPDATE traffic_minutes SET requests = 0")
		if err != nil || tag.RowsAffected() != 1 {
			t.Errorf("reached %d rows, %v", tag.RowsAffected(), err)
		}
		_, err = tx.Exec(d.ctx, "INSERT INTO traffic_minutes VALUES ($1, 'x', now(), 0, 0, 0, 0, array_fill(0, ARRAY[15]))", second)
		wantCode(t, err, denied, "counts for another tenant")
	})
}

func TestS30_ChartsHaveEveryStep(t *testing.T) {
	d := newDesk(t)
	_, routes, _ := d.loaded(d.tenant)
	from := time.Now().UTC().Truncate(2 * time.Hour).Add(-4 * time.Hour)
	at := func(m int) time.Time { return from.Add(time.Duration(m) * time.Minute) }
	r := console.Range{From: from, To: at(60), Step: 15 * time.Minute}
	full := row(d.tenant, routes[0].ID, at(14), 10)
	full.Errors, full.Refused, full.Limited = 1, 2, 3
	d.addTraffic(row(d.tenant, "_gateway", at(-1), 99), full, row(d.tenant, "_gateway", at(0), 10),
		row(d.tenant, "_gateway", at(15), 1), row(d.tenant, "_gateway", at(59), 2), row(d.tenant, "_gateway", at(60), 99))

	got, err := d.cs.Traffic(d.ctx, d.tenant, "", r)
	want := []console.TrafficPoint{
		{At: at(0), Requests: 20, Errors: 1, Refused: 2, Limited: 3, P50: 7.5, P95: 9.75},
		{At: at(15), Requests: 1, P50: 7.5, P95: 9.75},
		{At: at(30)},
		{At: at(45), Requests: 2, P50: 7.5, P95: 9.75},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("all routes: %+v, %v", got, err)
	}
	got, err = d.cs.Traffic(d.ctx, d.tenant, routes[0].ID, r)
	if err != nil || len(got) != 4 || got[0].Requests != 10 || got[3].Requests != 0 {
		t.Errorf("one route: %+v, %v", got, err)
	}

	d.endpoint()
	d.publish(4)
	for i, res := range []struct{ result, minute int }{{0, -1}, {0, 14}, {1, 15}} {
		_ = i
		j := d.claimOne()
		if res.result == 0 {
			d.finish(j, ok200)
		} else {
			d.finish(j, dead)
		}
		d.exec("UPDATE webhook_attempts SET started_at = $1 WHERE delivery_id = $2", at(res.minute), j.DeliveryID)
	}
	d.exec("UPDATE webhook_attempts SET started_at = $1 WHERE delivery_id = $2", at(30), d.claimOne().DeliveryID) // still running
	stats, err := d.cs.WebhookStats(d.ctx, d.tenant, r)
	wantStats := []console.WebhookPoint{{At: at(0), Succeeded: 1}, {At: at(15), Failed: 1}, {At: at(30)}, {At: at(45)}}
	if err != nil || !reflect.DeepEqual(stats, wantStats) {
		t.Errorf("webhooks: %+v, %v", stats, err)
	}

	for name, bad := range map[string]console.Range{
		"no step": {From: from, To: at(60)}, "backwards": {From: at(60), To: from, Step: time.Minute},
		"odd step": {From: from, To: at(60), Step: 90 * time.Second}, "endless": {From: time.Unix(0, 0), To: from, Step: time.Minute},
	} {
		if _, err := d.cs.Traffic(d.ctx, d.tenant, "", bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := d.cs.WebhookStats(d.ctx, d.tenant, bad); err == nil {
			t.Errorf("%s: accepted for webhooks", name)
		}
	}
}

func TestS30_PercentilesAreInterpolated(t *testing.T) {
	bucket := func(counts map[int]int64) []int64 {
		out := make([]int64, len(traffic.BoundsMS)+1)
		for i, n := range counts {
			out[i] = n
		}
		return out
	}
	for name, c := range map[string]struct {
		buckets  []int64
		p50, p95 float64
	}{
		"nothing":            {bucket(nil), 0, 0},
		"one bucket":         {bucket(map[int]int64{4: 100}), 17.5, 24.25}, // 10 to 25 ms
		"the first bucket":   {bucket(map[int]int64{0: 10}), 0.5, 0.95},
		"two with a gap":     {bucket(map[int]int64{0: 50, 6: 50}), 1, 95}, // up to 1, and 50 to 100
		"all slower than 30": {bucket(map[int]int64{14: 3}), 30000, 30000}, // no upper bound
	} {
		if p50, p95 := percentile(c.buckets, 0.5), percentile(c.buckets, 0.95); math.Abs(p50-c.p50) > 1e-9 || math.Abs(p95-c.p95) > 1e-9 {
			t.Errorf("%s: %v and %v, want %v and %v", name, p50, p95, c.p50, c.p95)
		}
	}
}
