package store

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Jason-Lukose/secure-api-gateway/internal/console"
	"github.com/Jason-Lukose/secure-api-gateway/internal/store/db"
	"github.com/Jason-Lukose/secure-api-gateway/internal/traffic"
)

var _ traffic.Sink = (*Store)(nil)

// AddTraffic implements traffic.Sink. It stores all rows or none, so that a caller
// may repeat a failed call without counting twice.
func (s *Store) AddTraffic(ctx context.Context, rows []traffic.Row) error {
	type key struct {
		route  string
		minute time.Time
	}
	// One statement cannot update a row twice, so equal keys are added up here.
	tenants := map[string]map[key]traffic.Row{}
	for _, r := range rows {
		k := key{r.Route, r.Minute.UTC().Truncate(time.Minute)}
		if tenants[r.Tenant] == nil {
			tenants[r.Tenant] = map[key]traffic.Row{}
		}
		sum := tenants[r.Tenant][k]
		sum.Requests += r.Requests
		sum.Errors += r.Errors
		sum.Refused += r.Refused
		sum.Limited += r.Limited
		for i, n := range r.Latency {
			sum.Latency[i] += n
		}
		tenants[r.Tenant][k] = sum
	}
	if len(tenants) == 0 {
		return nil
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		// Always in the same order, so that two gateways cannot deadlock.
		for _, tenant := range slices.Sorted(maps.Keys(tenants)) {
			if err := q.SetTenant(ctx, tenant); err != nil {
				return fmt.Errorf("set tenant: %w", err)
			}
			p := db.AddTrafficParams{TenantID: tenant, Buckets: int32(len(traffic.Row{}.Latency))}
			for k, r := range tenants[tenant] {
				p.Routes = append(p.Routes, k.route)
				p.Minutes = append(p.Minutes, fromTime(k.minute))
				p.Requests = append(p.Requests, r.Requests)
				p.Errors = append(p.Errors, r.Errors)
				p.Refused = append(p.Refused, r.Refused)
				p.Limited = append(p.Limited, r.Limited)
				p.Latencies = append(p.Latencies, r.Latency[:]...)
			}
			if err := q.AddTraffic(ctx, p); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("store: add traffic: %w", err)
	}
	return nil
}

// maxPoints is far more than any chart shows, and keeps a mistaken range small.
const maxPoints = 10_000

// steps returns how many points r has. The last step may be shorter.
func steps(r console.Range) (int, error) {
	if r.Step < time.Minute || r.Step%time.Minute != 0 || !r.From.Before(r.To) {
		return 0, fmt.Errorf("range %s to %s in steps of %s is not valid", r.From, r.To, r.Step)
	}
	n := (r.To.Sub(r.From) + r.Step - 1) / r.Step
	if n > maxPoints {
		return 0, fmt.Errorf("a range of %d steps is too long", n)
	}
	return int(n), nil
}

// Traffic implements console.Store.
func (s *ConsoleStore) Traffic(ctx context.Context, tenant, route string, r console.Range) ([]console.TrafficPoint, error) {
	n, err := steps(r)
	if err != nil {
		return nil, fmt.Errorf("store: traffic: %w", err)
	}
	out := make([]console.TrafficPoint, n)
	for i := range out {
		out[i].At = r.From.Add(time.Duration(i) * r.Step).UTC()
	}
	err = s.run(ctx, "traffic", tenant, func(q *db.Queries) error {
		rows, err := q.SumTraffic(ctx, db.SumTrafficParams{
			TenantID: tenant, RouteID: route, FromAt: fromTime(r.From), ToAt: fromTime(r.To), StepSeconds: r.Step.Seconds(),
		})
		for _, row := range rows {
			p := &out[row.Step]
			p.Requests, p.Errors, p.Refused, p.Limited = row.Requests, row.Errors, row.Refused, row.Limited
			p.P50, p.P95 = percentile(row.Latency, 0.50), percentile(row.Latency, 0.95)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// WebhookStats implements console.Store. An attempt counts in the step in which it started.
func (s *ConsoleStore) WebhookStats(ctx context.Context, tenant string, r console.Range) ([]console.WebhookPoint, error) {
	n, err := steps(r)
	if err != nil {
		return nil, fmt.Errorf("store: webhook stats: %w", err)
	}
	out := make([]console.WebhookPoint, n)
	for i := range out {
		out[i].At = r.From.Add(time.Duration(i) * r.Step).UTC()
	}
	err = s.run(ctx, "webhook stats", tenant, func(q *db.Queries) error {
		rows, err := q.CountAttempts(ctx, db.CountAttemptsParams{
			TenantID: tenant, FromAt: fromTime(r.From), ToAt: fromTime(r.To), StepSeconds: r.Step.Seconds(),
		})
		for _, row := range rows {
			out[row.Step].Succeeded, out[row.Step].Failed = row.Succeeded, row.Failed
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// percentile estimates the latency in milliseconds that a share q of the requests
// did not exceed. It finds the bucket that holds that request and assumes that the
// requests in it are spread evenly between its bounds, so the error is at most the
// width of the bucket. The last bucket has no upper bound; there it returns the
// lower one, which is too small. Without requests it returns 0.
func percentile(buckets []int64, q float64) float64 {
	var total int64
	for _, n := range buckets {
		total += n
	}
	if total == 0 {
		return 0
	}
	rank := q * float64(total)
	var below, lower float64
	for i, n := range buckets[:len(traffic.BoundsMS)] {
		upper := traffic.BoundsMS[i]
		if n > 0 && below+float64(n) >= rank {
			return lower + (upper-lower)*(rank-below)/float64(n)
		}
		below += float64(n)
		lower = upper
	}
	return lower
}

// sortedUnique returns the distinct values in order.
func sortedUnique[T cmp.Ordered](in []T) []T { return slices.Compact(slices.Sorted(slices.Values(in))) }
