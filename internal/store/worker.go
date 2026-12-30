package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Jason-Lukose/secure-api-gateway/internal/store/db"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

const (
	workerMaxConns = 10
	purgeBatch     = 500
	keepTraffic    = 30 * 24 * time.Hour // the worker's policy allows no less
)

// WorkerStore is the delivery worker's view, connected as gateway_worker. It
// serves every tenant: row security gives that role all webhook rows and nothing else.
type WorkerStore struct{ pool *pgxpool.Pool }

var _ webhook.Queue = (*WorkerStore)(nil)

// OpenWorker connects as gateway_worker and checks that the database answers.
func OpenWorker(ctx context.Context, workerURL string) (*WorkerStore, error) {
	pool, err := openPool(ctx, workerURL, workerMaxConns)
	if err != nil {
		return nil, err
	}
	return &WorkerStore{pool: pool}, nil
}

// Close closes the connection pool.
func (w *WorkerStore) Close() { w.pool.Close() }

// Claim implements webhook.Queue. Jobs and their log rows commit together.
func (w *WorkerStore) Claim(ctx context.Context, limit, perEndpoint, perTenant int, lease time.Duration) ([]webhook.Job, error) {
	if limit <= 0 || perEndpoint <= 0 || perTenant <= 0 {
		return nil, nil
	}
	var jobs []webhook.Job
	// Read committed: each statement after the lock sees what earlier holders wrote.
	opts := pgx.TxOptions{IsoLevel: pgx.ReadCommitted}
	err := pgx.BeginTxFunc(ctx, w.pool, opts, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := q.LockClaim(ctx); err != nil {
			return fmt.Errorf("lock: %w", err)
		}
		if err := sweepDisabled(ctx, q); err != nil {
			return err
		}
		if err := q.FailExhausted(ctx, webhook.MaxTries); err != nil {
			return fmt.Errorf("fail deliveries with no try left: %w", err)
		}
		rows, err := q.ClaimDue(ctx, db.ClaimDueParams{
			MaxJobs: clampInt32(limit), PerEndpoint: clampInt32(perEndpoint), PerTenant: clampInt32(perTenant),
			LeaseSeconds: lease.Seconds(), MaxTries: webhook.MaxTries,
		})
		if err != nil {
			return fmt.Errorf("take due deliveries: %w", err)
		}
		if len(rows) == 0 {
			return nil
		}
		var tenants, endpoints []string
		for _, r := range rows {
			tenants = append(tenants, r.TenantID)
			endpoints = append(endpoints, r.EndpointID)
		}
		secrets, err := q.ListSigningSecrets(ctx, db.ListSigningSecretsParams{TenantIds: tenants, EndpointIds: endpoints})
		if err != nil {
			return fmt.Errorf("list secrets: %w", err)
		}
		byEndpoint := map[[2]string][]webhook.Secret{}
		for _, s := range secrets {
			k := [2]string{s.TenantID, s.EndpointID}
			byEndpoint[k] = append(byEndpoint[k], webhook.Secret{
				ID: s.ID, Sealed: s.Sealed, CreatedAt: toTime(s.CreatedAt), ExpiresAt: toTime(s.ExpiresAt),
			})
		}
		for _, r := range rows {
			jobs = append(jobs, webhook.Job{
				Tenant: r.TenantID, DeliveryID: r.ID, EndpointID: r.EndpointID, EventID: r.EventID,
				URL: r.Url, Body: r.Body, Sealed: byEndpoint[[2]string{r.TenantID, r.EndpointID}],
				Attempt: int(r.Attempts), Try: int(r.Attempts - r.RoundStart),
			})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: claim: %w", err)
	}
	return jobs, nil
}

// sweepDisabled fails a further batch of the deliveries that disabled endpoints
// still have pending. With none, it costs one probe for each disabled endpoint.
func sweepDisabled(ctx context.Context, q *db.Queries) error {
	endpoints, err := q.LockDisabledBacklogs(ctx)
	if err != nil {
		return fmt.Errorf("find disabled backlogs: %w", err)
	}
	left := failBatch
	for _, e := range endpoints {
		n, err := failPending(ctx, q, e.TenantID, e.ID, left)
		if err != nil {
			return err
		}
		if left -= int32(n); left <= 0 { //nolint:gosec // n is at most left
			break
		}
	}
	return nil
}

// Finish implements webhook.Queue.
func (w *WorkerStore) Finish(ctx context.Context, j webhook.Job, r webhook.Result, minFailures int, disableAfter time.Duration) error {
	err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		// The endpoint first: the lock order.
		endpoint, err := q.LockEndpointForResult(ctx, db.LockEndpointForResultParams{TenantID: j.Tenant, ID: j.EndpointID})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // deleted, and its log with it
		}
		if err != nil {
			return fmt.Errorf("lock endpoint: %w", err)
		}
		state := webhook.Failed
		switch {
		case r.Outcome == "":
			state = webhook.Succeeded
		case r.Retry > 0 && !endpoint.DisabledReason.Valid:
			state = webhook.Pending
		}
		current, err := q.ApplyResult(ctx, db.ApplyResultParams{
			TenantID: j.Tenant, ID: j.DeliveryID, EndpointID: j.EndpointID, Attempt: clampInt32(j.Attempt),
			NewState: string(state), RetrySeconds: r.Retry.Seconds(), MaxTries: webhook.MaxTries,
		})
		if err != nil {
			return fmt.Errorf("update delivery: %w", err)
		}
		if current == 0 {
			err := q.ReleaseLease(ctx, db.ReleaseLeaseParams{
				TenantID: j.Tenant, ID: j.DeliveryID, EndpointID: j.EndpointID, Attempt: clampInt32(j.Attempt),
			})
			if err != nil {
				return fmt.Errorf("release lease: %w", err)
			}
		}
		err = q.CompleteAttempt(ctx, db.CompleteAttemptParams{
			TenantID: j.Tenant, DeliveryID: j.DeliveryID, Number: clampInt32(j.Attempt),
			DurationMs: clampInt32(int(r.Duration.Milliseconds())),
			StatusCode: pgtype.Int4{Int32: clampInt32(r.StatusCode), Valid: r.StatusCode != 0},
			Error:      text(string(r.Outcome)),
		})
		if err != nil {
			return fmt.Errorf("complete attempt: %w", err)
		}
		if current == 0 {
			return nil // late: the log only
		}
		if r.Outcome == "" {
			if err := q.ResetFailures(ctx, db.ResetFailuresParams{TenantID: j.Tenant, ID: j.EndpointID}); err != nil {
				return fmt.Errorf("reset failures: %w", err)
			}
			return nil
		}
		if r.Outcome == webhook.OutcomeInternal {
			return nil // our fault, so it must not turn the partner's endpoint off
		}
		if endpoint.DisabledReason.Valid {
			return nil // already off: nothing more to count
		}
		disabled, err := q.CountFailure(ctx, db.CountFailureParams{
			TenantID: j.Tenant, ID: j.EndpointID, Reason: text(string(r.Disable)),
			MinFailures: clampInt32(minFailures), DisableAfterSeconds: disableAfter.Seconds(),
		})
		if err != nil {
			return fmt.Errorf("count failure: %w", err)
		}
		if disabled.Valid {
			if _, err := failPending(ctx, q, j.Tenant, j.EndpointID, failBatch); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("store: finish: %w", err)
	}
	return nil
}

// Purge implements webhook.Queue. It also deletes traffic counts older than 30
// days, whatever keep is: this is the one program that is always running (T-80).
func (w *WorkerStore) Purge(ctx context.Context, keep time.Duration) error {
	if keep <= 0 {
		return fmt.Errorf("store: purge: keep must be positive, not %s", keep)
	}
	for {
		var n int64
		err := w.purging(ctx, func(q *db.Queries) (err error) {
			n, err = q.PurgeEvents(ctx, db.PurgeEventsParams{KeepSeconds: keep.Seconds(), Batch: purgeBatch})
			return err
		})
		if err != nil {
			return fmt.Errorf("store: purge events: %w", err)
		}
		if n < purgeBatch {
			break
		}
	}
	if err := w.purging(ctx, func(q *db.Queries) error { return q.PurgeSecrets(ctx) }); err != nil {
		return fmt.Errorf("store: purge secrets: %w", err)
	}
	q := db.New(w.pool)
	for {
		n, err := q.PurgeTraffic(ctx, keepTraffic.Seconds())
		if err != nil {
			return fmt.Errorf("store: purge traffic: %w", err)
		}
		if n == 0 {
			return nil
		}
	}
}

// purging runs one batch in a transaction that no endpoint delete overlaps.
func (w *WorkerStore) purging(ctx context.Context, fn func(*db.Queries) error) error {
	return pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := q.LockPurge(ctx); err != nil {
			return fmt.Errorf("lock: %w", err)
		}
		return fn(q)
	})
}
