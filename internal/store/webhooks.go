package store

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Jason-Lukose/secure-api-gateway/internal/store/db"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

// badText is Postgres refusing a NUL byte or broken UTF-8 in a parameter.
const badText = "22021"

// failBatch is how many pending deliveries one transaction fails when an
// endpoint is turned off. Claim fails the rest, so a disable never outlasts the
// statement timeout. A variable so that tests can make it small.
var failBatch int32 = 5000

// webhooks is the API's view of webhooks, connected as gateway_app.
type webhooks struct{ pool *pgxpool.Pool }

// Webhooks returns what the platform API needs. It shares the store's pool.
func (s *Store) Webhooks() webhook.Store { return webhooks{pool: s.pool} }

// run does fn in one tenant's transaction and names the operation in any error.
func (w webhooks) run(ctx context.Context, op, tenant string, fn func(*db.Queries) error) error {
	err := inTenant(ctx, w.pool, tenant, fn)
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	// An ID that cannot be stored names nothing.
	if errors.Is(err, pgx.ErrNoRows) || errors.As(err, &pgErr) && pgErr.Code == badText {
		err = webhook.ErrNotFound
	}
	return fmt.Errorf("store: %s: %w", op, err)
}

func (w webhooks) CreateEndpoint(ctx context.Context, e webhook.Endpoint, first webhook.Secret) (webhook.Endpoint, error) {
	var out webhook.Endpoint
	err := w.run(ctx, "create endpoint", e.Tenant, func(q *db.Queries) error {
		if err := q.LockClient(ctx, db.LockClientParams{TenantID: e.Tenant, ClientID: e.ClientID}); err != nil {
			return err
		}
		if err := checkClient(ctx, q, e.Tenant, e.ClientID); err != nil {
			return err
		}
		n, err := q.CountEndpoints(ctx, db.CountEndpointsParams{TenantID: e.Tenant, ClientID: e.ClientID})
		if err != nil {
			return err
		}
		if n >= webhook.MaxEndpointsPerClient {
			return webhook.ErrTooManyEndpoints
		}
		row, err := q.InsertEndpoint(ctx, db.InsertEndpointParams{
			TenantID: e.Tenant, ID: e.ID, ClientID: e.ClientID, Url: e.URL, EventTypes: orEmpty(e.EventTypes),
		})
		if err != nil {
			return err
		}
		if err := insertSecret(ctx, q, e.Tenant, e.ID, first); err != nil {
			return err
		}
		out, err = withSecrets(ctx, q, row)
		return err
	})
	if err != nil {
		return webhook.Endpoint{}, err
	}
	return out, nil
}

func (w webhooks) Endpoint(ctx context.Context, tenant, client, id string) (webhook.Endpoint, error) {
	var out webhook.Endpoint
	err := w.run(ctx, "get endpoint", tenant, func(q *db.Queries) error {
		var err error
		out, err = getEndpoint(ctx, q, tenant, client, id)
		return err
	})
	if err != nil {
		return webhook.Endpoint{}, err
	}
	return out, nil
}

func (w webhooks) Endpoints(ctx context.Context, tenant, client string, p webhook.Page) ([]webhook.Endpoint, error) {
	var out []webhook.Endpoint
	err := w.run(ctx, "list endpoints", tenant, func(q *db.Queries) error {
		rows, err := q.ListEndpoints(ctx, db.ListEndpointsParams{
			TenantID: tenant, ClientID: client,
			AfterAt: fromTime(p.After.CreatedAt), AfterID: p.After.ID, MaxRows: maxRows(p),
		})
		if err != nil {
			return err
		}
		out, err = toEndpoints(ctx, q, tenant, client, rows)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (w webhooks) DeleteEndpoint(ctx context.Context, tenant, client, id string) error {
	return w.run(ctx, "delete endpoint", tenant, func(q *db.Queries) error {
		if err := q.ShareWithPurge(ctx); err != nil {
			return err
		}
		n, err := q.DeleteEndpoint(ctx, db.DeleteEndpointParams{TenantID: tenant, ClientID: client, ID: id})
		if err == nil && n == 0 {
			err = webhook.ErrNotFound
		}
		return err
	})
}

func (w webhooks) SetEnabled(ctx context.Context, tenant, client, id string, enabled bool) (webhook.Endpoint, error) {
	if enabled {
		return w.enable(ctx, tenant, client, id)
	}
	var out webhook.Endpoint
	err := w.run(ctx, "disable endpoint", tenant, func(q *db.Queries) error {
		// The lock waits for publishes under way, so that their deliveries are
		// seen by the statements below.
		if _, err := q.LockEndpoint(ctx, db.LockEndpointParams{TenantID: tenant, ClientID: client, ID: id}); err != nil {
			return err
		}
		err := q.DisableEndpoint(ctx, db.DisableEndpointParams{
			TenantID: tenant, ClientID: client, ID: id, Reason: string(webhook.DisabledByOwner),
		})
		if err != nil {
			return err
		}
		if _, err := failPending(ctx, q, tenant, id, failBatch); err != nil {
			return err
		}
		out, err = getEndpoint(ctx, q, tenant, client, id)
		return err
	})
	if err != nil {
		return webhook.Endpoint{}, err
	}
	return out, nil
}

func (w webhooks) enable(ctx context.Context, tenant, client, id string) (webhook.Endpoint, error) {
	var out webhook.Endpoint
	err := untilEnabled(ctx, func() (done bool, failed int64, err error) {
		err = w.run(ctx, "enable endpoint", tenant, func(q *db.Queries) error {
			row, err := lockToEnable(ctx, q, tenant, client, id)
			if errors.Is(err, webhook.ErrNoClient) { // switched off by the operator or the company
				return webhook.ErrEndpointDisabled
			}
			if err != nil {
				return err
			}
			if webhook.DisabledReason(row.DisabledReason.String) == webhook.DisabledByCompany {
				return webhook.ErrEndpointDisabled // only the company can undo it (T-79)
			}
			if done, failed, err = enableStep(ctx, q, row); err != nil || !done {
				return err
			}
			out, err = getEndpoint(ctx, q, tenant, client, id)
			return err
		})
		return done, failed, err
	})
	if err != nil {
		return webhook.Endpoint{}, err
	}
	return out, nil
}

// lockToEnable locks an endpoint, and its client against being switched off. It
// returns ErrNoClient if the client is off.
func lockToEnable(ctx context.Context, q *db.Queries, tenant, client, id string) (db.WebhookEndpoint, error) {
	if err := q.ShareClient(ctx, db.ShareClientParams{TenantID: tenant, ClientID: client}); err != nil {
		return db.WebhookEndpoint{}, err
	}
	row, err := q.LockEndpoint(ctx, db.LockEndpointParams{TenantID: tenant, ClientID: client, ID: id})
	if err != nil {
		return db.WebhookEndpoint{}, err
	}
	return row, checkClient(ctx, q, tenant, client)
}

// enableStep fails a batch of what a disable left pending. It turns the endpoint
// on, and returns done, only when it finds nothing left. So no old delivery
// revives, however large the backlog. Call it again in a new transaction until done.
func enableStep(ctx context.Context, q *db.Queries, row db.WebhookEndpoint) (done bool, failed int64, err error) {
	if row.DisabledReason.Valid {
		if failed, err = failPending(ctx, q, row.TenantID, row.ID, failBatch); err != nil {
			return false, 0, err
		}
		left, err := q.HasPending(ctx, db.HasPendingParams{TenantID: row.TenantID, EndpointID: row.ID})
		if err != nil || left {
			return false, failed, err // commit this batch and come back
		}
	}
	err = q.EnableEndpoint(ctx, db.EnableEndpointParams{TenantID: row.TenantID, ClientID: row.ClientID, ID: row.ID})
	return err == nil, failed, err
}

// untilEnabled repeats step, one transaction each, until it is done.
func untilEnabled(ctx context.Context, step func() (done bool, failed int64, err error)) error {
	for {
		done, failed, err := step()
		switch {
		case ctx.Err() != nil && (err != nil || !done):
			return fmt.Errorf("store: enable endpoint: %w", ctx.Err())
		case err != nil:
			return err
		case done:
			return nil
		}
		if failed == 0 { // what is left is locked by someone else
			select {
			case <-ctx.Done():
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
}

func (w webhooks) AddSecret(ctx context.Context, tenant, client, id string, s webhook.Secret, oldExpires time.Time) (webhook.Endpoint, error) {
	var out webhook.Endpoint
	err := w.run(ctx, "add secret", tenant, func(q *db.Queries) error {
		// The lock makes rotations take turns, so that the cap holds.
		row, err := q.LockEndpoint(ctx, db.LockEndpointParams{TenantID: tenant, ClientID: client, ID: id})
		if err != nil {
			return err
		}
		// Judged by this process's clock, the one that computed oldExpires: a
		// database clock that runs behind must not turn "now" into "later".
		if !oldExpires.After(time.Now()) {
			if err := q.EndOldSecrets(ctx, db.EndOldSecretsParams{TenantID: tenant, EndpointID: id}); err != nil {
				return err
			}
		} else {
			current, err := withSecrets(ctx, q, row)
			if err != nil {
				return err
			}
			if len(current.Secrets) >= webhook.MaxActiveSecrets {
				return webhook.ErrTooManySecrets
			}
			err = q.ExpireNewestSecret(ctx, db.ExpireNewestSecretParams{
				TenantID: tenant, EndpointID: id, ExpiresAt: fromTime(oldExpires),
			})
			if err != nil {
				return err
			}
		}
		if err := insertSecret(ctx, q, tenant, id, s); err != nil {
			return err
		}
		out, err = withSecrets(ctx, q, row)
		return err
	})
	if err != nil {
		return webhook.Endpoint{}, err
	}
	return out, nil
}

func (w webhooks) Publish(ctx context.Context, e webhook.Event) (webhook.Event, int, bool, error) {
	var (
		stored     webhook.Event
		deliveries int
		repeated   bool
	)
	err := w.run(ctx, "publish", e.Tenant, func(q *db.Queries) error {
		err := q.ShareClient(ctx, db.ShareClientParams{TenantID: e.Tenant, ClientID: e.ClientID})
		if err == nil {
			err = checkClient(ctx, q, e.Tenant, e.ClientID)
		}
		if hasCode(err, badText) {
			return webhook.ErrNoClient
		}
		if err != nil {
			return err
		}
		row, err := q.InsertEvent(ctx, db.InsertEventParams{
			TenantID: e.Tenant, ID: e.ID, ClientID: e.ClientID, PublisherID: e.PublisherID,
			Type: e.Type, Body: e.Body, IdempotencyKey: e.IdempotencyKey,
			RequestHash: e.RequestHash[:], CreatedAt: fromTime(e.CreatedAt),
		})
		if errors.Is(err, pgx.ErrNoRows) { // the key is taken
			row, err = q.GetEventByKey(ctx, db.GetEventByKeyParams{
				TenantID: e.Tenant, PublisherID: e.PublisherID, IdempotencyKey: e.IdempotencyKey,
			})
			if err != nil {
				return fmt.Errorf("read the first event: %w", err)
			}
			if row.ClientID != e.ClientID || !slices.Equal(row.RequestHash, e.RequestHash[:]) {
				return webhook.ErrIdempotencyReused
			}
			n, err := q.CountEventDeliveries(ctx, db.CountEventDeliveriesParams{TenantID: e.Tenant, ClientID: e.ClientID, EventID: row.ID})
			if err != nil {
				return err
			}
			stored, deliveries, repeated = toEvent(row), int(n), true
			return nil
		}
		if err != nil {
			return err
		}
		endpoints, err := q.LockSubscribedEndpoints(ctx, db.LockSubscribedEndpointsParams{TenantID: e.Tenant, ClientID: e.ClientID, Type: e.Type})
		if err != nil {
			return err
		}
		for _, endpoint := range endpoints {
			err := q.InsertDelivery(ctx, db.InsertDeliveryParams{
				TenantID: e.Tenant, ID: newDeliveryID(), ClientID: e.ClientID, EventID: row.ID, EndpointID: endpoint,
			})
			if err != nil {
				return err
			}
		}
		stored, deliveries = toEvent(row), len(endpoints)
		return nil
	})
	if err != nil {
		return webhook.Event{}, 0, false, err
	}
	return stored, deliveries, repeated, nil
}

func (w webhooks) Delivery(ctx context.Context, tenant, client, id string) (webhook.Delivery, []webhook.Attempt, error) {
	var (
		out      webhook.Delivery
		attempts []webhook.Attempt
	)
	err := w.run(ctx, "get delivery", tenant, func(q *db.Queries) error {
		var err error
		out, attempts, err = getDelivery(ctx, q, tenant, client, id)
		return err
	})
	if err != nil {
		return webhook.Delivery{}, nil, err
	}
	return out, attempts, nil
}

func getDelivery(ctx context.Context, q *db.Queries, tenant, client, id string) (webhook.Delivery, []webhook.Attempt, error) {
	row, err := q.GetDelivery(ctx, db.GetDeliveryParams{TenantID: tenant, ClientID: client, ID: id})
	if err != nil {
		return webhook.Delivery{}, nil, err
	}
	rows, err := q.ListAttempts(ctx, db.ListAttemptsParams{TenantID: tenant, ClientID: client, DeliveryID: id})
	if err != nil {
		return webhook.Delivery{}, nil, err
	}
	var attempts []webhook.Attempt
	for _, a := range rows {
		attempts = append(attempts, webhook.Attempt{
			Number: int(a.Number), Replay: a.Replay, StartedAt: toTime(a.StartedAt),
			Finished: a.DurationMs.Valid, Duration: time.Duration(a.DurationMs.Int32) * time.Millisecond,
			StatusCode: int(a.StatusCode.Int32), Outcome: webhook.Outcome(a.Error.String),
		})
	}
	return toDelivery(row.WebhookDelivery, row.EventType), attempts, nil
}

func (w webhooks) Deliveries(ctx context.Context, tenant, client string, f webhook.DeliveryFilter, p webhook.Page) ([]webhook.Delivery, error) {
	var out []webhook.Delivery
	err := w.run(ctx, "list deliveries", tenant, func(q *db.Queries) error {
		rows, err := q.ListDeliveries(ctx, db.ListDeliveriesParams{
			TenantID: tenant, ClientID: client,
			EndpointID: f.EndpointID, EventID: f.EventID, State: string(f.State),
			AfterAt: fromTime(p.After.CreatedAt), AfterID: p.After.ID, MaxRows: maxRows(p),
		})
		for _, r := range rows {
			out = append(out, toDelivery(r.WebhookDelivery, r.EventType))
		}
		return err
	})
	// A filter that cannot be stored matches nothing.
	if errors.Is(err, webhook.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (w webhooks) Replay(ctx context.Context, tenant, client, id string) (webhook.Delivery, error) {
	var out webhook.Delivery
	err := w.run(ctx, "replay", tenant, func(q *db.Queries) error {
		var err error
		out, err = replay(ctx, q, tenant, client, id)
		return err
	})
	if err != nil {
		return webhook.Delivery{}, err
	}
	return out, nil
}

func replay(ctx context.Context, q *db.Queries, tenant, client, id string) (webhook.Delivery, error) {
	key := db.GetDeliveryParams{TenantID: tenant, ClientID: client, ID: id}
	row, err := q.GetDelivery(ctx, key)
	if err != nil {
		return webhook.Delivery{}, err
	}
	// Endpoint first, then delivery: the lock order.
	disabled, err := q.ShareEndpoint(ctx, db.ShareEndpointParams{TenantID: tenant, ClientID: client, ID: row.WebhookDelivery.EndpointID})
	if err != nil {
		return webhook.Delivery{}, err
	}
	d, err := q.LockDelivery(ctx, db.LockDeliveryParams(key))
	if err != nil {
		return webhook.Delivery{}, err
	}
	switch {
	case webhook.State(d.State) == webhook.Pending:
		return webhook.Delivery{}, webhook.ErrStillPending
	case disabled.Valid:
		return webhook.Delivery{}, webhook.ErrEndpointDisabled
	case d.Running: // failed by a disable, but its request has not ended yet
		return webhook.Delivery{}, webhook.ErrStillPending
	}
	if err := q.ReplayDelivery(ctx, db.ReplayDeliveryParams(key)); err != nil {
		return webhook.Delivery{}, err
	}
	row, err = q.GetDelivery(ctx, key)
	return toDelivery(row.WebhookDelivery, row.EventType), err
}

// checkClient returns ErrNoClient for a client that is unknown or switched off.
func checkClient(ctx context.Context, q *db.Queries, tenant, client string) error {
	active, err := q.ClientActive(ctx, db.ClientActiveParams{TenantID: tenant, ID: client})
	if err == nil && !active {
		err = webhook.ErrNoClient
	}
	return err
}

// failPending fails up to limit pending deliveries of an endpoint.
func failPending(ctx context.Context, q *db.Queries, tenant, endpoint string, limit int32) (int64, error) {
	n, err := q.FailPendingBatch(ctx, db.FailPendingBatchParams{TenantID: tenant, EndpointID: endpoint, Batch: limit})
	if err != nil {
		return 0, fmt.Errorf("fail pending deliveries: %w", err)
	}
	return n, nil
}

func getEndpoint(ctx context.Context, q *db.Queries, tenant, client, id string) (webhook.Endpoint, error) {
	row, err := q.GetEndpoint(ctx, db.GetEndpointParams{TenantID: tenant, ClientID: client, ID: id})
	if err != nil {
		return webhook.Endpoint{}, err
	}
	return withSecrets(ctx, q, row)
}

func withSecrets(ctx context.Context, q *db.Queries, row db.WebhookEndpoint) (webhook.Endpoint, error) {
	out, err := toEndpoints(ctx, q, row.TenantID, row.ClientID, []db.WebhookEndpoint{row})
	if err != nil {
		return webhook.Endpoint{}, err
	}
	return out[0], nil
}

// toEndpoints adds each endpoint's active secrets, without the sealed values.
func toEndpoints(ctx context.Context, q *db.Queries, tenant, client string, rows []db.WebhookEndpoint) ([]webhook.Endpoint, error) {
	ids := make([]string, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	secrets, err := q.ListActiveSecrets(ctx, db.ListActiveSecretsParams{TenantID: tenant, ClientID: client, EndpointIds: ids})
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}
	byEndpoint := map[string][]webhook.Secret{}
	for _, s := range secrets {
		byEndpoint[s.EndpointID] = append(byEndpoint[s.EndpointID],
			webhook.Secret{ID: s.ID, CreatedAt: toTime(s.CreatedAt), ExpiresAt: toTime(s.ExpiresAt)})
	}
	var out []webhook.Endpoint
	for _, r := range rows {
		e := toEndpoint(r)
		e.Secrets = byEndpoint[r.ID]
		out = append(out, e)
	}
	return out, nil
}

func toEndpoint(r db.WebhookEndpoint) webhook.Endpoint {
	return webhook.Endpoint{
		Tenant: r.TenantID, ID: r.ID, ClientID: r.ClientID, URL: r.Url,
		EventTypes: nilIfEmpty(r.EventTypes), Disabled: webhook.DisabledReason(r.DisabledReason.String),
		FailingSince: toTime(r.FailingSince), CreatedAt: toTime(r.CreatedAt),
	}
}

func insertSecret(ctx context.Context, q *db.Queries, tenant, endpoint string, s webhook.Secret) error {
	err := q.InsertSecret(ctx, db.InsertSecretParams{TenantID: tenant, EndpointID: endpoint, ID: s.ID, Sealed: s.Sealed})
	if err != nil {
		return fmt.Errorf("insert secret: %w", err)
	}
	return nil
}

func toEvent(r db.WebhookEvent) webhook.Event {
	e := webhook.Event{
		Tenant: r.TenantID, ID: r.ID, ClientID: r.ClientID, PublisherID: r.PublisherID,
		Type: r.Type, Body: r.Body, IdempotencyKey: r.IdempotencyKey, CreatedAt: toTime(r.CreatedAt),
	}
	copy(e.RequestHash[:], r.RequestHash)
	return e
}

func toDelivery(d db.WebhookDelivery, eventType string) webhook.Delivery {
	return webhook.Delivery{
		Tenant: d.TenantID, ID: d.ID, ClientID: d.ClientID, EventID: d.EventID, EventType: eventType,
		EndpointID: d.EndpointID, State: webhook.State(d.State), Attempts: int(d.Attempts),
		NextAttemptAt: toTime(d.NextAttemptAt), CreatedAt: toTime(d.CreatedAt),
	}
}

// newDeliveryID returns "dlv_" and 26 lower-case base32 characters, the shape
// the table requires.
func newDeliveryID() string { return "dlv_" + strings.ToLower(rand.Text()) }

// maxRows keeps a page limit inside what LIMIT accepts.
func maxRows(p webhook.Page) int32 { return clampInt32(p.Limit) }

func clampInt32(n int) int32 { return int32(max(0, min(n, 1<<30))) } //nolint:gosec // clamped

func text(s string) pgtype.Text { return pgtype.Text{String: s, Valid: s != ""} }
