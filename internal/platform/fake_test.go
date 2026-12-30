package platform

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

// fakeStore keeps rows in memory and, like the real one, shows a client only its
// own. err, when set, is what every method returns.
type fakeStore struct {
	mu         sync.Mutex
	err        error
	endpoints  []webhook.Endpoint
	sealed     map[string][]webhook.Secret // by endpoint ID, newest first
	events     []webhook.Event
	deliveries []webhook.Delivery
	attempts   map[string][]webhook.Attempt // by delivery ID
	fanout     int                          // deliveries reported by Publish

	filter     webhook.DeliveryFilter
	oldExpires time.Time
	deadline   time.Duration // time left on the last call's context
}

func newFakeStore() *fakeStore {
	return &fakeStore{sealed: map[string][]webhook.Secret{}, attempts: map[string][]webhook.Attempt{}}
}

func (f *fakeStore) lock(ctx context.Context) func() {
	f.mu.Lock()
	f.deadline = 0
	if d, ok := ctx.Deadline(); ok {
		f.deadline = time.Until(d)
	}
	return f.mu.Unlock
}

func (f *fakeStore) find(tenant, client, id string) int {
	return slices.IndexFunc(f.endpoints, func(e webhook.Endpoint) bool {
		return e.Tenant == tenant && e.ClientID == client && e.ID == id
	})
}

func (f *fakeStore) view(e webhook.Endpoint) webhook.Endpoint {
	e.Secrets = nil
	for _, s := range f.sealed[e.ID] {
		s.Sealed = nil
		e.Secrets = append(e.Secrets, s)
	}
	return e
}

func (f *fakeStore) CreateEndpoint(ctx context.Context, e webhook.Endpoint, first webhook.Secret) (webhook.Endpoint, error) {
	defer f.lock(ctx)()
	if f.err != nil {
		return webhook.Endpoint{}, f.err
	}
	f.endpoints = append(f.endpoints, e)
	f.sealed[e.ID] = []webhook.Secret{first}
	return f.view(e), nil
}

func (f *fakeStore) Endpoint(ctx context.Context, tenant, client, id string) (webhook.Endpoint, error) {
	defer f.lock(ctx)()
	i := f.find(tenant, client, id)
	if f.err != nil || i < 0 {
		return webhook.Endpoint{}, cmp.Or(f.err, webhook.ErrNotFound)
	}
	return f.view(f.endpoints[i]), nil
}

func newestFirst[T any](all []T, p webhook.Page, pos func(T) webhook.Position) []T {
	order := func(a, b webhook.Position) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.ID, a.ID))
	}
	slices.SortFunc(all, func(a, b T) int { return order(pos(a), pos(b)) })
	if p.After.ID != "" {
		all = slices.DeleteFunc(all, func(v T) bool { return order(pos(v), p.After) <= 0 })
	}
	return all[:min(len(all), p.Limit)]
}

func (f *fakeStore) Endpoints(ctx context.Context, tenant, client string, p webhook.Page) ([]webhook.Endpoint, error) {
	defer f.lock(ctx)()
	var out []webhook.Endpoint
	for _, e := range f.endpoints {
		if e.Tenant == tenant && e.ClientID == client {
			out = append(out, f.view(e))
		}
	}
	return newestFirst(out, p, func(e webhook.Endpoint) webhook.Position {
		return webhook.Position{CreatedAt: e.CreatedAt, ID: e.ID}
	}), f.err
}

func (f *fakeStore) DeleteEndpoint(ctx context.Context, tenant, client, id string) error {
	defer f.lock(ctx)()
	i := f.find(tenant, client, id)
	if f.err != nil || i < 0 {
		return cmp.Or(f.err, webhook.ErrNotFound)
	}
	f.endpoints = slices.Delete(f.endpoints, i, i+1)
	return nil
}

func (f *fakeStore) SetEnabled(ctx context.Context, tenant, client, id string, enabled bool) (webhook.Endpoint, error) {
	defer f.lock(ctx)()
	i := f.find(tenant, client, id)
	if f.err != nil || i < 0 {
		return webhook.Endpoint{}, cmp.Or(f.err, webhook.ErrNotFound)
	}
	f.endpoints[i].Disabled = webhook.DisabledByOwner
	if enabled {
		f.endpoints[i].Disabled = ""
	}
	return f.view(f.endpoints[i]), nil
}

func (f *fakeStore) AddSecret(ctx context.Context, tenant, client, id string, s webhook.Secret, oldExpires time.Time) (webhook.Endpoint, error) {
	defer f.lock(ctx)()
	i := f.find(tenant, client, id)
	if f.err != nil || i < 0 {
		return webhook.Endpoint{}, cmp.Or(f.err, webhook.ErrNotFound)
	}
	f.oldExpires = oldExpires
	f.sealed[id][0].ExpiresAt = oldExpires
	f.sealed[id] = append([]webhook.Secret{s}, f.sealed[id]...)
	return f.view(f.endpoints[i]), nil
}

func (f *fakeStore) Publish(ctx context.Context, e webhook.Event) (webhook.Event, int, bool, error) {
	defer f.lock(ctx)()
	if f.err != nil {
		return webhook.Event{}, 0, false, f.err
	}
	for _, old := range f.events {
		if old.Tenant == e.Tenant && old.PublisherID == e.PublisherID && old.IdempotencyKey == e.IdempotencyKey {
			if old.ClientID != e.ClientID || old.RequestHash != e.RequestHash {
				return webhook.Event{}, 0, false, webhook.ErrIdempotencyReused
			}
			return old, f.fanout, true, nil
		}
	}
	f.events = append(f.events, e)
	return e, f.fanout, false, nil
}

func (f *fakeStore) delivery(tenant, client, id string) int {
	return slices.IndexFunc(f.deliveries, func(d webhook.Delivery) bool {
		return d.Tenant == tenant && d.ClientID == client && d.ID == id
	})
}

func (f *fakeStore) Delivery(ctx context.Context, tenant, client, id string) (webhook.Delivery, []webhook.Attempt, error) {
	defer f.lock(ctx)()
	i := f.delivery(tenant, client, id)
	if f.err != nil || i < 0 {
		return webhook.Delivery{}, nil, cmp.Or(f.err, webhook.ErrNotFound)
	}
	return f.deliveries[i], f.attempts[id], nil
}

func (f *fakeStore) Deliveries(ctx context.Context, tenant, client string, filter webhook.DeliveryFilter, p webhook.Page) ([]webhook.Delivery, error) {
	defer f.lock(ctx)()
	f.filter = filter
	var out []webhook.Delivery
	for _, d := range f.deliveries {
		if d.Tenant == tenant && d.ClientID == client {
			out = append(out, d)
		}
	}
	return newestFirst(out, p, func(d webhook.Delivery) webhook.Position {
		return webhook.Position{CreatedAt: d.CreatedAt, ID: d.ID}
	}), f.err
}

func (f *fakeStore) Replay(ctx context.Context, tenant, client, id string) (webhook.Delivery, error) {
	defer f.lock(ctx)()
	i := f.delivery(tenant, client, id)
	if f.err != nil || i < 0 {
		return webhook.Delivery{}, cmp.Or(f.err, webhook.ErrNotFound)
	}
	f.deliveries[i].State, f.deliveries[i].NextAttemptAt = webhook.Pending, f.deliveries[i].CreatedAt
	return f.deliveries[i], nil
}
