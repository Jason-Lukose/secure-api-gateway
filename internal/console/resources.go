package console

import (
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apikey"
	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

const maxScopes = 100

type list[V any] struct {
	Items []V `json:"items"`
}

type page[V any] struct {
	Items []V     `json:"items"`
	Next  *string `json:"next_cursor"`
}

func views[T, V any](in []T, view func(T) V) []V {
	out := make([]V, 0, len(in)) // never null on the wire
	for _, v := range in {
		out = append(out, view(v))
	}
	return out
}

func items[T, V any](in []T, view func(T) V) list[V] { return list[V]{views(in, view)} }

// paged cuts off the extra item that shows there is another page.
func paged[T, V any](in []T, limit int, view func(T) V, cursor func(T) string) page[V] {
	var next *string
	if len(in) > limit {
		in = in[:limit]
		c := cursor(in[limit-1])
		next = &c
	}
	return page[V]{views(in, view), next}
}

func same[T any](v T) T { return v }

type meView struct {
	Email  string `json:"email"`
	Role   Role   `json:"role"`
	Tenant string `json:"tenant"`
}

func (s *app) me(_ context.Context, c call) (any, error) {
	return meView{c.who.Email, c.who.Role, c.who.Tenant}, nil
}

type userView struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Role      Role      `json:"role"`
	SignedIn  bool      `json:"signed_in"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *app) listUsers(ctx context.Context, c call) (any, error) {
	l, err := s.store.Users(ctx, c.who.Tenant)
	return items(l, func(u User) userView { return userView{u.ID, u.Email, u.Role, u.SignedIn, u.CreatedAt.UTC()} }), err
}

func (s *app) listHosts(ctx context.Context, c call) (any, error) {
	l, err := s.store.Hosts(ctx, c.who.Tenant)
	return items(l, same[string]), err
}

type clientView struct {
	ID         string     `json:"id"`
	CreatedAt  time.Time  `json:"created_at"`
	DisabledAt *time.Time `json:"disabled_at"`
}

func (s *app) listClients(ctx context.Context, c call) (any, error) {
	l, err := s.store.Clients(ctx, c.who.Tenant)
	return items(l, func(v Client) clientView { return clientView{v.ID, v.CreatedAt.UTC(), optional(v.DisabledAt)} }), err
}

func (s *app) createClient(ctx context.Context, c call) (any, error) {
	var in struct {
		ID string `json:"id"`
	}
	if err := decode(c.body, &in); err != nil {
		return nil, err
	}
	if !validID(in.ID) {
		return nil, invalid(`id must be 1 to 128 of a-z, 0-9, "-" and "_", and start with a letter or digit.`)
	}
	// The store does not return its time, which can differ by milliseconds.
	return clientView{ID: in.ID, CreatedAt: now()}, s.store.CreateClient(ctx, c.change(), in.ID)
}

func (s *app) setClient(enabled bool) func(context.Context, call) (any, error) {
	return func(ctx context.Context, c call) (any, error) {
		return nil, s.store.SetClientEnabled(ctx, c.change(), c.id, enabled)
	}
}

type keyView struct {
	ID        string     `json:"id"`
	ClientID  string     `json:"client_id"`
	Scopes    []string   `json:"scopes"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at"`
}

func viewKey(k identity.KeyRecord) keyView {
	return keyView{k.ID, k.ClientID, append([]string{}, k.Scopes...), k.CreatedAt.UTC(), optional(k.ExpiresAt), optional(k.RevokedAt)}
}

func (s *app) listKeys(ctx context.Context, c call) (any, error) {
	l, err := s.store.Keys(ctx, c.who.Tenant)
	return items(l, viewKey), err
}

// newKeyView is only for the response to createKey (S-10).
type newKeyView struct {
	keyView
	Key string `json:"key"`
}

func (s *app) createKey(ctx context.Context, c call) (any, error) {
	var in struct {
		ClientID  string         `json:"client_id"`
		Scopes    []string       `json:"scopes"`
		ExpiresAt jsontext.Value `json:"expires_at"`
	}
	if err := decode(c.body, &in, "expires_at"); err != nil {
		return nil, err
	}
	expires, err := parseExpiry(in.ExpiresAt)
	if err != nil {
		return nil, err
	}
	if !validID(in.ClientID) {
		return nil, invalid("client_id must be the ID of a client.")
	}
	if len(in.Scopes) == 0 || len(in.Scopes) > maxScopes {
		return nil, invalid("scopes must list 1 to 100 scopes.")
	}
	for i, scope := range in.Scopes {
		if !config.ValidScope(scope) {
			return nil, invalid(fmt.Sprintf("scopes: %.64q is not a valid scope.", scope))
		}
		if slices.Contains(in.Scopes[:i], scope) {
			return nil, invalid(fmt.Sprintf("scopes: %.64q is listed twice.", scope))
		}
	}
	key, err := apikey.Generate()
	if err != nil {
		return nil, err
	}
	record := identity.KeyRecord{
		ID: key.ID, Tenant: c.who.Tenant, ClientID: in.ClientID, Hash: key.Hash, Scopes: in.Scopes,
		ExpiresAt: expires, CreatedAt: now(),
	}
	err = s.store.CreateKey(ctx, c.change(), record)
	if errors.Is(err, ErrNotFound) {
		return nil, &problem{errNotFound.status, errNotFound.code, "client_id: there is no such client."}
	}
	return newKeyView{viewKey(record), key.Plaintext}, err
}

// parseExpiry tells "never" (null) from a forgotten field, which is an error.
func parseExpiry(v jsontext.Value) (time.Time, error) {
	if v.Kind() == 'n' {
		return time.Time{}, nil
	}
	var text string
	if len(v) == 0 || v.Kind() != '"' || jsonv2.Unmarshal(v, &text) != nil {
		return time.Time{}, invalid("expires_at is required: a time such as 2030-01-31T12:00:00Z, or null for never.")
	}
	at, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return time.Time{}, invalid("expires_at must be a time such as 2030-01-31T12:00:00Z.")
	}
	if !at.After(time.Now()) {
		return time.Time{}, invalid("expires_at must be in the future.")
	}
	return at.UTC().Truncate(time.Microsecond), nil
}

func (s *app) revokeKey(ctx context.Context, c call) (any, error) {
	return nil, s.store.RevokeKey(ctx, c.change(), c.id)
}

type endpointView struct {
	ID             string     `json:"id"`
	ClientID       string     `json:"client_id"`
	URL            string     `json:"url"`
	EventTypes     []string   `json:"event_types"`
	Enabled        bool       `json:"enabled"`
	DisabledReason *string    `json:"disabled_reason"`
	FailingSince   *time.Time `json:"failing_since"`
	CreatedAt      time.Time  `json:"created_at"`
}

func viewEndpoint(e webhook.Endpoint) endpointView {
	v := endpointView{
		ID: e.ID, ClientID: e.ClientID, URL: e.URL, EventTypes: append([]string{}, e.EventTypes...),
		Enabled: e.Disabled == "", FailingSince: optional(e.FailingSince), CreatedAt: e.CreatedAt.UTC(),
	}
	if reason := string(e.Disabled); reason != "" {
		v.DisabledReason = &reason
	}
	return v
}

func (s *app) listEndpoints(ctx context.Context, c call) (any, error) {
	p, err := parsePage(c.query)
	if err != nil {
		return nil, err
	}
	l, err := s.store.Endpoints(ctx, c.who.Tenant, p)
	return paged(l, p.Limit-1, viewEndpoint, func(e webhook.Endpoint) string { return makeCursor(e.CreatedAt, e.ID) }), err
}

func (s *app) setEndpoint(enabled bool) func(context.Context, call) (any, error) {
	return func(ctx context.Context, c call) (any, error) {
		e, err := s.store.SetEndpointEnabled(ctx, c.change(), c.id, enabled)
		return viewEndpoint(e), err
	}
}

func (s *app) deleteEndpoint(ctx context.Context, c call) (any, error) {
	return nil, s.store.DeleteEndpoint(ctx, c.change(), c.id)
}

type deliveryView struct {
	ID            string        `json:"id"`
	ClientID      string        `json:"client_id"`
	EventID       string        `json:"event_id"`
	EventType     string        `json:"event_type"`
	EndpointID    string        `json:"endpoint_id"`
	State         webhook.State `json:"state"`
	Attempts      int           `json:"attempts"`
	NextAttemptAt *time.Time    `json:"next_attempt_at"`
	CreatedAt     time.Time     `json:"created_at"`
}

func viewDelivery(d webhook.Delivery) deliveryView {
	return deliveryView{d.ID, d.ClientID, d.EventID, d.EventType, d.EndpointID, d.State, d.Attempts, optional(d.NextAttemptAt), d.CreatedAt.UTC()}
}

type attemptView struct {
	Number     int       `json:"number"`
	Replay     bool      `json:"replay"`
	StartedAt  time.Time `json:"started_at"`
	DurationMS *int64    `json:"duration_ms"`
	StatusCode *int      `json:"status_code"`
	Result     string    `json:"result"`
}

// viewAttempt uses the same words as the partners' webhook API.
func viewAttempt(t webhook.Attempt) attemptView {
	v := attemptView{Number: t.Number, Replay: t.Replay, StartedAt: t.StartedAt.UTC(), Result: "unknown"}
	if !t.Finished {
		return v
	}
	ms := t.Duration.Milliseconds()
	v.DurationMS = &ms
	if t.StatusCode != 0 {
		v.StatusCode = &t.StatusCode
	}
	v.Result = string(t.Outcome)
	if t.Outcome == "" {
		v.Result = "success"
	}
	return v
}

func (s *app) listDeliveries(ctx context.Context, c call) (any, error) {
	p, err := parsePage(c.query)
	if err != nil {
		return nil, err
	}
	f := webhook.DeliveryFilter{EndpointID: c.query.Get("endpoint_id"), State: webhook.State(c.query.Get("state"))}
	if f.EndpointID != "" && !validID(f.EndpointID) {
		return nil, invalid("endpoint_id must be an ID.")
	}
	if !slices.Contains([]webhook.State{"", webhook.Pending, webhook.Succeeded, webhook.Failed}, f.State) {
		return nil, invalid("state must be pending, succeeded, or failed.")
	}
	l, err := s.store.Deliveries(ctx, c.who.Tenant, f, p)
	return paged(l, p.Limit-1, viewDelivery, func(d webhook.Delivery) string { return makeCursor(d.CreatedAt, d.ID) }), err
}

func (s *app) getDelivery(ctx context.Context, c call) (any, error) {
	d, attempts, err := s.store.Delivery(ctx, c.who.Tenant, c.id)
	return struct {
		deliveryView
		Log []attemptView `json:"attempt_log"`
	}{viewDelivery(d), views(attempts, viewAttempt)}, err
}

func (s *app) replay(ctx context.Context, c call) (any, error) {
	d, err := s.store.Replay(ctx, c.change(), c.id)
	return viewDelivery(d), err
}

type auditView struct {
	ID        string         `json:"id"`
	At        time.Time      `json:"at"`
	Actor     string         `json:"actor"`
	Action    string         `json:"action"`
	Target    string         `json:"target"`
	Details   map[string]any `json:"details"`
	RequestID *string        `json:"request_id"`
}

func viewAudit(e AuditEntry) auditView {
	v := auditView{ID: strconv.FormatInt(e.ID, 10), At: e.At.UTC(), Actor: e.Actor, Action: e.Action, Target: e.Target, Details: e.Details}
	if v.Details == nil {
		v.Details = map[string]any{}
	}
	if e.RequestID != "" {
		v.RequestID = &e.RequestID
	}
	return v
}

func (s *app) listAudit(ctx context.Context, c call) (any, error) {
	limit, err := parseLimit(c.query)
	if err != nil {
		return nil, err
	}
	var before int64
	if v := c.query.Get("cursor"); v != "" {
		if before, err = strconv.ParseInt(v, 10, 64); err != nil || before < 1 {
			return nil, errCursor
		}
	}
	l, err := s.store.Audit(ctx, c.who.Tenant, before, limit+1)
	return paged(l, limit, viewAudit, func(e AuditEntry) string { return strconv.FormatInt(e.ID, 10) }), err
}

type chart[V any] struct {
	StepSeconds int64 `json:"step_seconds"`
	Points      []V   `json:"points"`
}

type trafficView struct {
	At       time.Time `json:"at"`
	Requests int64     `json:"requests"`
	Errors   int64     `json:"errors"`
	Refused  int64     `json:"refused"`
	Limited  int64     `json:"limited"`
	P50      *float64  `json:"p50_ms"`
	P95      *float64  `json:"p95_ms"`
}

func viewTraffic(p TrafficPoint) trafficView {
	v := trafficView{At: p.At.UTC(), Requests: p.Requests, Errors: p.Errors, Refused: p.Refused, Limited: p.Limited}
	if p.Requests > 0 {
		v.P50, v.P95 = &p.P50, &p.P95
	}
	return v
}

func (s *app) traffic(ctx context.Context, c call) (any, error) {
	r, err := parseRange(c.query, time.Now())
	if err != nil {
		return nil, err
	}
	route := c.query.Get("route")
	if route != "" && route != "_gateway" && !validID(route) { // _gateway: the webhook API
		return nil, invalid("route must be the ID of a route.")
	}
	l, err := s.store.Traffic(ctx, c.who.Tenant, route, r)
	return chart[trafficView]{int64(r.Step.Seconds()), views(l, viewTraffic)}, err
}

type webhookStatView struct {
	At        time.Time `json:"at"`
	Succeeded int64     `json:"succeeded"`
	Failed    int64     `json:"failed"`
}

func (s *app) webhookStats(ctx context.Context, c call) (any, error) {
	r, err := parseRange(c.query, time.Now())
	if err != nil {
		return nil, err
	}
	l, err := s.store.WebhookStats(ctx, c.who.Tenant, r)
	return chart[webhookStatView]{int64(r.Step.Seconds()), views(l, func(p WebhookPoint) webhookStatView {
		return webhookStatView{p.At.UTC(), p.Succeeded, p.Failed}
	})}, err
}

// now has Postgres's precision, so a stored time reads back the same.
func now() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }
