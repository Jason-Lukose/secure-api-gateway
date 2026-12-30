package platform

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

const (
	maxURL        = 2048
	maxEventTypes = 50
	defaultExpiry = 24 * 60 * 60     // seconds an old secret keeps working
	maxExpiry     = 7 * 24 * 60 * 60 // the longest a client may ask for
)

type endpointView struct {
	ID             string       `json:"id"`
	URL            string       `json:"url"`
	EventTypes     []string     `json:"event_types"`
	Enabled        bool         `json:"enabled"`
	DisabledReason *string      `json:"disabled_reason"`
	FailingSince   *time.Time   `json:"failing_since"`
	CreatedAt      time.Time    `json:"created_at"`
	Secrets        []secretView `json:"secrets"`
}

type secretView struct {
	ID        string     `json:"id"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// withSecret is only for the responses to create and rotate (S-10).
type withSecret struct {
	endpointView
	Secret string `json:"secret"`
}

// optional turns the zero time into null.
func optional(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

func viewEndpoint(e webhook.Endpoint) endpointView {
	v := endpointView{
		ID: e.ID, URL: e.URL, EventTypes: append([]string{}, e.EventTypes...), Enabled: e.Disabled == "",
		FailingSince: optional(e.FailingSince), CreatedAt: e.CreatedAt.UTC(), Secrets: []secretView{},
	}
	if reason := string(e.Disabled); reason != "" {
		v.DisabledReason = &reason
	}
	for _, s := range e.Secrets {
		v.Secrets = append(v.Secrets, secretView{ID: s.ID, CreatedAt: s.CreatedAt.UTC(), ExpiresAt: optional(s.ExpiresAt)})
	}
	return v
}

// newSecret makes a secret and seals it for this endpoint.
func (a *api) newSecret(tenant, endpointID string) (string, webhook.Secret, error) {
	plaintext, err := webhook.NewSecret()
	if err != nil {
		return "", webhook.Secret{}, err
	}
	s := webhook.Secret{ID: webhook.NewID("ws"), CreatedAt: time.Now().UTC().Truncate(time.Microsecond)}
	s.Sealed, err = a.sealer.Seal(tenant, endpointID, s.ID, plaintext)
	return plaintext, s, err
}

func (a *api) createEndpoint(w http.ResponseWriter, r *http.Request, c identity.Client) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	fields, ok := object(w, r, body, "url", "event_types")
	if !ok {
		return
	}
	url, ok := text(fields["url"])
	// CheckURL's error is not passed on: it could quote a password from the URL.
	if !ok || len(url) > maxURL || webhook.CheckURL(url, a.allowHTTP) != nil {
		invalid(w, "url must be an https URL on port 443 or 8443, without a user name or fragment, up to 2048 characters.")
		return
	}
	types, ok := eventTypes(fields["event_types"])
	if !ok {
		invalid(w, "event_types must be a list of up to 50 different event types, such as order.shipped.")
		return
	}

	id := webhook.NewID("we")
	plaintext, secret, err := a.newSecret(c.Tenant, id)
	if err != nil {
		a.internal(w, r, c, err)
		return
	}
	ctx, cancel := storeContext(r)
	defer cancel()
	e, err := a.store.CreateEndpoint(ctx, webhook.Endpoint{
		Tenant: c.Tenant, ID: id, ClientID: c.ID, URL: url, EventTypes: types, CreatedAt: secret.CreatedAt,
	}, secret)
	if err != nil {
		a.storeFailed(w, r, c, err)
		return
	}
	a.changed(r, c, "create", e.ID)
	reply(w, http.StatusCreated, withSecret{viewEndpoint(e), plaintext})
}

// eventTypes reads the optional list. The result is empty, never nil, because the
// database column cannot be NULL.
func eventTypes(v jsontext.Value) ([]string, bool) {
	out := []string{}
	if v == nil {
		return out, true
	}
	var items []jsontext.Value
	if v.Kind() != '[' || jsonv2.Unmarshal(v, &items) != nil || len(items) > maxEventTypes {
		return nil, false
	}
	for _, item := range items {
		t, ok := text(item)
		if !ok || !validEventType(t) || slices.Contains(out, t) {
			return nil, false
		}
		out = append(out, t)
	}
	return out, true
}

func (a *api) listEndpoints(w http.ResponseWriter, r *http.Request, c identity.Client) {
	q, ok := query(w, r, "limit", "cursor")
	if !ok {
		return
	}
	p, ok := page(w, q)
	if !ok {
		return
	}
	ctx, cancel := storeContext(r)
	defer cancel()
	list, err := a.store.Endpoints(ctx, c.Tenant, c.ID, p)
	if err != nil {
		a.storeFailed(w, r, c, err)
		return
	}
	reply(w, http.StatusOK, paged(list, p.Limit-1, viewEndpoint, func(e webhook.Endpoint) webhook.Position {
		return webhook.Position{CreatedAt: e.CreatedAt, ID: e.ID}
	}))
}

type pageView[V any] struct {
	Data       []V     `json:"data"`
	NextCursor *string `json:"next_cursor"`
}

// paged drops the extra item that shows there is more.
func paged[T, V any](list []T, limit int, view func(T) V, position func(T) webhook.Position) pageView[V] {
	out := pageView[V]{Data: []V{}}
	if len(list) > limit {
		list = list[:limit]
		next := makeCursor(position(list[limit-1]))
		out.NextCursor = &next
	}
	for _, item := range list {
		out.Data = append(out.Data, view(item))
	}
	return out
}

func (a *api) getEndpoint(w http.ResponseWriter, r *http.Request, c identity.Client) {
	id, ok := pathID(w, r, "endpoint_id")
	if !ok {
		return
	}
	ctx, cancel := storeContext(r)
	defer cancel()
	e, err := a.store.Endpoint(ctx, c.Tenant, c.ID, id)
	if err != nil {
		a.storeFailed(w, r, c, err)
		return
	}
	reply(w, http.StatusOK, viewEndpoint(e))
}

func (a *api) deleteEndpoint(w http.ResponseWriter, r *http.Request, c identity.Client) {
	id, ok := pathID(w, r, "endpoint_id")
	if !ok {
		return
	}
	ctx, cancel := storeContext(r)
	defer cancel()
	if err := a.store.DeleteEndpoint(ctx, c.Tenant, c.ID, id); err != nil {
		a.storeFailed(w, r, c, err)
		return
	}
	a.changed(r, c, "delete", id)
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(writeTimeout))
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) setEnabled(enabled bool) handler {
	action := "disable"
	if enabled {
		action = "enable"
	}
	return func(w http.ResponseWriter, r *http.Request, c identity.Client) {
		id, ok := pathID(w, r, "endpoint_id")
		if !ok {
			return
		}
		ctx, cancel := storeContext(r)
		defer cancel()
		e, err := a.store.SetEnabled(ctx, c.Tenant, c.ID, id, enabled)
		if err != nil {
			a.storeFailed(w, r, c, err)
			return
		}
		a.changed(r, c, action, id)
		reply(w, http.StatusOK, viewEndpoint(e))
	}
}

func (a *api) rotate(w http.ResponseWriter, r *http.Request, c identity.Client) {
	id, ok := pathID(w, r, "endpoint_id")
	if !ok {
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	expiresIn := int64(defaultExpiry)
	if len(body) > 0 {
		fields, ok := object(w, r, body, "old_secret_expires_in")
		if !ok {
			return
		}
		if v := fields["old_secret_expires_in"]; v != nil {
			// ParseInt takes whole numbers only, so null, "0", and 1.5 are refused
			// instead of being read as some other wait.
			n, err := strconv.ParseInt(string(v), 10, 64)
			if err != nil || n < 0 || n > maxExpiry {
				invalid(w, "old_secret_expires_in must be a whole number of seconds from 0 to 604800.")
				return
			}
			expiresIn = n
		}
	}
	plaintext, secret, err := a.newSecret(c.Tenant, id)
	if err != nil {
		a.internal(w, r, c, err)
		return
	}
	ctx, cancel := storeContext(r)
	defer cancel()
	e, err := a.store.AddSecret(ctx, c.Tenant, c.ID, id, secret, secret.CreatedAt.Add(time.Duration(expiresIn)*time.Second))
	if err != nil {
		a.storeFailed(w, r, c, err)
		return
	}
	a.changed(r, c, "rotate", id)
	reply(w, http.StatusOK, withSecret{viewEndpoint(e), plaintext})
}
