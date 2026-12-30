package platform

import (
	"net/http"
	"slices"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

type deliveryView struct {
	ID            string        `json:"id"`
	EventID       string        `json:"event_id"`
	EventType     string        `json:"event_type"`
	EndpointID    string        `json:"endpoint_id"`
	State         webhook.State `json:"state"`
	AttemptCount  int           `json:"attempt_count"`
	NextAttemptAt *time.Time    `json:"next_attempt_at"`
	CreatedAt     time.Time     `json:"created_at"`
}

type attemptView struct {
	Number     int       `json:"number"`
	Replay     bool      `json:"replay"`
	StartedAt  time.Time `json:"started_at"`
	DurationMS *int64    `json:"duration_ms"`
	StatusCode *int      `json:"status_code"`
	Result     string    `json:"result"`
}

func viewDelivery(d webhook.Delivery) deliveryView {
	return deliveryView{
		ID: d.ID, EventID: d.EventID, EventType: d.EventType, EndpointID: d.EndpointID, State: d.State,
		AttemptCount: d.Attempts, NextAttemptAt: optional(d.NextAttemptAt), CreatedAt: d.CreatedAt.UTC(),
	}
}

func viewAttempt(t webhook.Attempt) attemptView {
	v := attemptView{Number: t.Number, Replay: t.Replay, StartedAt: t.StartedAt.UTC(), Result: "unknown"}
	if !t.Finished {
		return v // nothing is known, which is not the same as success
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

var states = []webhook.State{webhook.Pending, webhook.Succeeded, webhook.Failed}

func (a *api) listDeliveries(w http.ResponseWriter, r *http.Request, c identity.Client) {
	q, ok := query(w, r, "limit", "cursor", "endpoint_id", "event_id", "state")
	if !ok {
		return
	}
	p, ok := page(w, q)
	if !ok {
		return
	}
	f := webhook.DeliveryFilter{EndpointID: q.Get("endpoint_id"), EventID: q.Get("event_id"), State: webhook.State(q.Get("state"))}
	for _, id := range []string{f.EndpointID, f.EventID} {
		if id != "" && !idPattern.MatchString(id) {
			invalid(w, "endpoint_id and event_id must be IDs.")
			return
		}
	}
	if f.State != "" && !slices.Contains(states, f.State) {
		invalid(w, "state must be pending, succeeded, or failed.")
		return
	}
	ctx, cancel := storeContext(r)
	defer cancel()
	list, err := a.store.Deliveries(ctx, c.Tenant, c.ID, f, p)
	if err != nil {
		a.storeFailed(w, r, c, err)
		return
	}
	reply(w, http.StatusOK, paged(list, p.Limit-1, viewDelivery, func(d webhook.Delivery) webhook.Position {
		return webhook.Position{CreatedAt: d.CreatedAt, ID: d.ID}
	}))
}

func (a *api) getDelivery(w http.ResponseWriter, r *http.Request, c identity.Client) {
	id, ok := pathID(w, r, "delivery_id")
	if !ok {
		return
	}
	ctx, cancel := storeContext(r)
	defer cancel()
	d, attempts, err := a.store.Delivery(ctx, c.Tenant, c.ID, id)
	if err != nil {
		a.storeFailed(w, r, c, err)
		return
	}
	out := struct {
		deliveryView
		Attempts []attemptView `json:"attempts"`
	}{viewDelivery(d), []attemptView{}}
	for _, t := range attempts {
		out.Attempts = append(out.Attempts, viewAttempt(t))
	}
	reply(w, http.StatusOK, out)
}

func (a *api) replay(w http.ResponseWriter, r *http.Request, c identity.Client) {
	id, ok := pathID(w, r, "delivery_id")
	if !ok {
		return
	}
	ctx, cancel := storeContext(r)
	defer cancel()
	d, err := a.store.Replay(ctx, c.Tenant, c.ID, id)
	if err != nil {
		a.storeFailed(w, r, c, err)
		return
	}
	a.changed(r, c, "replay", id)
	reply(w, http.StatusAccepted, viewDelivery(d))
}
