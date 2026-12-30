// Package platform serves the webhook API under /_gateway/v1. The gateway has
// already signed the caller in, applied the rate limit, checked the scope, and
// capped the body. docs/api/openapi.yaml is the wire contract.
package platform

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

const (
	base = "/_gateway/v1"
	// StoreTimeout bounds each database call.
	StoreTimeout = 5 * time.Second
	writeTimeout = 10 * time.Second
)

type api struct {
	store     webhook.Store
	sealer    *webhook.Sealer
	allowHTTP bool
	log       *slog.Logger
}

// handler gets the caller, who the gateway has already checked.
type handler func(w http.ResponseWriter, r *http.Request, c identity.Client)

type endpoint struct {
	method, path string
	handle       handler
}

func (a *api) endpoints() []endpoint {
	return []endpoint{
		{http.MethodPost, "/events", a.publish},
		{http.MethodGet, "/webhook-endpoints", a.listEndpoints},
		{http.MethodPost, "/webhook-endpoints", a.createEndpoint},
		{http.MethodGet, "/webhook-endpoints/{endpoint_id}", a.getEndpoint},
		{http.MethodDelete, "/webhook-endpoints/{endpoint_id}", a.deleteEndpoint},
		{http.MethodPost, "/webhook-endpoints/{endpoint_id}/enable", a.setEnabled(true)},
		{http.MethodPost, "/webhook-endpoints/{endpoint_id}/disable", a.setEnabled(false)},
		{http.MethodPost, "/webhook-endpoints/{endpoint_id}/rotate-secret", a.rotate},
		{http.MethodGet, "/deliveries", a.listDeliveries},
		{http.MethodGet, "/deliveries/{delivery_id}", a.getDelivery},
		{http.MethodPost, "/deliveries/{delivery_id}/replay", a.replay},
	}
}

// New returns the API. allowHTTP permits plain http endpoint URLs, for local use.
func New(st webhook.Store, s *webhook.Sealer, allowHTTP bool, log *slog.Logger) http.Handler {
	a := &api{store: st, sealer: s, allowHTTP: allowHTTP, log: log}
	mux := http.NewServeMux()
	allow := map[string][]string{}
	for _, e := range a.endpoints() {
		mux.HandleFunc(e.method+" "+base+e.path, a.signedIn(e.handle))
		allow[e.path] = append(allow[e.path], e.method)
		if e.method == http.MethodGet {
			allow[e.path] = append(allow[e.path], http.MethodHead) // the mux serves it with GET
		}
	}
	// ServeMux would answer 404 and 405 in plain text, so catch both ourselves.
	for path, methods := range allow {
		slices.Sort(methods)
		list := strings.Join(methods, ", ")
		mux.HandleFunc(base+path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Allow", list)
			apierr.Write(w, http.StatusMethodNotAllowed, apierr.CodeMethod, "This path does not support that method.")
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { notFound(w) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Responses hold secrets and one client's data.
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func (a *api) signedIn(next handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, ok := identity.FromContext(r.Context())
		if !ok || c.Tenant == "" || c.ID == "" {
			// Only a wiring mistake gets here. An empty name must not reach a query.
			a.internal(w, r, c, errors.New("no client in the request context"))
			return
		}
		next(w, r, c)
	}
}

// reply sends v as JSON. The write deadline is moved first, because a slow upload
// may have used up the one that was set when the request arrived.
func reply(w http.ResponseWriter, status int, v any) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(writeTimeout))
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code, message string) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(writeTimeout))
	apierr.Write(w, status, code, message)
}

func invalid(w http.ResponseWriter, message string) {
	fail(w, http.StatusBadRequest, apierr.CodeInvalidRequest, message)
}

// notFound is the same for another client's ID as for one that never existed.
func notFound(w http.ResponseWriter) {
	fail(w, http.StatusNotFound, apierr.CodeNotFound, "Not found.")
}

var storeErrors = []struct {
	err           error
	status        int
	code, message string
}{
	{webhook.ErrNotFound, http.StatusNotFound, apierr.CodeNotFound, "Not found."},
	{webhook.ErrNoClient, http.StatusNotFound, apierr.CodeNotFound, "client_id: there is no such client."},
	{webhook.ErrTooManyEndpoints, http.StatusConflict, apierr.CodeEndpointLimit, "A client can have 10 endpoints. Delete one first."},
	{webhook.ErrTooManySecrets, http.StatusConflict, apierr.CodeTooManySecrets, "Two secrets are already active. Wait, or send old_secret_expires_in 0."},
	{webhook.ErrStillPending, http.StatusConflict, apierr.CodeDeliveryPending, "The delivery is still being tried."},
	{webhook.ErrEndpointDisabled, http.StatusConflict, apierr.CodeEndpointDisabled, "The endpoint is disabled. Enable it first."},
	{webhook.ErrIdempotencyReused, http.StatusConflict, apierr.CodeIdempotencyReused, "This Idempotency-Key was used for a different request."},
}

func (a *api) storeFailed(w http.ResponseWriter, r *http.Request, c identity.Client, err error) {
	for _, e := range storeErrors {
		if errors.Is(err, e.err) {
			fail(w, e.status, e.code, e.message)
			return
		}
	}
	if !transient(err) {
		a.internal(w, r, c, err)
		return
	}
	a.logError(r, c, err)
	w.Header().Set("Retry-After", "1")
	fail(w, http.StatusServiceUnavailable, apierr.CodeUnavailable, "The request cannot be handled right now. Try again.")
}

// transient reports whether trying again later may work.
func transient(err error) bool {
	var network net.Error
	var connect *pgconn.ConnectError
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		// Connection, rollback (deadlock), resources, and operator intervention.
		return len(pg.Code) == 5 && slices.Contains([]string{"08", "40", "53", "57"}, pg.Code[:2])
	}
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &network) || errors.As(err, &connect) || pgconn.SafeToRetry(err)
}

func (a *api) internal(w http.ResponseWriter, r *http.Request, c identity.Client, err error) {
	a.logError(r, c, err)
	fail(w, http.StatusInternalServerError, apierr.CodeInternal, "Internal error.")
}

func (a *api) logError(r *http.Request, c identity.Client, err error) {
	a.log.LogAttrs(r.Context(), slog.LevelError, "webhook API failed",
		slog.String("request_id", observe.RequestID(r.Context())),
		slog.String("tenant", c.Tenant), slog.String("client", c.ID), slog.String("error", err.Error()))
}

// changed records who changed what. It takes no URL and no secret.
func (a *api) changed(r *http.Request, c identity.Client, action, id string) {
	a.log.LogAttrs(r.Context(), slog.LevelInfo, "webhook change",
		slog.String("request_id", observe.RequestID(r.Context())),
		slog.String("tenant", c.Tenant), slog.String("client", c.ID),
		slog.String("action", action), slog.String("id", id))
}

func storeContext(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), StoreTimeout)
}
