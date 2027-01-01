package console

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
	"github.com/Jason-Lukose/secure-api-gateway/internal/server"
)

const (
	apiBase  = "/api/v1"
	maxBody  = 64 << 10
	bodyIdle = 10 * time.Second
	bodyTime = 30 * time.Second
)

// operation is one row of the admin API. docs/api/admin.yaml describes the wire.
type operation struct {
	method, path string
	role         Role     // the least role that may use it; empty: nobody
	status       int      // on success
	query        []string // the parameters it knows
	body         bool     // it needs a JSON body
	handle       func(ctx context.Context, c call) (any, error)
}

// call is a checked request.
type call struct {
	who   Principal
	id    string // from the path
	query url.Values
	body  []byte
	reqID string
}

func (c call) change() Change { return Change{By: c.who, RequestID: c.reqID} }

func (s *app) operations() []operation {
	const (
		get, post, put, del  = http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete
		ok, created, nothing = http.StatusOK, http.StatusCreated, http.StatusNoContent
	)
	return []operation{
		{method: get, path: "/me", role: Viewer, status: ok, handle: s.me},
		{method: get, path: "/users", role: Viewer, status: ok, handle: s.listUsers},
		{method: get, path: "/hosts", role: Viewer, status: ok, handle: s.listHosts},
		{method: get, path: "/routes", role: Viewer, status: ok, handle: s.listRoutes},
		{method: post, path: "/routes", role: Admin, status: created, body: true, handle: s.createRoute},
		{method: put, path: "/routes/{id}", role: Admin, status: ok, body: true, handle: s.updateRoute},
		{method: del, path: "/routes/{id}", role: Admin, status: nothing, handle: s.deleteRoute},
		{method: get, path: "/clients", role: Viewer, status: ok, handle: s.listClients},
		{method: post, path: "/clients", role: Admin, status: created, body: true, handle: s.createClient},
		{method: post, path: "/clients/{id}/disable", role: Admin, status: nothing, handle: s.setClient(false)},
		{method: post, path: "/clients/{id}/enable", role: Admin, status: nothing, handle: s.setClient(true)},
		{method: get, path: "/keys", role: Viewer, status: ok, handle: s.listKeys},
		{method: post, path: "/keys", role: Admin, status: created, body: true, handle: s.createKey},
		{method: post, path: "/keys/{id}/revoke", role: Admin, status: nothing, handle: s.revokeKey},
		{method: get, path: "/webhook-endpoints", role: Viewer, status: ok, query: []string{"limit", "cursor"}, handle: s.listEndpoints},
		{method: del, path: "/webhook-endpoints/{id}", role: Admin, status: nothing, handle: s.deleteEndpoint},
		{method: post, path: "/webhook-endpoints/{id}/disable", role: Admin, status: ok, handle: s.setEndpoint(false)},
		{method: post, path: "/webhook-endpoints/{id}/enable", role: Admin, status: ok, handle: s.setEndpoint(true)},
		{method: get, path: "/deliveries", role: Viewer, status: ok, query: []string{"endpoint_id", "state", "limit", "cursor"}, handle: s.listDeliveries},
		{method: get, path: "/deliveries/{id}", role: Viewer, status: ok, handle: s.getDelivery},
		{method: post, path: "/deliveries/{id}/replay", role: Admin, status: http.StatusAccepted, handle: s.replay},
		{method: get, path: "/audit", role: Viewer, status: ok, query: []string{"limit", "cursor"}, handle: s.listAudit},
		{method: get, path: "/traffic", role: Viewer, status: ok, query: []string{"range", "route"}, handle: s.traffic},
		{method: get, path: "/webhook-stats", role: Viewer, status: ok, query: []string{"range"}, handle: s.webhookStats},
	}
}

// allowed is the only place that decides who may do what (S-12). Anything it does
// not know is refused, also a change that the table offers to viewers by mistake.
func allowed(have Role, op operation) bool {
	switch op.role {
	case Viewer:
		return op.method == http.MethodGet && (have == Viewer || have == Admin)
	case Admin:
		return have == Admin
	}
	return false
}

func (s *app) mountAPI(mux *http.ServeMux) {
	methods := map[string][]string{}
	for _, op := range s.operations() {
		mux.Handle(op.method+" "+apiBase+op.path, server.LimitUpload(maxBody, bodyIdle, bodyTime, s.serve(op)))
		methods[op.path] = append(methods[op.path], op.method)
		if op.method == http.MethodGet {
			methods[op.path] = append(methods[op.path], http.MethodHead) // the mux serves it with GET
		}
	}
	// ServeMux would answer 404 and 405 in plain text.
	for path, list := range methods {
		slices.Sort(list)
		mux.HandleFunc(apiBase+path, wrongMethod(strings.Join(list, ", ")))
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { write(w, errNotFound) })
}

// serve does the checks that every operation needs, in this order.
func (s *app) serve(op operation) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, err := s.principal(r)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		observe.SetRoute(r.Context(), who.Tenant, op.method+" "+op.path)
		if !allowed(who.Role, op) {
			write(w, errForbidden)
			return
		}
		c := call{who: who, reqID: observe.RequestID(r.Context())}
		if strings.Contains(op.path, "{id}") {
			if c.id = r.PathValue("id"); !validID(c.id) {
				write(w, errNotFound) // we could not have made it
				return
			}
		}
		if c.query, err = parseQuery(r, op.query); err == nil && op.body {
			c.body, err = readBody(w, r)
		}
		if err != nil {
			s.fail(w, r, err)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
		defer cancel()
		v, err := op.handle(ctx, c)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if op.status == http.StatusNoContent {
			w.WriteHeader(op.status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(op.status)
		_ = json.NewEncoder(w).Encode(v)
	})
}

// problem is an error that the caller may see.
type problem struct {
	status        int
	code, message string
}

func (p *problem) Error() string { return p.message }

func invalid(message string) error {
	return &problem{http.StatusBadRequest, apierr.CodeInvalidRequest, message}
}

var (
	errNotSignedIn = &problem{http.StatusUnauthorized, apierr.CodeNotSignedIn, "Sign in first."}
	errForbidden   = &problem{http.StatusForbidden, apierr.CodeForbidden, "Your role does not allow this."}
	errNotFound    = &problem{http.StatusNotFound, apierr.CodeNotFound, "Not found."}
)

var storeErrors = []struct {
	err    error
	answer *problem
}{
	{ErrNoSession, errNotSignedIn},
	{ErrNotInvited, errForbidden},
	{ErrNotFound, errNotFound},
	{ErrExists, &problem{http.StatusConflict, apierr.CodeAlreadyExists, "This ID is already in use."}},
	{ErrHost, &problem{http.StatusConflict, apierr.CodeHostNotAssigned, "This host is not assigned to your company. The operator assigns hosts."}},
	{ErrClientOff, &problem{http.StatusConflict, apierr.CodeClientDisabled, "The client is turned off. Turn it on first."}},
	{ErrConflict, &problem{http.StatusConflict, apierr.CodeConflict, "This is not possible in the current state."}},
}

func write(w http.ResponseWriter, p *problem) { apierr.Write(w, p.status, p.code, p.message) }

// fail answers with err if the caller may see it. Otherwise it is logged, and the
// caller gets 503.
func (s *app) fail(w http.ResponseWriter, r *http.Request, err error) {
	var p *problem
	if errors.As(err, &p) {
		write(w, p)
		return
	}
	var route *InvalidError
	if errors.As(err, &route) {
		write(w, &problem{http.StatusBadRequest, apierr.CodeInvalidRequest, wireNames(route.Message)})
		return
	}
	for _, e := range storeErrors {
		if errors.Is(err, e.err) {
			write(w, e.answer)
			return
		}
	}
	s.logError(r, "console request failed", err)
	w.Header().Set("Retry-After", "1")
	write(w, &problem{http.StatusServiceUnavailable, apierr.CodeConsoleStoreError, "The request cannot be handled right now. Try again."})
}

func (s *app) logError(r *http.Request, what string, err error) {
	s.log.LogAttrs(r.Context(), slog.LevelError, what,
		slog.String("request_id", observe.RequestID(r.Context())), slog.String("error", err.Error()))
}
