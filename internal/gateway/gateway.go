// Package gateway joins the request pipeline: request ID and logging, route
// match, authentication, rate limit, scopes, body limit, then proxy.
package gateway

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
	"github.com/Jason-Lukose/secure-api-gateway/internal/proxy"
	"github.com/Jason-Lukose/secure-api-gateway/internal/router"
	"github.com/Jason-Lukose/secure-api-gateway/internal/server"
)

// refusalGrace is time to send a refusal after waiting for a slow request body,
// which net/http reads first.
const refusalGrace = 5 * time.Second

// Deps are the parts that outlive a route change, so that new routes do not
// empty the caches or forget who is over a limit.
type Deps struct {
	Keys    KeyChecker   // nil when only public routes are served
	Tokens  TokenChecker // nil when only public routes are served
	Limiter Limiter
	Dialer  proxy.Dialer
	Log     *slog.Logger
	Tracer  trace.TracerProvider
}

// Gateway serves the current routes.
type Gateway struct {
	http.Handler
	deps    Deps
	auth    *authenticator
	current atomic.Pointer[pipeline]
}

// New builds the full request pipeline.
func New(snap *config.Snapshot, deps Deps) (*Gateway, error) {
	g := &Gateway{deps: deps, auth: newAuthenticator(deps)}
	if err := g.Update(snap); err != nil {
		return nil, err
	}
	g.Handler = observe.Middleware(deps.Log, deps.Tracer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Read once, so one request never sees two versions of the routes.
		g.current.Load().ServeHTTP(w, r)
	}))
	return g, nil
}

// Update switches to new routes. Requests in progress finish on the old ones.
// After an error the old routes stay.
func (g *Gateway) Update(snap *config.Snapshot) error {
	next, err := g.build(snap)
	if err != nil {
		return err
	}
	if old := g.current.Swap(next); old != nil {
		old.proxy.Close()
	}
	return nil
}

// Close drops idle backend connections.
func (g *Gateway) Close() { g.current.Load().proxy.Close() }

// pipeline serves one configuration snapshot and never changes.
type pipeline struct {
	router   *router.Router
	proxy    *proxy.Proxy
	auth     *authenticator
	tenants  map[string]config.Tenant
	handlers map[string]http.Handler // by route ID
	// refusalTimeout bounds writing the gateway's own short responses.
	refusalTimeout time.Duration
}

func (g *Gateway) build(snap *config.Snapshot) (*pipeline, error) {
	for _, r := range snap.Routes {
		if r.Policy != config.PolicyProtected {
			continue
		}
		if g.deps.Keys == nil || g.deps.Tokens == nil {
			return nil, fmt.Errorf("route %q is protected, which needs a database", r.ID)
		}
		if len(r.Scopes) == 0 || snap.Tenants[r.Tenant].ID != r.Tenant {
			return nil, fmt.Errorf("route %q is protected but has no scopes or no tenant", r.ID)
		}
	}
	rt, err := router.New(snap.Routes)
	if err != nil {
		return nil, err
	}
	px, err := proxy.New(snap.Routes, g.deps.Dialer, g.deps.Log)
	if err != nil {
		return nil, err
	}
	p := &pipeline{router: rt, proxy: px, auth: g.auth, tenants: snap.Tenants, handlers: make(map[string]http.Handler), refusalTimeout: snap.Limits.BodyIdleTimeout + refusalGrace}
	for i := range snap.Routes {
		r := &snap.Routes[i]
		p.handlers[r.ID] = server.LimitBody(r.MaxBodyBytes, snap.Limits.BodyIdleTimeout, px.Handler(r))
	}
	return p, nil
}

func (p *pipeline) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A write deadline stays on the connection, so replace the one left by the
	// previous request. The proxy sets a longer one for forwarded requests.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(p.refusalTimeout))

	route, err := p.router.Match(r)
	switch {
	case errors.Is(err, router.ErrAmbiguousPath):
		apierr.Write(w, http.StatusBadRequest, apierr.CodeBadPath, "The request path is ambiguous.")
		return
	case err != nil:
		apierr.Write(w, http.StatusNotFound, apierr.CodeNoRoute, "No route matches this request.")
		return
	}
	observe.SetRoute(r.Context(), route.Tenant, route.ID)

	switch route.Policy {
	case config.PolicyPublic:
		if !p.auth.withinLimit(w, r, route, "addr:"+address(r)) {
			return
		}
	case config.PolicyProtected:
		client, ok := p.auth.authenticate(w, r, p.tenants[route.Tenant])
		if !ok {
			return
		}
		// Token IDs come from the tenant's issuer and key IDs from the operator, so
		// the same name may mean two clients. Limit before checking scopes, so that
		// refused requests count too.
		if !p.auth.withinLimit(w, r, route, string(client.Method)+":"+client.ID) {
			return
		}
		if !client.HasScopes(route.Scopes) {
			observe.SetReason(r.Context(), "missing scope")
			challenge(w, r, "insufficient_scope")
			apierr.Write(w, http.StatusForbidden, apierr.CodeScope, "The credential lacks a scope this route needs.")
			return
		}
		r = r.WithContext(identity.NewContext(r.Context(), client))
	default:
		// Config already refuses unknown policies. Check again here so that a bug
		// there cannot open a route (S-11).
		apierr.Write(w, http.StatusForbidden, apierr.CodeForbidden, "Access denied.")
		return
	}
	p.handlers[route.ID].ServeHTTP(w, r)
}
