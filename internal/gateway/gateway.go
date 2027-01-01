// Package gateway joins the request pipeline: request ID and logging, route
// match, authentication, rate limit, scopes, body limit, then the proxy or the
// gateway's own API.
package gateway

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
	"github.com/Jason-Lukose/secure-api-gateway/internal/platform"
	"github.com/Jason-Lukose/secure-api-gateway/internal/proxy"
	"github.com/Jason-Lukose/secure-api-gateway/internal/router"
	"github.com/Jason-Lukose/secure-api-gateway/internal/server"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

// refusalGrace is time to send a refusal after waiting for a slow request body,
// which net/http reads first.
const refusalGrace = 5 * time.Second

// platformRoute is the ID of the route for the gateway's own API. Configured IDs
// cannot start with "_", so none can take its place.
const platformRoute = "_gateway"

// Scopes of the gateway's own API. Publishing has its own, so that a partner
// cannot send events that look like the company's (T-56).
const (
	scopeEvents   = "gateway:events"
	scopeWebhooks = "gateway:webhooks"
)

// platformUpload bounds a whole upload to the gateway's own API. Tests shorten it.
var platformUpload = 30 * time.Second

var platformLimit = config.RateLimit{PerMinute: 600, Burst: 60}

// Deps are the parts that outlive a route change, so that new routes do not
// empty the caches or forget who is over a limit.
type Deps struct {
	Keys    KeyChecker   // nil when only public routes are served
	Tokens  TokenChecker // nil when only public routes are served
	Limiter Limiter
	Dialer  proxy.Dialer
	// BackendTLS holds the certificates for backends that ask for one, or is nil.
	BackendTLS proxy.BackendTLS
	Log        *slog.Logger
	Tracer     trace.TracerProvider
	// Platform serves /_gateway/. It is nil when there is no database.
	Platform http.Handler
	// Done is told about each request whose route matched. It may be nil, and must
	// not block.
	Done func(observe.Done)
	// CloudRun says that only Cloud Run can reach the listener (T-49).
	CloudRun bool
}

// Gateway serves the current routes.
type Gateway struct {
	http.Handler
	deps    Deps
	auth    *authenticator
	current atomic.Pointer[pipeline]

	mu     sync.Mutex // one Update or Close at a time
	closed bool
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
	}), deps.Done)
	if deps.CloudRun {
		g.Handler = server.BehindCloudRun(g.Handler) // first, so that the log has it too
	}
	return g, nil
}

// Update switches to new routes. Requests in progress finish on the old ones.
// After an error the old routes stay.
func (g *Gateway) Update(snap *config.Snapshot) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errors.New("the gateway is closed")
	}
	old := g.current.Load()
	var known *proxy.Proxy
	if old != nil {
		known = old.proxy
	}
	next, err := g.build(snap, known)
	if err != nil {
		return err
	}
	g.current.Store(next)
	next.proxy.Start()
	if old != nil {
		old.proxy.Replace(next.proxy)
	}
	return nil
}

// Close stops the health checks and drops idle backend connections.
func (g *Gateway) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	g.current.Load().proxy.Close()
}

// pipeline serves one configuration snapshot and never changes.
type pipeline struct {
	router   *router.Router
	proxy    *proxy.Proxy
	auth     *authenticator
	tenants  map[string]config.Tenant
	handlers map[config.RouteKey]http.Handler
	// platform serves the reserved prefix, or is nil when nothing is behind it.
	platform http.Handler
	// refusalTimeout bounds writing the gateway's own short responses.
	refusalTimeout time.Duration
	// platformTimeout bounds a whole request to the gateway's own API.
	platformTimeout time.Duration
}

func (g *Gateway) build(snap *config.Snapshot, known *proxy.Proxy) (*pipeline, error) {
	if g.deps.Platform != nil && (g.deps.Keys == nil || g.deps.Tokens == nil) {
		return nil, errors.New("the gateway API needs a way to check credentials")
	}
	for _, r := range snap.Routes {
		// Config refuses this too. A longer prefix here would win over ours.
		if config.Reserved(r.PathPrefix) {
			return nil, fmt.Errorf("route %q uses the reserved prefix %s", r.ID, config.ReservedPrefix)
		}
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
	rt, err := router.New(withPlatformRoutes(snap.Routes))
	if err != nil {
		return nil, err
	}
	px, err := proxy.New(snap.Routes, proxy.Options{
		Dialer: g.deps.Dialer, TLS: g.deps.BackendTLS, HTTPS: g.deps.CloudRun, Log: g.deps.Log,
	}, known)
	if err != nil {
		return nil, err
	}
	p := &pipeline{router: rt, proxy: px, auth: g.auth, tenants: snap.Tenants, handlers: make(map[config.RouteKey]http.Handler), refusalTimeout: snap.Limits.BodyIdleTimeout + refusalGrace}
	for i := range snap.Routes {
		r := &snap.Routes[i]
		p.handlers[r.Key()] = server.LimitBody(r.MaxBodyBytes, snap.Limits.BodyIdleTimeout, px.Handler(r))
	}
	if g.deps.Platform != nil {
		p.platform = server.LimitUpload(webhook.MaxEventBytes, snap.Limits.BodyIdleTimeout, platformUpload, g.deps.Platform)
		p.platformTimeout = platformUpload + platform.StoreTimeout + refusalGrace
	}
	return p, nil
}

// withPlatformRoutes reserves the prefix on every host. Giving the router a route
// for it means its checks for case and encoding tricks cover the prefix too, and
// that no other route, not even "/", can receive such a request. The proxy never
// sees these routes, and they have no backend.
func withPlatformRoutes(routes []config.Route) []config.Route {
	all := slices.Clone(routes)
	seen := map[string]bool{}
	for _, r := range routes {
		if host := strings.ToLower(r.Host); !seen[host] {
			seen[host] = true
			all = append(all, config.Route{
				ID: platformRoute, Tenant: r.Tenant, Host: r.Host, PathPrefix: config.ReservedPrefix,
				Policy: config.PolicyProtected, RateLimit: platformLimit, RedisDown: config.RedisDownAuto,
			})
		}
	}
	return all
}

// platformScopes says which scopes a request to the gateway's own API needs.
func platformScopes(r *http.Request) []string {
	// The decoded path, which is also what the API's router matches.
	if r.Method == http.MethodPost && r.URL.Path == config.ReservedPrefix+"/v1/events" {
		return []string{scopeEvents}
	}
	return []string{scopeWebhooks}
}

func (p *pipeline) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A write deadline stays on the connection, so replace the one left by the
	// previous request. The proxy sets a longer one for forwarded requests.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(p.refusalTimeout))

	if proxy.Looped(r) {
		observe.SetReason(r.Context(), "a route leads back to the gateway")
		apierr.Write(w, http.StatusLoopDetected, apierr.CodeLoop, "This request has already passed through the gateway.")
		return
	}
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

	scopes, own := route.Scopes, route.ID == platformRoute
	if own {
		if p.platform == nil {
			apierr.Write(w, http.StatusNotFound, apierr.CodeNoRoute, "No route matches this request.")
			return
		}
		scopes = platformScopes(r)
		// Room to read a slow body and wait for the database.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(p.platformTimeout))
	}

	switch route.Policy {
	case config.PolicyPublic:
		if !p.auth.withinLimit(w, r, route, "addr:"+server.CallerGroup(r.RemoteAddr)) {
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
		if !client.HasScopes(scopes) {
			observe.SetReason(r.Context(), "missing scope")
			challenge(w, r, "insufficient_scope")
			apierr.Write(w, http.StatusForbidden, apierr.CodeScope, "The credential lacks a scope this route needs.")
			return
		}
		// A token is made by the tenant's issuer, and may be held by a browser.
		if own && client.Method != identity.MethodAPIKey {
			observe.SetReason(r.Context(), "not an API key")
			apierr.Write(w, http.StatusForbidden, apierr.CodeKeyRequired, "This API needs an API key, not an access token.")
			return
		}
		r = r.WithContext(identity.NewContext(r.Context(), client))
	default:
		// Config already refuses unknown policies. Check again here so that a bug
		// there cannot open a route (S-11).
		apierr.Write(w, http.StatusForbidden, apierr.CodeForbidden, "Access denied.")
		return
	}
	if own {
		p.platform.ServeHTTP(w, r)
		return
	}
	p.handlers[route.Key()].ServeHTTP(w, r)
}
