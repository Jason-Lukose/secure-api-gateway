// Package gateway joins the request pipeline: request ID and logging, route
// match, policy, body limit, then proxy.
package gateway

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
	"github.com/Jason-Lukose/secure-api-gateway/internal/proxy"
	"github.com/Jason-Lukose/secure-api-gateway/internal/router"
	"github.com/Jason-Lukose/secure-api-gateway/internal/server"
)

// errorWriteTimeout bounds writing the gateway's own short responses.
const errorWriteTimeout = 10 * time.Second

// Gateway serves one configuration snapshot.
type Gateway struct {
	http.Handler
	proxy *proxy.Proxy
}

// New builds the full request pipeline.
func New(snap *config.Snapshot, log *slog.Logger, tp trace.TracerProvider) (*Gateway, error) {
	rt, err := router.New(snap.Routes)
	if err != nil {
		return nil, err
	}
	px, err := proxy.New(snap.Routes, log)
	if err != nil {
		return nil, err
	}
	handlers := make(map[string]http.Handler, len(snap.Routes))
	for i := range snap.Routes {
		r := &snap.Routes[i]
		handlers[r.ID] = server.LimitBody(r.MaxBodyBytes, snap.Limits.BodyIdleTimeout, px.Handler(r))
	}

	dispatch := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A write deadline stays on the connection, so replace the one left by the
		// previous request. The proxy sets a longer one for forwarded requests.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(errorWriteTimeout))

		route, err := rt.Match(r)
		switch {
		case errors.Is(err, router.ErrAmbiguousPath):
			apierr.Write(w, http.StatusBadRequest, apierr.CodeBadPath, "The request path is ambiguous.")
			return
		case err != nil:
			apierr.Write(w, http.StatusNotFound, apierr.CodeNoRoute, "No route matches this request.")
			return
		}
		observe.SetRoute(r.Context(), route.Tenant, route.ID)
		// Config already refuses unknown policies. Check again here so that a bug
		// there cannot open a route (S-11).
		if route.Policy != config.PolicyPublic {
			apierr.Write(w, http.StatusForbidden, apierr.CodeForbidden, "Access denied.")
			return
		}
		handlers[route.ID].ServeHTTP(w, r)
	})
	return &Gateway{Handler: observe.Middleware(log, tp, dispatch), proxy: px}, nil
}

// Close drops idle backend connections.
func (g *Gateway) Close() { g.proxy.Close() }
