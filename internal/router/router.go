// Package router picks the route for a request by host and path. It does not
// check policy: that is the caller's job.
package router

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

var (
	// ErrNoRoute means no route serves this host and path.
	ErrNoRoute = errors.New("router: no matching route")
	// ErrAmbiguousPath means a backend could read the path differently from
	// the gateway.
	ErrAmbiguousPath = errors.New("router: ambiguous path")
)

// Router is immutable after New, so it is safe for concurrent use.
type Router struct {
	// The same routes by host, twice: with prefixes as configured, and as
	// rewritten by loosely. Both are sorted longest prefix first.
	exact, loose map[string][]entry
}

type entry struct {
	prefix string
	route  *config.Route
}

// New builds a router from a private copy of routes.
func New(routes []config.Route) (*Router, error) {
	rt := &Router{exact: make(map[string][]entry), loose: make(map[string][]entry)}
	for _, route := range routes { // route is already a copy of the struct
		host, ok := routeHost(route.Host)
		if !ok {
			return nil, fmt.Errorf("router: route %q: invalid host %q", route.ID, route.Host)
		}
		route.Host = host

		// A prefix with a trailing slash means the same as one without.
		if route.PathPrefix != "/" {
			route.PathPrefix = strings.TrimSuffix(route.PathPrefix, "/")
		}
		if _, ok := readings(route.PathPrefix); !ok {
			return nil, fmt.Errorf("router: route %q: invalid path prefix %q", route.ID, route.PathPrefix)
		}

		if route.Backend != nil {
			backend := *route.Backend
			route.Backend = &backend
		}
		// Prefixes that a lenient backend cannot tell apart are refused: no
		// request for either could be forwarded safely.
		folded := loosely(route.PathPrefix)
		for _, other := range rt.loose[host] {
			if other.prefix == folded {
				return nil, fmt.Errorf("router: routes %q and %q have the same host and path prefix, ignoring case and trailing dots", other.route.ID, route.ID)
			}
		}
		rt.exact[host] = append(rt.exact[host], entry{route.PathPrefix, &route})
		rt.loose[host] = append(rt.loose[host], entry{folded, &route})
	}
	for _, table := range []map[string][]entry{rt.exact, rt.loose} {
		for _, list := range table {
			slices.SortFunc(list, func(a, b entry) int {
				return cmp.Compare(len(b.prefix), len(a.prefix))
			})
		}
	}
	return rt, nil
}

// Match returns the route for r, ErrAmbiguousPath or ErrNoRoute. The returned
// route is shared by all requests and must not be modified.
//
// Only r.Host is used; X-Forwarded-Host is never consulted, because any caller
// can set it.
func (rt *Router) Match(r *http.Request) (*config.Route, error) {
	// The path is checked first, so a bad path gets the same answer whether or
	// not a route exists. EscapedPath is what gets forwarded; Path is what gets
	// matched. Both must be safe.
	if _, ok := readings(r.URL.EscapedPath()); !ok {
		return nil, ErrAmbiguousPath
	}
	paths, ok := readings(r.URL.Path)
	if !ok {
		return nil, ErrAmbiguousPath
	}

	host, ok := requestHost(r.Host)
	if !ok {
		return nil, ErrNoRoute
	}
	exact, loose := rt.exact[host], rt.loose[host]
	route := longestPrefix(exact, r.URL.Path)

	// A backend may decode the path again, drop ";" parameters (some Java
	// servers do), ignore letter case, or trim dots and spaces. If any such
	// reading belongs to a different route, forwarding would get round that
	// route's rules.
	for _, p := range paths {
		for _, q := range []string{p, stripParams(p)} {
			if longestPrefix(exact, q) != route || longestPrefix(loose, loosely(q)) != route {
				return nil, ErrAmbiguousPath
			}
		}
	}

	if route == nil {
		return nil, ErrNoRoute
	}
	return route, nil
}

// longestPrefix matches whole segments only: /orders matches /orders/1 but not
// /orders-admin. list must be sorted longest prefix first.
func longestPrefix(list []entry, path string) *config.Route {
	for _, e := range list {
		if e.prefix == "/" || path == e.prefix || strings.HasPrefix(path, e.prefix+"/") {
			return e.route
		}
	}
	return nil
}
