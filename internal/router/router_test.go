package router

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

func testRoutes() []config.Route {
	route := func(id, host, prefix string) config.Route {
		return config.Route{ID: id, Host: host, PathPrefix: prefix, Policy: config.PolicyPublic}
	}
	return []config.Route{
		route("root", "api.acme.test", "/"),
		route("orders", "api.acme.test", "/orders"),
		route("special", "api.acme.test", "/orders/special"),
		route("globex", "api.globex.test", "/orders"),
		route("v6", "::1", "/"),
	}
}

func newRouter(t testing.TB) *Router {
	t.Helper()
	rt, err := New(testRoutes())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return rt
}

// request parses target the way the server does.
func request(t *testing.T, host, target string) *http.Request {
	t.Helper()
	u, err := url.ParseRequestURI(target)
	if err != nil {
		t.Fatalf("parse %q: %v", target, err)
	}
	return &http.Request{Host: host, URL: u, Header: http.Header{}}
}

func check(t *testing.T, rt *Router, r *http.Request, wantID string, wantErr error) {
	t.Helper()
	route, err := rt.Match(r)
	if !errors.Is(err, wantErr) {
		t.Fatalf("host %q path %q: error = %v, want %v", r.Host, r.URL.EscapedPath(), err, wantErr)
	}
	id := ""
	if route != nil {
		id = route.ID
	}
	if id != wantID {
		t.Fatalf("host %q path %q: route = %q, want %q", r.Host, r.URL.EscapedPath(), id, wantID)
	}
}

func TestS01_Host(t *testing.T) {
	rt := newRouter(t)
	tests := []struct {
		host, want string
	}{
		{"api.acme.test", "orders"},
		{"API.Acme.TEST", "orders"},
		{"api.acme.test:8080", "orders"},
		{"api.acme.test.", "orders"},
		{"api.acme.test.:443", "orders"},
		{"api.acme.test:", "orders"},
		{"api.globex.test", "globex"},
		{"[::1]", "v6"},
		{"[::1]:8080", "v6"},
		{"[0:0:0:0:0:0:0:1]", "v6"},
		{"", ""},
		{".", ""},
		{":80", ""},
		{"api.acme.test..", ""},
		{"api.acme.test:abc", ""},
		{"api.acme.test:80:80", ""},
		{"evil.api.acme.test", ""},
		{"api.acme.test.evil", ""},
		{"api.acme.test@evil", ""},
		{"api.acme.test/orders", ""},
		{" api.acme.test", ""},
		{"::1", ""},
		{"[::1", ""},
		{"[::1]x", ""},
		{"[::1%eth0]", ""},
		{"[api.acme.test]", ""},
		{"[127.0.0.1]", ""},
	}
	for _, tt := range tests {
		wantErr := error(nil)
		if tt.want == "" {
			wantErr = ErrNoRoute
		}
		check(t, rt, request(t, tt.host, "/orders"), tt.want, wantErr)
	}
}

func TestS01_ForwardedHostIgnored(t *testing.T) {
	r := request(t, "unknown.test", "/orders")
	r.Header.Set("X-Forwarded-Host", "api.acme.test")
	check(t, newRouter(t), r, "", ErrNoRoute)
}

func TestS01_PathPrefix(t *testing.T) {
	rt := newRouter(t)
	tests := []struct {
		host, target, want string
	}{
		{"api.acme.test", "/", "root"},
		{"api.acme.test", "/orders", "orders"},
		{"api.acme.test", "/orders/", "orders"},
		{"api.acme.test", "/orders/1", "orders"},
		{"api.acme.test", "/orders-admin", "root"},
		{"api.acme.test", "/Orders", "root"},
		{"api.acme.test", "/orders/special", "special"},
		{"api.acme.test", "/orders/special/1", "special"},
		{"api.acme.test", "/orders/specials", "orders"},
		{"api.acme.test", "/orders/a%20b", "orders"},
		{"api.acme.test", "/orders/caf%C3%A9", "orders"},
		{"api.acme.test", "/orders/100%25", "orders"},
		{"api.acme.test", "/orders/...", "orders"},
		{"api.acme.test", "/orders/.well-known", "orders"},
		{"api.acme.test", "/orders/1;v=2", "orders"},
		{"api.acme.test", "/orders?next=../..%2f", "orders"},
		{"api.globex.test", "/orders-admin", ""},
		{"api.globex.test", "/", ""},
	}
	for _, tt := range tests {
		wantErr := error(nil)
		if tt.want == "" {
			wantErr = ErrNoRoute
		}
		check(t, rt, request(t, tt.host, tt.target), tt.want, wantErr)
	}
}

func TestS01_AmbiguousPath(t *testing.T) {
	rt := newRouter(t)
	targets := []string{
		// dot segments: raw, encoded, double-encoded
		"/orders/.", "/orders/..", "/orders/../admin", "/./orders",
		"/orders/%2e", "/orders/%2E%2e/admin", "/orders/.%2e",
		"/orders/%252e%252e/admin", "/orders/%25252e%25252e",
		// encoded slash and backslash
		"/orders%2f1", "/orders%2F..%2Fadmin", "/orders%5c1", "/orders%5C..",
		"/orders%252f1", "/orders%255c1", `/orders\1`,
		// empty segments
		"//orders", "/orders//1", "/orders//",
		// control characters and invalid UTF-8
		"/orders%00", "/orders%0a", "/orders%0d%0a", "/orders%09", "/orders%7f",
		"/orders%c2%85", "/orders%2500", "/orders/%c0%ae%c0%ae",
		// parameters that change the path if stripped
		"/a/..;/b", "/a/.;x/b", "/a/;x/b", "/a/..%3b/b", "/a/%2e%2e;/b",
		// too many layers
		"/%2525252541",
	}
	for _, target := range targets {
		// url.ParseRequestURI rejects raw control bytes, so build those below.
		check(t, rt, request(t, "api.acme.test", target), "", ErrAmbiguousPath)
		// The path is checked before the route lookup.
		check(t, rt, request(t, "unknown.test", target), "", ErrAmbiguousPath)
	}

	// These are only ambiguous because another reading picks a different route.
	for _, target := range []string{"/orders;x", "/orders;x/1", "/orders/special;x", "/ord%2565rs"} {
		check(t, rt, request(t, "api.acme.test", target), "", ErrAmbiguousPath)
	}

	built := []url.URL{
		{Path: ""},
		{Path: "*"},
		{Path: "orders"},
		{Path: "/orders\x00"},
		{Path: "/orders\n"},
		{Path: "/orders/../admin"},
		{Path: "/orders/1", RawPath: "/orders%2f1"},
		{Opaque: "orders"},
	}
	for i := range built {
		check(t, rt, &http.Request{Host: "api.acme.test", URL: &built[i]}, "", ErrAmbiguousPath)
	}
}

func TestS01_ServerParsedRequest(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://api.acme.test/orders/%2e%2e/admin", nil)
	check(t, newRouter(t), r, "", ErrAmbiguousPath)
}

func TestS01_New(t *testing.T) {
	bad := map[string][]config.Route{
		"duplicate": {{Host: "a.test", PathPrefix: "/x"}, {Host: "A.test.", PathPrefix: "/x/"}},
		"no host":   {{PathPrefix: "/"}},
		"no prefix": {{Host: "a.test"}},
		"dots":      {{Host: "a.test", PathPrefix: "/a/.."}},
	}
	for name, routes := range bad {
		if _, err := New(routes); err == nil {
			t.Errorf("%s: New succeeded, want error", name)
		}
	}
}

func TestS01_NewCopiesInput(t *testing.T) {
	backend := &url.URL{Scheme: "http", Host: "127.0.0.1:9001"}
	routes := []config.Route{{ID: "a", Host: "a.test", PathPrefix: "/x", Backend: backend}}
	rt, err := New(routes)
	if err != nil {
		t.Fatal(err)
	}
	routes[0] = config.Route{ID: "changed", Host: "b.test", PathPrefix: "/y"}
	backend.Host = "evil.test"

	route, err := rt.Match(request(t, "a.test", "/x"))
	if err != nil {
		t.Fatal(err)
	}
	if route.ID != "a" || route.Backend.Host != "127.0.0.1:9001" {
		t.Errorf("route = %q backend %q, caller changes leaked in", route.ID, route.Backend.Host)
	}
}

// Run with -race: it fails if Match writes to shared state.
func TestS01_Concurrent(t *testing.T) {
	rt := newRouter(t)
	r := request(t, "API.acme.test:80", "/orders/special/1")
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			for range 200 {
				if route, err := rt.Match(r); err != nil || route.ID != "special" {
					t.Errorf("Match = %v, %v", route, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func FuzzMatch(f *testing.F) {
	for _, seed := range [][3]string{
		{"api.acme.test", "/orders/1", ""},
		{"API.ACME.TEST.:80", "/orders-admin", ""},
		{"[::1]:8080", "/%252e%252e/x", ""},
		{"api.acme.test", "/a/..;/b", "/a/..%3b/b"},
		{"api.acme.test", "/orders/1", "/orders%2f1"},
		{"[", "%", "%zz"},
	} {
		f.Add(seed[0], seed[1], seed[2])
	}
	rt := newRouter(f)

	f.Fuzz(func(t *testing.T, host, path, rawPath string) {
		urls := []*url.URL{{Path: path, RawPath: rawPath}}
		if u, err := url.ParseRequestURI(path); err == nil {
			urls = append(urls, u)
		}
		for _, u := range urls {
			route, err := rt.Match(&http.Request{Host: host, URL: u})
			if err != nil {
				if route != nil || (!errors.Is(err, ErrNoRoute) && !errors.Is(err, ErrAmbiguousPath)) {
					t.Fatalf("route %v with error %v", route, err)
				}
				continue
			}
			checkHost(t, host, route)
			p := route.PathPrefix
			if p != "/" && u.Path != p && !strings.HasPrefix(u.Path, p+"/") {
				t.Fatalf("path %q matched prefix %q", u.Path, p)
			}
			checkNoDotSegments(t, u.Path)
			checkNoDotSegments(t, u.EscapedPath())
		}
	})
}

// checkHost and checkNoDotSegments deliberately do not reuse the router's own
// helpers.
func checkHost(t *testing.T, host string, route *config.Route) {
	t.Helper()
	name, _, err := net.SplitHostPort(host)
	if err != nil {
		name = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	name = strings.TrimSuffix(name, ".")
	if ip := net.ParseIP(name); ip != nil {
		name = ip.String()
	}
	if !strings.EqualFold(name, route.Host) {
		t.Fatalf("host %q matched route host %q", host, route.Host)
	}
}

func checkNoDotSegments(t *testing.T, path string) {
	t.Helper()
	for {
		for _, segment := range strings.FieldsFunc(path, func(c rune) bool { return c == '/' || c == '\\' }) {
			if name, _, _ := strings.Cut(segment, ";"); name == "." || name == ".." {
				t.Fatalf("matched a path with a dot segment: %q", path)
			}
		}
		next, err := url.PathUnescape(path)
		if err != nil || next == path {
			return
		}
		path = next
	}
}
