package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/platform"
	"github.com/Jason-Lukose/secure-api-gateway/internal/ratelimit"
)

const gatewayScopes = "gateway:events gateway:webhooks"

// scopeKeys accepts acme's keys only. A key is its scopes, so tests can pick them.
type scopeKeys struct{}

func (scopeKeys) Verify(_ context.Context, tenant, key string) (identity.Client, string, error) {
	if tenant != "acme" {
		return identity.Client{}, "", identity.ErrInvalid
	}
	return identity.Client{Tenant: tenant, ID: "partner-1", Scopes: strings.Fields(key), Method: identity.MethodAPIKey}, "k1", nil
}

type scopeTokens struct{}

func (scopeTokens) Verify(_ context.Context, t config.Tenant, raw string) (identity.Client, error) {
	return identity.Client{Tenant: t.ID, ID: "partner-1", Scopes: strings.Fields(raw), Method: identity.MethodToken}, nil
}

type recordingLimiter struct {
	Limiter
	keys   []ratelimit.Key
	limits []config.RateLimit
	downs  []config.RedisDown
	unsafe []bool
}

func (l *recordingLimiter) Allow(ctx context.Context, k ratelimit.Key, r config.RateLimit, d config.RedisDown, unsafe bool) (ratelimit.Decision, error) {
	l.keys, l.limits, l.downs, l.unsafe = append(l.keys, k), append(l.limits, r), append(l.downs, d), append(l.unsafe, unsafe)
	return l.Limiter.Allow(ctx, k, r, d, unsafe)
}

// api stands in for the webhook API.
type api struct {
	calls   []string
	clients []identity.Client
	read    int
	readErr error
}

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c, _ := identity.FromContext(r.Context())
	a.calls, a.clients = append(a.calls, r.Method+" "+r.URL.Path), append(a.clients, c)
	b, err := io.ReadAll(r.Body)
	a.read, a.readErr = len(b), err
	_, _ = io.WriteString(w, "platform")
}

// withAPI adds the API and a "/" route that would otherwise take its requests.
func withAPI(t *testing.T, edit func(*Deps)) (*fixture, *api) {
	t.Helper()
	a := &api{}
	f := newFixture(t, func(f *fixture, d *Deps) {
		all := f.snap.Routes[2]
		all.ID, all.PathPrefix = "all", "/"
		all.RateLimit = config.RateLimit{PerMinute: 6000, Burst: 1000}
		f.snap.Routes = append(f.snap.Routes, all)
		d.Keys, d.Tokens, d.Platform = scopeKeys{}, scopeTokens{}, a
		if edit != nil {
			edit(d)
		}
	})
	return f, a
}

const (
	eventsURL    = "http://api.acme.test/_gateway/v1/events"
	endpointsURL = "http://api.acme.test/_gateway/v1/webhook-endpoints"
)

func TestS11_PlatformAPINeedsItsScope(t *testing.T) {
	f, a := withAPI(t, nil)
	for _, tc := range []struct {
		method, url, scopes string
		want                int
	}{
		{"POST", eventsURL, "gateway:events", 200},
		{"POST", eventsURL, "gateway:webhooks orders:read", 403},
		{"POST", "http://api.acme.test/_gateway/v1/e%76ents", "gateway:webhooks", 403},
		{"POST", "http://api.acme.test/%5Fgateway/v1/events", "gateway:webhooks", 403},
		{"GET", eventsURL, "gateway:events", 403},
		{"POST", eventsURL + "/", "gateway:events", 403},
		{"GET", endpointsURL, "gateway:webhooks", 200},
		{"POST", endpointsURL, "gateway:webhooks", 200},
		{"GET", endpointsURL, "gateway:events", 403},
		{"POST", endpointsURL, "gateway:events orders:read", 403},
		{"DELETE", endpointsURL + "/we_1", "gateway:events", 403},
		{"GET", "http://api.acme.test/_gateway/v1/deliveries", "orders:read", 403},
		{"GET", "http://api.acme.test/_gateway", "orders:read", 403},
	} {
		before := len(a.calls)
		w := f.do(tc.method, tc.url, "X-Api-Key", tc.scopes)
		if w.Code != tc.want || (len(a.calls) > before) != (tc.want == 200) {
			t.Errorf("%s %s with %q: %d %s", tc.method, tc.url, tc.scopes, w.Code, w.Body)
		}
		if tc.want == 403 && !strings.Contains(w.Body.String(), "insufficient_scope") {
			t.Errorf("%s %s: %s", tc.method, tc.url, w.Body)
		}
	}
	if c := a.clients[0]; c.Tenant != "acme" || c.ID != "partner-1" {
		t.Errorf("the API was told the client is %+v", c)
	}
	wantStatus(t, f.do("GET", endpointsURL), 401, "missing_credential")
	// Another company's host does not accept this key.
	wantStatus(t, f.do("GET", "http://api.globex.test/_gateway/v1/deliveries", "X-Api-Key", gatewayScopes), 401, "invalid_credential")
	if len(f.received) != 0 {
		t.Fatal("reached a backend")
	}
}

func TestS11_PlatformAPIRefusesAccessTokens(t *testing.T) {
	f, a := withAPI(t, nil)
	for _, url := range []string{eventsURL, endpointsURL} {
		wantStatus(t, f.do("POST", url, "Authorization", "Bearer "+gatewayScopes), 403, "api_key_required")
	}
	if len(a.calls) != 0 {
		t.Fatal("a token reached the API")
	}
}

func TestS11_ReservedPrefixNeverReachesABackend(t *testing.T) {
	paths := []string{
		"/_gateway", "/_gateway/", "/_gateway/v1/events", "/_gateway/anything",
		"/_GATEWAY/v1/events", "/_Gateway", "/%5fgateway/v1", "/%5Fgateway", "/%255fgateway/v1", "/_%67ateway",
		"/_gateway%2Fv1", "/_gateway%2f..%2forders", "/%2F_gateway", "/_gateway%5Cv1",
		"/x/../_gateway/v1", "/x/%2e%2e/_gateway", "/_gateway/../x", "/_gateway/./x", "/./_gateway", "//_gateway/v1",
		"/_gateway;a=b/v1", "/_gateway%3Ba/v1", "/_gateway./v1", "/_gateway%20/v1", "/_gateway%00", "/_gateway/%252e%252e/x",
	}
	nilAPI := func(d *Deps) { d.Platform = nil }
	for name, edit := range map[string]func(*Deps){"with a database": nil, "without": nilAPI} {
		f, a := withAPI(t, edit)
		for _, path := range paths {
			for _, headers := range [][]string{nil, {"X-Api-Key", gatewayScopes}, {"Authorization", "Bearer " + gatewayScopes}} {
				w := f.do("POST", "http://api.acme.test"+path, headers...)
				if len(f.received) != 0 {
					<-f.received
					t.Errorf("%s: %s reached the backend (%d)", name, path, w.Code)
				}
				if edit != nil && w.Code != 404 && w.Code != 400 {
					t.Errorf("%s: %s: %d, want 404 or 400", name, path, w.Code)
				}
			}
		}
		if edit != nil && len(a.calls) != 0 {
			t.Error("called an API that is not there")
		}
		// Nothing else is taken.
		wantStatus(t, f.do("GET", "http://api.acme.test/_gatewayx"), 200, "")
		<-f.received
	}
	f, _ := withAPI(t, nilAPI)
	wantStatus(t, f.do("GET", endpointsURL), 404, "no_route")
	wantStatus(t, f.do("GET", "http://evil.test/_gateway/v1/events"), 404, "no_route")
}

func TestS11_RoutesCannotClaimTheReservedPrefix(t *testing.T) {
	f, _ := withAPI(t, nil)
	for _, prefix := range []string{"/_gateway", "/_gateway/v1", "/_Gateway/v1/events"} {
		next := *f.snap
		next.Routes = slices.Clone(f.snap.Routes)
		next.Routes[2].PathPrefix = prefix
		if err := f.gw.Update(&next); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("%s: %v", prefix, err)
		}
	}
}

func TestS11_PlatformAPINeedsItsCheckers(t *testing.T) {
	f := newFixture(t, nil)
	d := testDeps(slog.New(slog.DiscardHandler))
	d.Platform = http.NotFoundHandler()
	open := *f.snap
	open.Routes = open.Routes[2:3] // public only
	if _, err := New(&open, d); err == nil {
		t.Fatal("served the API without a way to check credentials")
	}
}

func TestS14_PlatformAPIHasItsOwnLimit(t *testing.T) {
	limiter := &recordingLimiter{Limiter: ratelimit.New(nil, 0)}
	f, a := withAPI(t, func(d *Deps) { d.Limiter = limiter })
	wantStatus(t, f.do("POST", eventsURL, "X-Api-Key", gatewayScopes), 200, "")
	wantStatus(t, f.do("GET", endpointsURL, "X-Api-Key", gatewayScopes), 200, "")
	want := ratelimit.Key{Tenant: "acme", Route: "_gateway", Subject: "api_key:partner-1"}
	if limiter.keys[0] != want || limiter.limits[0] != (config.RateLimit{PerMinute: 600, Burst: 60}) || limiter.downs[0] != config.RedisDownAuto {
		t.Errorf("%+v %+v %s", limiter.keys[0], limiter.limits[0], limiter.downs[0])
	}
	if !limiter.unsafe[0] || limiter.unsafe[1] {
		t.Errorf("unsafe = %v", limiter.unsafe)
	}
	// Refused requests count, and the handler is not reached once over.
	refused := 0
	for range 70 {
		if f.do("GET", endpointsURL, "X-Api-Key", "none").Code == 429 {
			refused++
		}
	}
	if refused < 10 {
		t.Errorf("%d of 70 refused by the limit", refused)
	}
	before := len(a.calls)
	wantStatus(t, f.do("GET", endpointsURL, "X-Api-Key", gatewayScopes), 429, "rate_limited")
	if len(a.calls) != before {
		t.Error("over the limit, but the API ran")
	}
}

func TestS10_PlatformAPICountsFailedAttempts(t *testing.T) {
	f, _ := withAPI(t, nil)
	var last *httptest.ResponseRecorder
	for range 40 {
		last = f.do("GET", "http://api.globex.test/_gateway/v1/deliveries", "X-Api-Key", "guess")
	}
	wantStatus(t, last, 429, "rate_limited")
}

func TestS02_PlatformAPIBodyIsCapped(t *testing.T) {
	f, a := withAPI(t, nil)
	// A real server: the body reader needs a connection it can set deadlines on.
	srv := httptest.NewServer(f.gw)
	defer srv.Close()
	send := func(body io.Reader) *httptest.ResponseRecorder {
		r, err := http.NewRequest("POST", srv.URL+"/_gateway/v1/events", body)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = "api.acme.test"
		r.Header.Set("X-Api-Key", gatewayScopes)
		res, err := srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		w := httptest.NewRecorder()
		w.Code = res.StatusCode
		_, _ = io.Copy(w.Body, res.Body)
		return w
	}
	wantStatus(t, send(strings.NewReader(strings.Repeat("a", 256<<10))), 200, "")
	if a.read != 256<<10 || a.readErr != nil {
		t.Fatalf("read %d, %v", a.read, a.readErr)
	}
	calls := len(a.calls)
	wantStatus(t, send(strings.NewReader(strings.Repeat("a", 256<<10+1))), 413, "body_too_large")
	if len(a.calls) != calls {
		t.Error("a declared body over the limit reached the API")
	}
	send(struct{ io.Reader }{strings.NewReader(strings.Repeat("a", 300<<10))}) // no declared length
	var tooLarge *http.MaxBytesError
	if !errors.As(a.readErr, &tooLarge) || a.read > 256<<10 {
		t.Errorf("chunked: read %d, %v", a.read, a.readErr)
	}
}

func TestS02_PlatformAPIUploadHasATotalLimit(t *testing.T) {
	old := platformUpload
	platformUpload = 300 * time.Millisecond
	defer func() { platformUpload = old }()
	f, a := withAPI(t, nil)
	srv := httptest.NewServer(f.gw)
	defer srv.Close()
	body, send := io.Pipe()
	go func() {
		for i := 0; i < 100; i++ { // 5 s in all, far under the idle limit each time
			if _, err := send.Write([]byte("a")); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		_ = send.Close()
	}()
	r, err := http.NewRequest("POST", srv.URL+"/_gateway/v1/events", body)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = "api.acme.test"
	r.Header.Set("X-Api-Key", gatewayScopes)
	start := time.Now()
	if res, err := srv.Client().Do(r); err == nil {
		_ = res.Body.Close()
	}
	_ = body.Close()
	srv.Close() // waits for the handler
	if took := time.Since(start); took > 3*time.Second || !errors.Is(a.readErr, os.ErrDeadlineExceeded) {
		t.Errorf("after %v: %v", took, a.readErr)
	}
}

func TestS02_PlatformAPIHasTimeToAnswer(t *testing.T) {
	f, _ := withAPI(t, nil)
	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	r := httptest.NewRequest("GET", endpointsURL, nil)
	r.Header.Set("X-Api-Key", gatewayScopes)
	start := time.Now()
	f.gw.ServeHTTP(w, r)
	if want := start.Add(platformUpload + platform.StoreTimeout + time.Second); w.deadline.Before(want) {
		t.Errorf("write deadline %v, want at least %v", w.deadline.Sub(start), want.Sub(start))
	}
}

func TestReload_PrefixStaysReservedOnNewHosts(t *testing.T) {
	f, a := withAPI(t, nil)
	next := *f.snap
	added := f.snap.Routes[4]
	added.ID, added.Host = "new", "new.acme.test"
	next.Routes = append(slices.Clone(f.snap.Routes), added)
	if err := f.gw.Update(&next); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, f.do("GET", "http://new.acme.test/_gateway/v1/deliveries", "X-Api-Key", gatewayScopes), 200, "platform")
	if len(a.calls) != 1 || len(f.received) != 0 {
		t.Error("not served by the API")
	}
}
