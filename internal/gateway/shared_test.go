package gateway

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

// One request to a route that leads back to the gateway must not go round until
// every connection is used.
func TestT85_LoopStopsAtOnce(t *testing.T) {
	var gw atomic.Pointer[Gateway]
	var seen atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seen.Add(1) > 20 {
			w.WriteHeader(http.StatusTeapot) // ends a loop that nothing else stopped
			return
		}
		gw.Load().ServeHTTP(w, r)
	}))
	defer srv.Close()
	self, _ := url.Parse(srv.URL)
	g, err := New(&config.Snapshot{Limits: config.DefaultLimits(), Routes: []config.Route{{
		ID: "loop", Tenant: "acme", Host: self.Hostname(), PathPrefix: "/", Policy: config.PolicyPublic, Backend: self, MaxBodyBytes: 1000,
		RateLimit: config.RateLimit{PerMinute: 100_000, Burst: 1000}, RedisDown: config.RedisDownAuto,
		Timeouts: config.Timeouts{Connect: time.Second, FirstByte: 5 * time.Second, ResponseIdle: 5 * time.Second, Total: 5 * time.Second},
	}}}, testDeps(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	gw.Store(g)
	res, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusLoopDetected || !strings.Contains(string(body), `"loop_detected"`) || seen.Load() != 2 {
		t.Errorf("status %d after %d passes: %s", res.StatusCode, seen.Load(), body)
	}
}

// Each company picks its own route IDs, so two may pick the same.
func TestT84_SameRouteIDInTwoTenants(t *testing.T) {
	f := newFixture(t, func(f *fixture, _ *Deps) {
		for i := range f.snap.Routes {
			r := &f.snap.Routes[i]
			if r.Tenant == "globex" {
				b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "globex") }))
				t.Cleanup(b.Close)
				r.ID, r.Policy, r.Scopes = "open", config.PolicyPublic, nil
				r.Backend, _ = url.Parse(b.URL)
			}
		}
	})
	if w := f.do("GET", "http://api.globex.test/orders"); w.Code != 200 || w.Body.String() != "globex" {
		t.Errorf("globex: %d %q", w.Code, w.Body)
	}
	if w := f.do("GET", open); w.Code != 200 || w.Body.String() != "" || len(f.received) != 1 {
		t.Errorf("acme: %d %q", w.Code, w.Body)
	}
}
