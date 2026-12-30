package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apikey"
	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/ratelimit"
	"github.com/Jason-Lukose/secure-api-gateway/internal/server"
)

// fakeTokens accepts one token per tenant: "<tenant>-token".
type fakeTokens struct{ err error }

func (f fakeTokens) Verify(_ context.Context, t config.Tenant, raw string) (identity.Client, error) {
	if f.err != nil {
		return identity.Client{}, f.err
	}
	if raw != t.ID+"-token" {
		return identity.Client{}, fmt.Errorf("%w: test", identity.ErrInvalid)
	}
	return identity.Client{Tenant: t.ID, ID: "token-client", Scopes: []string{"orders:read"}, Method: identity.MethodToken}, nil
}

type fixture struct {
	gw       *Gateway
	snap     *config.Snapshot
	key      apikey.New // acme's, with orders:read
	lookups  atomic.Int32
	received chan http.Header // what the backend saw
	logs     syncBuffer
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func newFixture(t *testing.T, edit func(*fixture, *Deps)) *fixture {
	t.Helper()
	f := &fixture{received: make(chan http.Header, 100)}
	backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { f.received <- r.Header }))
	t.Cleanup(backend.Close)
	u, _ := url.Parse(backend.URL)
	var err error
	if f.key, err = apikey.Generate(); err != nil {
		t.Fatal(err)
	}
	route := func(id, tenant, host, prefix string, policy config.Policy, scopes ...string) config.Route {
		return config.Route{
			ID: id, Tenant: tenant, Host: host, PathPrefix: prefix, Policy: policy, Scopes: scopes, Backend: u, MaxBodyBytes: 1000,
			RateLimit: config.RateLimit{PerMinute: 60, Burst: 3}, RedisDown: config.RedisDownAuto,
			Timeouts: config.Timeouts{Connect: time.Second, FirstByte: time.Second, ResponseIdle: time.Second, Total: 5 * time.Second},
		}
	}
	f.snap = &config.Snapshot{
		Limits:  config.DefaultLimits(),
		Tenants: map[string]config.Tenant{"acme": {ID: "acme"}, "globex": {ID: "globex"}},
		Routes: []config.Route{
			route("orders", "acme", "api.acme.test", "/orders", config.PolicyProtected, "orders:read"),
			route("admin", "acme", "api.acme.test", "/admin", config.PolicyProtected, "orders:read", "admin"),
			route("open", "acme", "api.acme.test", "/open", config.PolicyPublic),
			route("globex", "globex", "api.globex.test", "/orders", config.PolicyProtected, "orders:read"),
		},
	}
	deps := testDeps(slog.New(slog.NewJSONHandler(&f.logs, nil)))
	deps.Tokens = fakeTokens{}
	deps.Keys = apikey.NewVerifier(func(_ context.Context, tenant, id string) (identity.KeyRecord, error) {
		f.lookups.Add(1)
		if tenant != "acme" || id != f.key.ID {
			return identity.KeyRecord{}, identity.ErrNotFound
		}
		return identity.KeyRecord{ID: id, Tenant: "acme", ClientID: "partner-1", Hash: f.key.Hash, Scopes: []string{"orders:read"}}, nil
	}, 10*time.Second)
	if edit != nil {
		edit(f, &deps)
	}
	if f.gw, err = New(f.snap, deps); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.gw.Close)
	return f
}

// do sends one request. headers alternate name and value; repeats are kept.
func (f *fixture) do(method, target string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	r.RemoteAddr = "203.0.113.9:1234"
	for i := 0; i < len(headers); i += 2 {
		r.Header[headers[i]] = append(r.Header[headers[i]], headers[i+1])
	}
	w := httptest.NewRecorder()
	f.gw.ServeHTTP(w, r)
	return w
}

const orders = "http://api.acme.test/orders/1"

func wantStatus(t *testing.T, w *httptest.ResponseRecorder, want int, code string) {
	t.Helper()
	if w.Code != want || !strings.Contains(w.Body.String(), code) {
		t.Fatalf("got %d %s, want %d %s", w.Code, w.Body, want, code)
	}
}

func TestS08_ProtectedRouteNeedsAValidCredential(t *testing.T) {
	f := newFixture(t, nil)
	w := f.do("GET", orders)
	wantStatus(t, w, 401, "missing_credential")
	if w.Header().Get("WWW-Authenticate") == "" {
		t.Error("401 without WWW-Authenticate")
	}
	wantStatus(t, f.do("GET", orders, "Authorization", "Basic YTpi"), 401, "missing_credential")
	wantStatus(t, f.do("GET", orders, "Authorization", "Bearer wrong"), 401, "invalid_credential")
	wantStatus(t, f.do("GET", orders, "X-Api-Key", "gwk_wrong"), 401, "invalid_credential")
	if len(f.received) != 0 {
		t.Fatal("a refused request reached the backend")
	}
	wantStatus(t, f.do("GET", orders, "Authorization", "bearer acme-token"), 200, "")
	wantStatus(t, f.do("GET", orders, "X-Api-Key", f.key.Plaintext), 200, "")
}

func TestS08_MissingScopeIsForbidden(t *testing.T) {
	f := newFixture(t, nil)
	wantStatus(t, f.do("GET", "http://api.acme.test/admin", "X-Api-Key", f.key.Plaintext), 403, "insufficient_scope")
	w := f.do("GET", "http://api.acme.test/admin", "Authorization", "Bearer acme-token")
	wantStatus(t, w, 403, "insufficient_scope")
	if got := w.Header().Get("WWW-Authenticate"); got != `Bearer error="insufficient_scope"` {
		t.Errorf("WWW-Authenticate = %q", got)
	}
	if len(f.received) != 0 {
		t.Fatal("reached the backend")
	}
}

func TestS08_MultipleCredentialsRejected(t *testing.T) {
	f := newFixture(t, nil)
	key, tok := f.key.Plaintext, "Bearer acme-token"
	for name, h := range map[string][]string{
		"key and token":    {"X-Api-Key", key, "Authorization", tok},
		"two keys":         {"X-Api-Key", key, "X-Api-Key", key},
		"two tokens":       {"Authorization", tok, "Authorization", tok},
		"other spelling":   {"X-Api-Key", key, "X_api_key", "someone-else"},
		"empty second key": {"X-Api-Key", key, "X-Api-Key", ""},
	} {
		t.Run(name, func(t *testing.T) { wantStatus(t, f.do("GET", orders, h...), 400, "multiple_credentials") })
	}
}

func TestS04_CredentialsAreNotForwarded(t *testing.T) {
	f := newFixture(t, nil)
	for name, h := range map[string][]string{
		"partner-1":    {"X-Api-Key", f.key.Plaintext},
		"token-client": {"Authorization", "Bearer acme-token"},
	} {
		h = append(h, "X-Gateway-Client", "admin", "X_gateway_scopes", "admin")
		wantStatus(t, f.do("GET", orders, h...), 200, "")
		got := <-f.received
		for n, v := range got {
			if joined := strings.Join(v, " "); strings.Contains(joined, f.key.Plaintext) || strings.Contains(joined, "acme-token") || strings.Contains(joined, "admin") {
				t.Errorf("backend received %s: %s", n, joined)
			}
		}
		if got.Get("X-Gateway-Tenant") != "acme" || got.Get("X-Gateway-Client") != name || got.Get("X-Gateway-Scopes") != "orders:read" || got.Get("X-Gateway-Auth-Method") == "" {
			t.Errorf("identity headers: %v", got)
		}
	}
	// A public route has no verified caller, so it must not claim one.
	// An API key sent by habit must not leak there either.
	wantStatus(t, f.do("GET", "http://api.acme.test/open", "X-Gateway-Client", "admin", "X-Api-Key", f.key.Plaintext, "X_api.key", "k", "Authorization", "Basic own"), 200, "")
	got := <-f.received
	if got.Get("X-Gateway-Client") != "" {
		t.Error("public route forwarded a caller's identity header")
	}
	for n := range got {
		if strings.Contains(strings.ToLower(n), "api") {
			t.Errorf("public route forwarded %s", n)
		}
	}
	if got.Get("Authorization") != "Basic own" {
		t.Error("the backend's own sign-in was removed")
	}
}

func TestS13_KeyFromAnotherTenantRejected(t *testing.T) {
	f := newFixture(t, nil)
	wantStatus(t, f.do("GET", orders, "X-Api-Key", f.key.Plaintext), 200, "")
	wantStatus(t, f.do("GET", "http://api.globex.test/orders", "X-Api-Key", f.key.Plaintext), 401, "invalid_credential")
	wantStatus(t, f.do("GET", "http://api.globex.test/orders", "Authorization", "Bearer acme-token"), 401, "invalid_credential")
}

type brokenKeys struct{}

func (brokenKeys) Verify(context.Context, string, string) (identity.Client, string, error) {
	return identity.Client{Tenant: "globex", ID: "x", Scopes: []string{"orders:read"}}, "", nil
}

// Even if a checker returned another tenant's client, the pipeline refuses it.
func TestS13_PipelineChecksTheTenantAgain(t *testing.T) {
	f := newFixture(t, func(_ *fixture, d *Deps) { d.Keys = brokenKeys{} })
	wantStatus(t, f.do("GET", orders, "X-Api-Key", "k"), 401, "invalid_credential")
}

func TestS10_FailedAttemptsAreLimited(t *testing.T) {
	f := newFixture(t, nil)
	known := f.key.Plaintext
	wantStatus(t, f.do("GET", orders, "X-Api-Key", known), 200, "")
	var last *httptest.ResponseRecorder
	for range 200 {
		other, err := apikey.Generate()
		if err != nil {
			t.Fatal(err)
		}
		last = f.do("GET", orders, "X-Api-Key", other.Plaintext)
	}
	wantStatus(t, last, 429, "rate_limited")
	if last.Header().Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	if n := int(f.lookups.Load()); n > failureLimit.Burst+5 {
		t.Errorf("200 guesses caused %d database lookups", n)
	}
	// Someone behind the same address whose key is already known is not affected.
	if w := f.do("GET", orders, "X-Api-Key", known); w.Code != 200 {
		t.Errorf("a neighbour's guesses locked out a known key: %d", w.Code)
	}
	// Tokens share the block.
	wantStatus(t, f.do("GET", orders, "Authorization", "Bearer guess"), 429, "rate_limited")
	// Another address is not affected.
	r := httptest.NewRequest("GET", orders, nil)
	r.RemoteAddr = "203.0.113.10:1"
	r.Header.Set("X-Api-Key", f.key.Plaintext)
	w := httptest.NewRecorder()
	f.gw.ServeHTTP(w, r)
	wantStatus(t, w, 200, "")
}

func TestS14_RateLimitIsPerClientAndRoute(t *testing.T) {
	f := newFixture(t, nil)
	for range 3 {
		wantStatus(t, f.do("GET", orders, "X-Api-Key", f.key.Plaintext), 200, "")
	}
	w := f.do("GET", orders, "X-Api-Key", f.key.Plaintext)
	wantStatus(t, w, 429, "rate_limited")
	if got := w.Header().Get("Retry-After"); got != "1" {
		t.Errorf("S-15: Retry-After = %q, want 1", got)
	}
	wantStatus(t, f.do("GET", orders, "Authorization", "Bearer acme-token"), 200, "") // another client
	for range 3 {
		wantStatus(t, f.do("GET", "http://api.acme.test/open"), 200, "")
	}
	wantStatus(t, f.do("GET", "http://api.acme.test/open"), 429, "rate_limited")
}

type downLimiter struct{}

func (downLimiter) Allow(context.Context, ratelimit.Key, config.RateLimit, config.RedisDown, bool) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, ratelimit.ErrUnavailable
}

func TestS16_UncheckableRequestsAreRefused(t *testing.T) {
	f := newFixture(t, func(_ *fixture, d *Deps) { d.Limiter = downLimiter{} })
	wantStatus(t, f.do("GET", orders, "X-Api-Key", f.key.Plaintext), 503, "temporarily_unavailable")
	f = newFixture(t, func(_ *fixture, d *Deps) {
		d.Tokens = fakeTokens{err: fmt.Errorf("%w: %w", identity.ErrUnavailable, errors.New("dial 10.0.0.1"))}
	})
	w := f.do("GET", orders, "Authorization", "Bearer x")
	wantStatus(t, w, 503, "temporarily_unavailable")
	if strings.Contains(w.Body.String(), "10.0.0.1") {
		t.Error("response reveals internal details")
	}
	if len(f.received) != 0 {
		t.Fatal("reached the backend")
	}
}

func TestS11_ProtectedRouteNeedsItsCheckers(t *testing.T) {
	f := newFixture(t, nil)
	if _, err := New(f.snap, testDeps(slog.New(slog.DiscardHandler))); err == nil {
		t.Fatal("started without a way to check credentials")
	}
}

func TestS29_LogSaysWhoAndWhyButNeverTheCredential(t *testing.T) {
	f := newFixture(t, nil)
	f.do("GET", orders, "X-Api-Key", f.key.Plaintext)
	f.do("GET", orders, "X-Api-Key", f.key.Plaintext[:len(f.key.Plaintext)-1]+"~")
	f.do("GET", orders, "Authorization", "Bearer secret-token")
	logs := f.logs.String()
	for _, want := range []string{`"client":"partner-1"`, `"key_id":"` + f.key.ID, `"reason":"invalid credential`} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %s", want)
		}
	}
	secret := f.key.Plaintext[strings.LastIndex(f.key.Plaintext, "_")+1:]
	for _, bad := range []string{secret[:20], "secret-token"} {
		if strings.Contains(logs, bad) {
			t.Errorf("log contains a credential: %s", logs)
		}
	}
}

func TestReload_SwitchesRoutesAndKeepsOldOnesOnError(t *testing.T) {
	f := newFixture(t, nil)
	next := *f.snap
	next.Routes = append([]config.Route(nil), f.snap.Routes...)
	next.Routes[2].PathPrefix = "/moved"
	if err := f.gw.Update(&next); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, f.do("GET", "http://api.acme.test/open"), 404, "no_route")
	wantStatus(t, f.do("GET", "http://api.acme.test/moved"), 200, "")

	bad := next
	bad.Routes = append([]config.Route(nil), next.Routes...)
	bad.Routes[0].Scopes = nil
	if err := f.gw.Update(&bad); err == nil {
		t.Fatal("accepted a protected route without scopes")
	}
	wantStatus(t, f.do("GET", "http://api.acme.test/moved"), 200, "")
}

func TestCallerGroup(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1:80": "192.0.2.1", "[::ffff:192.0.2.1]:80": "192.0.2.1",
		"[2001:db8:1:2:3::4]:80": "2001:db8:1:2::/64", "[fe80::1%en0]:80": "fe80::/64",
	} {
		if got := server.CallerGroup(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestS14_RefusedScopesCountTowardsTheLimit(t *testing.T) {
	f := newFixture(t, nil)
	for range 3 {
		wantStatus(t, f.do("GET", "http://api.acme.test/admin", "X-Api-Key", f.key.Plaintext), 403, "insufficient_scope")
	}
	wantStatus(t, f.do("GET", "http://api.acme.test/admin", "X-Api-Key", f.key.Plaintext), 429, "rate_limited")
}

type sameName struct{}

func (sameName) Verify(context.Context, config.Tenant, string) (identity.Client, error) {
	return identity.Client{Tenant: "acme", ID: "partner-1", Scopes: []string{"orders:read"}, Method: identity.MethodToken}, nil
}

func TestS14_SameNameInKeysAndTokensIsTwoClients(t *testing.T) {
	f := newFixture(t, func(_ *fixture, d *Deps) { d.Tokens = sameName{} })
	for range 4 {
		f.do("GET", orders, "Authorization", "Bearer x")
	}
	wantStatus(t, f.do("GET", orders, "Authorization", "Bearer x"), 429, "rate_limited")
	wantStatus(t, f.do("GET", orders, "X-Api-Key", f.key.Plaintext), 200, "")
}

func TestS10_UncheckableAttemptsAreLimited(t *testing.T) {
	f := newFixture(t, func(_ *fixture, d *Deps) { d.Tokens = fakeTokens{err: identity.ErrUnavailable} })
	counts := map[int]int{}
	for range 300 {
		counts[f.do("GET", orders, "Authorization", "Bearer junk").Code]++
	}
	if counts[429] < 150 || counts[503] < uncheckedLimit.Burst {
		t.Errorf("statuses %v", counts)
	}
}

// net/http reads a slow body before it sends a refusal, so the time to write must
// be longer than the time to wait for that body.
func TestS02_RefusalOutlivesASlowBody(t *testing.T) {
	f := newFixture(t, nil)
	if p := f.gw.current.Load(); p.refusalTimeout < f.snap.Limits.BodyIdleTimeout+time.Second {
		t.Errorf("refusal timeout %v, body timeout %v", p.refusalTimeout, f.snap.Limits.BodyIdleTimeout)
	}
}

func TestS10_BadTokensAloneBlockTheAddress(t *testing.T) {
	f := newFixture(t, nil)
	counts := map[int]int{}
	for range 100 {
		counts[f.do("GET", orders, "Authorization", "Bearer guess").Code]++
	}
	if counts[401] > failureLimit.Burst+5 || counts[401]+counts[429] != 100 {
		t.Errorf("statuses %v, want about %d refusals and then 429", counts, failureLimit.Burst)
	}
}

type nameless struct{}

func (nameless) Verify(context.Context, config.Tenant, string) (identity.Client, error) {
	return identity.Client{Tenant: "acme", Scopes: []string{"orders:read"}, Method: identity.MethodToken}, nil
}

// Nameless clients would all share one limit, and the backend could not tell them apart.
func TestS08_ClientWithoutANameIsRefused(t *testing.T) {
	f := newFixture(t, func(_ *fixture, d *Deps) { d.Tokens = nameless{} })
	wantStatus(t, f.do("GET", orders, "Authorization", "Bearer x"), 401, "invalid_credential")
	if len(f.received) != 0 {
		t.Error("the request reached the backend")
	}
}

func TestS11_ProtectedRouteNeedsItsTenant(t *testing.T) {
	f := newFixture(t, nil)
	delete(f.snap.Tenants, "globex")
	if err := f.gw.Update(f.snap); err == nil {
		t.Error("loaded a protected route whose tenant does not exist")
	}
}

func TestS10_BlockedListIsBounded(t *testing.T) {
	a := newAuthenticator(Deps{})
	for i := range maxBlocked + 100 {
		a.block(fmt.Sprint("a", i), time.Hour)
	}
	if n := len(a.blocked); n != maxBlocked {
		t.Errorf("%d addresses remembered, want %d", n, maxBlocked)
	}
	// Entries that have ended make room.
	for k := range a.blocked {
		a.blocked[k] = time.Now().Add(-time.Second)
	}
	a.block("new", time.Hour)
	if len(a.blocked) != 1 || a.blockedFor("new") <= 0 {
		t.Errorf("%d addresses remembered after all others ended", len(a.blocked))
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error { d.deadline = t; return nil }

// A connection keeps the write deadline of its previous request. If that one has
// passed, a refusal would be cut off.
func TestS02_RefusalReplacesTheOldWriteDeadline(t *testing.T) {
	f := newFixture(t, nil)
	for _, target := range []string{orders, "http://api.acme.test/nowhere"} {
		w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder(), deadline: time.Now().Add(-time.Minute)}
		start := time.Now()
		f.gw.ServeHTTP(w, httptest.NewRequest("GET", target, nil))
		if want := start.Add(f.gw.current.Load().refusalTimeout); w.deadline.Before(want) {
			t.Errorf("%s (%d): write deadline %v, want at least %v", target, w.Code, w.deadline, want)
		}
	}
}
