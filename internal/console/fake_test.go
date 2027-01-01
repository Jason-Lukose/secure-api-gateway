package console

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

const (
	consoleURL   = "http://localhost:8090" // tests reach it without listening there
	testClient   = "console-local"
	testPassword = "local-console-only" // of the OpenID Connect client
)

var (
	acmeAdmin  = Principal{Tenant: "acme", UserID: "usr_1", Email: "admin@acme.test", Role: Admin}
	acmeViewer = Principal{Tenant: "acme", UserID: "usr_2", Email: "viewer@acme.test", Role: Viewer}
	globex     = Principal{Tenant: "globex", UserID: "usr_3", Email: "admin@globex.test", Role: Admin}
)

// fakeStore answers with fixed data and records what it was asked.
type fakeStore struct {
	mu       sync.Mutex
	invited  map[string]Principal // by email
	sessions map[[32]byte]Principal
	logins   []Login
	changes  []Change
	asked    []any // arguments of the latest call
	deadline time.Duration
	err      error // returned by everything but sessions
	down     error // returned by the session calls

	routes     []config.Route
	keys       []identity.KeyRecord
	endpoints  []webhook.Endpoint
	deliveries []webhook.Delivery
	audit      []AuditEntry
}

func newFakeStore() *fakeStore {
	at := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	s := &fakeStore{invited: map[string]Principal{}, sessions: map[[32]byte]Principal{}}
	for _, p := range []Principal{acmeAdmin, acmeViewer, globex} {
		s.invited[p.Email] = p
	}
	s.keys = []identity.KeyRecord{{ID: "k1", Tenant: "acme", ClientID: "shop", Scopes: []string{"orders:read"}, CreatedAt: at}}
	for _, id := range []string{"we_3", "we_2", "we_1"} {
		s.endpoints = append(s.endpoints, webhook.Endpoint{
			ID: id, Tenant: "acme", ClientID: "shop", URL: "https://shop.example/hook", EventTypes: []string{"order.paid"},
			Disabled: webhook.DisabledFailing, FailingSince: at, CreatedAt: at,
		})
	}
	s.deliveries = []webhook.Delivery{
		{ID: "dlv_2", ClientID: "shop", EventID: "evt_1", EventType: "order.paid", EndpointID: "we_1", State: webhook.Pending, NextAttemptAt: at, CreatedAt: at},
		{ID: "dlv_1", ClientID: "shop", EventID: "evt_1", EventType: "order.paid", EndpointID: "we_1", State: webhook.Failed, Attempts: 2, CreatedAt: at},
	}
	s.audit = []AuditEntry{
		{ID: 12, At: at, Actor: "admin@acme.test", Action: "key.create", Target: "k1", Details: map[string]any{"client": "shop"}, RequestID: "R1"},
		{ID: 11, At: at, Actor: "operator:jo", Action: "user.invite", Target: "usr_2"},
		{ID: 9, At: at, Actor: "operator:jo", Action: "user.invite", Target: "usr_1"},
	}
	return s
}

func (s *fakeStore) note(ctx context.Context, args ...any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = args
	if d, ok := ctx.Deadline(); ok {
		s.deadline = time.Until(d)
	}
	for _, a := range args {
		if c, ok := a.(Change); ok {
			s.changes = append(s.changes, c)
		}
	}
	return s.err
}

func (s *fakeStore) SignIn(_ context.Context, l Login, session [32]byte) (Principal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logins = append(s.logins, l)
	p, ok := s.invited[l.Email]
	if !ok {
		return Principal{}, ErrNotInvited
	}
	s.sessions[session] = p
	return p, s.down
}

func (s *fakeStore) Session(_ context.Context, session [32]byte) (Principal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down != nil {
		return Principal{}, s.down
	}
	p, ok := s.sessions[session]
	if !ok {
		return Principal{}, ErrNoSession
	}
	return p, nil
}

func (s *fakeStore) SignOut(_ context.Context, session [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down != nil {
		return s.down
	}
	delete(s.sessions, session)
	return nil
}

func (s *fakeStore) Users(ctx context.Context, tenant string) ([]User, error) {
	return []User{{ID: "usr_1", Email: "admin@acme.test", Role: Admin, SignedIn: true}}, s.note(ctx, tenant)
}
func (s *fakeStore) Hosts(ctx context.Context, tenant string) ([]string, error) {
	return []string{"api.acme.test"}, s.note(ctx, tenant)
}
func (s *fakeStore) Routes(ctx context.Context, tenant string) ([]config.Route, error) {
	return s.routes, s.note(ctx, tenant)
}
func (s *fakeStore) CreateRoute(ctx context.Context, c Change, r config.Route) error {
	return s.note(ctx, c, r)
}
func (s *fakeStore) UpdateRoute(ctx context.Context, c Change, r config.Route) error {
	return s.note(ctx, c, r)
}
func (s *fakeStore) DeleteRoute(ctx context.Context, c Change, id string) error {
	return s.note(ctx, c, id)
}
func (s *fakeStore) Clients(ctx context.Context, tenant string) ([]Client, error) {
	return []Client{{ID: "shop"}, {ID: "old", DisabledAt: time.Now()}}, s.note(ctx, tenant)
}
func (s *fakeStore) CreateClient(ctx context.Context, c Change, id string) error {
	return s.note(ctx, c, id)
}
func (s *fakeStore) SetClientEnabled(ctx context.Context, c Change, id string, on bool) error {
	return s.note(ctx, c, id, on)
}
func (s *fakeStore) Keys(ctx context.Context, tenant string) ([]identity.KeyRecord, error) {
	return s.keys, s.note(ctx, tenant)
}
func (s *fakeStore) CreateKey(ctx context.Context, c Change, k identity.KeyRecord) error {
	err := s.note(ctx, c, k)
	if err == nil {
		s.keys = append(s.keys, k)
	}
	return err
}
func (s *fakeStore) RevokeKey(ctx context.Context, c Change, id string) error {
	return s.note(ctx, c, id)
}
func (s *fakeStore) Endpoints(ctx context.Context, tenant string, p webhook.Page) ([]webhook.Endpoint, error) {
	l := s.endpoints
	for i, e := range l {
		if e.ID == p.After.ID && e.CreatedAt.Equal(p.After.CreatedAt) {
			l = l[i+1:]
			break
		}
	}
	return l[:min(len(l), p.Limit)], s.note(ctx, tenant, p)
}
func (s *fakeStore) SetEndpointEnabled(ctx context.Context, c Change, id string, on bool) (webhook.Endpoint, error) {
	return s.endpoints[0], s.note(ctx, c, id, on)
}
func (s *fakeStore) DeleteEndpoint(ctx context.Context, c Change, id string) error {
	return s.note(ctx, c, id)
}
func (s *fakeStore) Deliveries(ctx context.Context, tenant string, f webhook.DeliveryFilter, p webhook.Page) ([]webhook.Delivery, error) {
	return s.deliveries[:min(len(s.deliveries), p.Limit)], s.note(ctx, tenant, f, p)
}
func (s *fakeStore) Delivery(ctx context.Context, tenant, id string) (webhook.Delivery, []webhook.Attempt, error) {
	return s.deliveries[0], []webhook.Attempt{
		{Number: 1, Finished: true, StatusCode: 500, Outcome: webhook.OutcomeStatus, Duration: 20 * time.Millisecond},
		{Number: 2, Finished: true, StatusCode: 200}, {Number: 3},
	}, s.note(ctx, tenant, id)
}
func (s *fakeStore) Replay(ctx context.Context, c Change, id string) (webhook.Delivery, error) {
	return s.deliveries[0], s.note(ctx, c, id)
}
func (s *fakeStore) Audit(ctx context.Context, tenant string, before int64, limit int) ([]AuditEntry, error) {
	var out []AuditEntry
	for _, e := range s.audit {
		if (before == 0 || e.ID < before) && len(out) < limit {
			out = append(out, e)
		}
	}
	return out, s.note(ctx, tenant, before, limit)
}
func (s *fakeStore) Traffic(ctx context.Context, tenant, route string, r Range) ([]TrafficPoint, error) {
	return []TrafficPoint{{At: r.From, Requests: 3, Errors: 1, P50: 1.5, P95: 9}, {At: r.From.Add(r.Step)}}, s.note(ctx, tenant, route, r)
}
func (s *fakeStore) WebhookStats(ctx context.Context, tenant string, r Range) ([]WebhookPoint, error) {
	return []WebhookPoint{{At: r.From, Succeeded: 1}}, s.note(ctx, tenant, r)
}

// fakeIDP is an identity provider that checks what a real one checks: the client's
// secret, the redirect address, PKCE, and that a code is used once.
type fakeIDP struct {
	*httptest.Server
	key *rsa.PrivateKey

	mu     sync.Mutex
	down   bool
	codes  map[string]url.Values // the authorization request for each unused code
	issued []string              // codes and ID tokens, which must not reach a log
	email  string
	found  func(map[string]any)                              // changes the discovery document
	claims func(jwt.MapClaims)                               // changes the claims
	sign   func(jwt.MapClaims) (string, error)               // replaces the signature
	token  func(w http.ResponseWriter, r *http.Request) bool // true: it answered
}

var idpKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func newIDP(t *testing.T) *fakeIDP {
	p := &fakeIDP{key: idpKey(), codes: map[string]url.Values{}, email: "admin@acme.test"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		if p.down {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		doc := map[string]any{
			"issuer": p.URL, "authorization_endpoint": p.URL + "/auth", "token_endpoint": p.URL + "/token", "jwks_uri": p.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256", "HS256", "none"},
		}
		if p.found != nil {
			p.found(doc)
		}
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		b64 := base64.RawURLEncoding.EncodeToString
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{
			"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
			"n": b64(p.key.N.Bytes()), "e": b64(big.NewInt(int64(p.key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("client_id") != testClient ||
			q.Get("redirect_uri") != consoleURL+"/auth/callback" || q.Get("state") == "" || q.Get("nonce") == "" {
			http.Error(w, "bad authorization request", http.StatusBadRequest)
			return
		}
		code := "code-" + rand.Text()
		p.mu.Lock()
		p.codes[code], p.issued = q, append(p.issued, code)
		p.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	})
	mux.HandleFunc("/token", p.exchange)
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

func (p *fakeIDP) exchange(w http.ResponseWriter, r *http.Request) {
	if p.token != nil && p.token(w, r) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	id, secret, _ := r.BasicAuth()
	code := r.PostFormValue("code")
	asked, ok := p.codes[code]
	delete(p.codes, code)
	sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	w.Header().Set("Content-Type", "application/json")
	if !ok || id != testClient || secret != testPassword || r.PostFormValue("redirect_uri") != asked.Get("redirect_uri") ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != asked.Get("code_challenge") {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"a_code": code, "error": "invalid_grant"})
		return
	}
	claims := jwt.MapClaims{
		"iss": p.URL, "aud": testClient, "sub": "sub-" + p.email, "email": p.email, "email_verified": true,
		"nonce": asked.Get("nonce"), "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
	}
	if p.claims != nil {
		p.claims(claims)
	}
	sign := p.sign
	if sign == nil {
		sign = signWith(jwt.SigningMethodRS256, p.key)
	}
	token, err := sign(claims)
	if err != nil {
		panic(err)
	}
	p.issued = append(p.issued, token)
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "opaque-access", "token_type": "Bearer", "id_token": token})
}

func signWith(m jwt.SigningMethod, key any) func(jwt.MapClaims) (string, error) {
	return func(c jwt.MapClaims) (string, error) {
		t := jwt.NewWithClaims(m, c)
		t.Header["kid"] = "k1"
		return t.SignedString(key)
	}
}

type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type fixture struct {
	t     *testing.T
	store *fakeStore
	idp   *fakeIDP
	logs  *logBuffer
	app   *app
	srv   *httptest.Server
}

func newFixture(t *testing.T) *fixture { return newFixtureWith(t, nil) }

func newFixtureWith(t *testing.T, static fs.FS) *fixture {
	t.Helper()
	f := &fixture{t: t, store: newFakeStore(), idp: newIDP(t), logs: &logBuffer{}}
	f.serve(Config{URL: consoleURL, Issuer: f.idp.URL, ClientID: testClient, ClientSecret: testPassword, Static: static})
	return f
}

func (f *fixture) serve(cfg Config) {
	f.t.Helper()
	log := slog.New(slog.NewJSONHandler(f.logs, nil))
	h, err := New(f.t.Context(), cfg, f.store, log)
	if err != nil {
		f.t.Fatal(err)
	}
	f.app = h.(*app)
	f.srv = httptest.NewServer(observe.Middleware(log, noop.NewTracerProvider(), h, nil))
	f.t.Cleanup(f.srv.Close)
}

// secureJar treats http://localhost as browsers do: Secure cookies work there.
type secureJar struct{ *cookiejar.Jar }

func https(u *url.URL) *url.URL {
	v := *u
	v.Scheme = "https"
	return &v
}
func (j secureJar) SetCookies(u *url.URL, c []*http.Cookie) { j.Jar.SetCookies(https(u), c) }
func (j secureJar) Cookies(u *url.URL) []*http.Cookie       { return j.Jar.Cookies(https(u)) }

// browser returns a client with its own cookies. It does not follow redirects.
func (f *fixture) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Jar:           secureJar{jar},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "localhost:8090" {
				addr = f.srv.Listener.Addr().String()
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}},
	}
}

type response struct {
	*http.Response
	body string
}

func (r response) object() map[string]any {
	var v map[string]any
	_ = json.Unmarshal([]byte(r.body), &v)
	return v
}

func (r response) code() string {
	e, _ := r.object()["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

func (f *fixture) send(c *http.Client, method, target, body string, headers ...string) response {
	f.t.Helper()
	if strings.HasPrefix(target, "/") {
		target = consoleURL + target
	}
	req, err := http.NewRequestWithContext(f.t.Context(), method, target, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i < len(headers); i += 2 {
		if headers[i] == "Host" {
			req.Host = headers[i+1]
			continue
		}
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := c.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	var b bytes.Buffer
	if _, err := b.ReadFrom(res.Body); err != nil {
		f.t.Fatal(err)
	}
	out := response{res, b.String()}
	if strings.HasPrefix(target, consoleURL+"/api/") && res.StatusCode >= 400 && method != http.MethodHead {
		checkDocumented(f.t, out)
	}
	return out
}

// session opens a session in the store and returns its Cookie header.
func (f *fixture) session(p Principal) string {
	value, hash := newSession()
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	f.store.sessions[hash] = p
	return sessionCookie + "=" + value
}

// api calls the admin API as p. An empty Principal sends no cookie.
func (f *fixture) api(p Principal, method, path, body string, headers ...string) response {
	f.t.Helper()
	if p.UserID != "" {
		headers = append(headers, "Cookie", f.session(p))
	}
	return f.send(f.browser(), method, apiBase+path, body, headers...)
}

func (f *fixture) changes() int {
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	return len(f.store.changes)
}
