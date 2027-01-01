package console

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

const routeBody = `{"id":"orders","host":"API.acme.test","path_prefix":"/orders/","policy":"protected","scopes":["orders:read"],"backend":"https://orders.example.com"}`

func target(op operation) string { return strings.ReplaceAll(op.path, "{id}", "orders") }

func TestS12_ViewerCannotChangeAnything(t *testing.T) {
	f := newFixture(t)
	table := map[string]bool{}
	for _, op := range f.app.operations() {
		name := op.method + " " + op.path
		table[name] = true
		if (op.role == Viewer) != (op.method == "GET") || (op.role != Viewer && op.role != Admin) {
			t.Errorf("%s needs role %q", name, op.role)
		}
	}
	for _, name := range documentedOperations(t) {
		if !table[name] {
			t.Errorf("%s is not in the table", name)
		}
		method, path, _ := strings.Cut(name, " ")
		path = strings.ReplaceAll(path, "{id}", "orders")
		if res := f.api(Principal{}, method, path, "{}"); res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s without a session: %d", name, res.StatusCode)
		}
		for _, role := range []Role{"", "owner"} {
			p := acmeViewer
			p.Role = role
			if res := f.api(p, method, path, "{}"); res.StatusCode != http.StatusForbidden {
				t.Errorf("%s with role %q: %d", name, role, res.StatusCode)
			}
		}
		res := f.api(acmeViewer, method, path, "{}")
		if method == "GET" && res.StatusCode != http.StatusOK {
			t.Errorf("%s as viewer: %d %s", name, res.StatusCode, res.body)
		}
		if method != "GET" && res.code() != "forbidden" {
			t.Errorf("%s as viewer: %d %s", name, res.StatusCode, res.body)
		}
	}
	if n := f.changes(); n != 0 {
		t.Errorf("%d changes reached the store", n)
	}
	if allowed(Viewer, operation{method: "POST", role: Viewer}) || allowed(Admin, operation{method: "GET"}) {
		t.Error("a mistake in the table opens an operation")
	}
}

func TestS12_CrossSiteRequestRefused(t *testing.T) {
	f := newFixture(t)
	unsafe := []string{"POST /auth/logout"}
	for _, op := range f.app.operations() {
		if op.method != "GET" {
			unsafe = append(unsafe, op.method+" "+apiBase+target(op))
		}
	}
	cookie := f.session(acmeAdmin)
	for _, name := range unsafe {
		method, path, _ := strings.Cut(name, " ")
		for _, h := range [][]string{
			{"Sec-Fetch-Site", "cross-site"},
			{"Sec-Fetch-Site", "same-site"},
			{"Sec-Fetch-Site", "cross-site", "Origin", consoleURL},
			{"Origin", "https://evil.example"},
			{"Origin", "null"},
			{"Origin", "https://localhost:8090"}, // same host, other scheme
			{"Origin", "http://localhost:3000"},
			{"Host", "evil.example:8090", "Origin", "http://evil.example:8090"}, // DNS rebinding
			{"Host", "evil.example:8090"},
		} {
			res := f.send(f.browser(), method, path, routeBody, append(h, "Cookie", cookie)...)
			if res.StatusCode != http.StatusForbidden || res.code() != "forbidden" {
				t.Errorf("%s with %v: %d %s", name, h, res.StatusCode, res.body)
			}
		}
	}
	if n := f.changes(); n != 0 || len(f.store.sessions) != 1 {
		t.Errorf("%d changes, %d sessions", n, len(f.store.sessions))
	}
	res := f.api(acmeAdmin, "POST", "/clients", `{"id":"shop"}`, "Origin", consoleURL, "Sec-Fetch-Site", "same-origin")
	if res.StatusCode != http.StatusCreated {
		t.Errorf("from our own page: %d %s", res.StatusCode, res.body)
	}

	// Reading through another host name is refused as well; only probes may use one.
	if res := f.api(acmeAdmin, "GET", "/me", "", "Host", "127.0.0.1:8090"); res.StatusCode != http.StatusForbidden {
		t.Errorf("GET on another host: %d", res.StatusCode)
	}
	if res := f.send(f.browser(), "GET", "/healthz", "", "Host", "10.0.0.1"); res.StatusCode != http.StatusOK {
		t.Errorf("healthz: %d", res.StatusCode)
	}
	res = f.api(acmeAdmin, "OPTIONS", "/clients", "", "Origin", "https://evil.example", "Access-Control-Request-Method", "POST")
	for name := range res.Header {
		if strings.HasPrefix(name, "Access-Control-") {
			t.Errorf("CORS header %s", name)
		}
	}
}

func TestS13_TheTenantComesFromTheSession(t *testing.T) {
	f := newFixture(t)
	bodies := map[string]string{
		"/routes": routeBody, "/routes/{id}": routeBody, "/clients": `{"id":"shop"}`,
		"/keys": `{"client_id":"shop","scopes":["a"],"expires_at":null}`,
	}
	for _, op := range f.app.operations() {
		if op.path == "/me" {
			continue
		}
		f.store.asked = nil
		body := bodies[op.path]
		if op.method == "GET" {
			body = ""
		}
		res := f.api(globex, op.method, target(op), body, "X-Tenant", "acme")
		if res.StatusCode >= 300 || len(f.store.asked) == 0 {
			t.Errorf("%s %s: %d %s", op.method, op.path, res.StatusCode, res.body)
			continue
		}
		switch first := f.store.asked[0].(type) {
		case string:
			if first != "globex" {
				t.Errorf("%s %s asked for tenant %q", op.method, op.path, first)
			}
		case Change:
			if first.By != globex || first.RequestID == "" || first.RequestID != res.Header.Get("X-Request-Id") {
				t.Errorf("%s %s: change by %+v, request %q", op.method, op.path, first.By, first.RequestID)
			}
		}
		if f.store.deadline <= 0 || f.store.deadline > storeTimeout {
			t.Errorf("%s %s: store deadline %s", op.method, op.path, f.store.deadline)
		}
	}
	if res := f.api(globex, "POST", "/clients", `{"id":"shop","tenant":"acme"}`); res.StatusCode != http.StatusBadRequest {
		t.Errorf("tenant in the body: %d", res.StatusCode)
	}
}

func TestS27_StoreErrors(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{ErrNotFound, 404, "not_found"},
		{ErrExists, 409, "already_exists"},
		{ErrHost, 409, "host_not_assigned"},
		{ErrClientOff, 409, "client_disabled"},
		{ErrConflict, 409, "conflict"},
		{ErrNoSession, 401, "not_signed_in"},
		{ErrNotInvited, 403, "forbidden"},
		{&InvalidError{"x"}, 400, "invalid_request"},
		{errors.New("password=hunter2 refused"), 503, "unavailable"},
	} {
		f.store.err = fmt.Errorf("wrapped: %w", tc.err)
		if errors.As(tc.err, new(*InvalidError)) {
			f.store.err = tc.err
		}
		for _, op := range f.app.operations() {
			if op.path == "/me" || op.body {
				continue
			}
			res := f.api(acmeAdmin, op.method, target(op), "")
			if res.StatusCode != tc.status || res.code() != tc.code {
				t.Errorf("%s %s, %v: %d %s", op.method, op.path, tc.err, res.StatusCode, res.body)
			}
			if strings.Contains(res.body, "hunter2") {
				t.Errorf("the answer holds the cause: %s", res.body)
			}
		}
	}
	if !strings.Contains(f.logs.String(), "hunter2") {
		t.Error("the log does not hold the cause")
	}
	f.store.err, f.store.down = nil, errors.New("down")
	if res := f.api(acmeAdmin, "GET", "/me", ""); res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("session lookup failed: %d", res.StatusCode)
	}
}

func TestS27_UnknownPathsMethodsAndQueries(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/nothing", 404}, {"GET", "/keys/k1", 404}, {"PATCH", "/routes/orders", 405}, {"POST", "/me", 405},
		{"HEAD", "/me", 200},
		{"DELETE", "/routes/Bad.ID", 404}, {"DELETE", "/routes/" + strings.Repeat("a", 129), 404},
		{"GET", "/keys?limit=5", 400}, {"GET", "/audit?limit=0", 400}, {"GET", "/audit?limit=101", 400}, {"GET", "/audit?limit=x", 400},
		{"GET", "/audit?limit=100", 200}, {"GET", "/audit?limit=1&limit=2", 400}, {"GET", "/audit?cursor=", 400},
		{"GET", "/audit?cursor=-1", 400}, {"GET", "/audit?cursor=abc", 400}, {"GET", "/audit?a=%zz", 400},
		{"GET", "/webhook-endpoints?cursor=%21", 400}, {"GET", "/webhook-endpoints?cursor=MS5CQUQ", 400},
		{"GET", "/deliveries?state=lost", 400}, {"GET", "/deliveries?endpoint_id=A", 400}, {"GET", "/deliveries?event_id=evt_1", 400},
		{"GET", "/traffic?range=1y", 400}, {"GET", "/traffic?route=", 200}, {"GET", "/traffic?route=A%20B", 400},
		{"GET", "/webhook-stats?route=orders", 400}, {"POST", "/keys/k1/revoke?force=1", 400},
	} {
		if res := f.api(acmeAdmin, tc.method, tc.path, ""); res.StatusCode != tc.status {
			t.Errorf("%s %s: %d %s", tc.method, tc.path, res.StatusCode, res.body)
		}
	}
	if res := f.api(acmeAdmin, "PATCH", "/routes/orders", ""); res.Header.Get("Allow") != "DELETE, PUT" {
		t.Errorf("Allow: %q", res.Header.Get("Allow"))
	}
}

func TestS27_BodiesAreStrict(t *testing.T) {
	f := newFixture(t)
	for body, want := range map[string]string{
		"":                             "Content-Type",
		"[]":                           "one JSON object",
		"null":                         "one JSON object",
		`{"id":"a"} {}`:                "one JSON object",
		`{"id":"a","id":"b"}`:          "repeats a name",
		`{"id":"a","tenant":"globex"}`: `Unknown field \"tenant\"`,
		`{"ID":"a"}`:                   `Unknown field \"ID\"`,
		`{"id":7}`:                     `Field \"id\" has the wrong type`,
		`{"id":null}`:                  `Field \"id\" must not be null`,
		`{}`:                           "id must be",
		`{"id":"Bad ID"}`:              "id must be",
	} {
		res := f.api(acmeAdmin, "POST", "/clients", body)
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(res.body, want) {
			t.Errorf("%s: %d %s, want %q", body, res.StatusCode, res.body, want)
		}
	}
	res := f.api(acmeAdmin, "POST", "/clients", `{"id":"a"}`, "Content-Type", "text/plain")
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("text/plain: %d", res.StatusCode)
	}
	big := `{"id":"` + strings.Repeat("a", maxBody) + `"}`
	if res := f.api(acmeAdmin, "POST", "/clients", big); res.code() != "body_too_large" {
		t.Errorf("large body: %d %s", res.StatusCode, res.body)
	}
	if n := f.changes(); n != 0 {
		t.Errorf("%d changes reached the store", n)
	}
}

func TestS27_Routes(t *testing.T) {
	f := newFixture(t)
	res := f.api(acmeAdmin, "POST", "/routes", routeBody)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("%d %s", res.StatusCode, res.body)
	}
	defaults, err := config.Parse([]byte("listen: 127.0.0.1:0\nroutes: [{id: orders, tenant: acme, host: api.acme.test, path_prefix: /orders, policy: protected, scopes: ['orders:read'], backend: 'https://orders.example.com'}]"))
	if err != nil {
		t.Fatal(err)
	}
	if got := f.store.asked[1].(config.Route); !reflect.DeepEqual(got, defaults.Routes[0]) {
		t.Errorf("stored  %+v\nwant    %+v", got, defaults.Routes[0])
	}
	o := res.object()
	if o["host"] != "api.acme.test" || o["path_prefix"] != "/orders" || o["total_timeout_ms"] != float64(defaults.Routes[0].Timeouts.Total.Milliseconds()) {
		t.Errorf("answer: %s", res.body)
	}

	full := strings.TrimSuffix(routeBody, "}") + `,"rate_per_minute":5,"rate_burst":2,"redis_down":"strict","health_path":"/up","max_body_bytes":9,` +
		`"connect_timeout_ms":100,"first_byte_timeout_ms":200,"response_idle_timeout_ms":300,"total_timeout_ms":400}`
	res = f.api(acmeAdmin, "PUT", "/routes/orders", full)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", res.StatusCode, res.body)
	}
	got := f.store.asked[1].(config.Route)
	want := config.Timeouts{Connect: 100 * time.Millisecond, FirstByte: 200 * time.Millisecond, ResponseIdle: 300 * time.Millisecond, Total: 400 * time.Millisecond}
	if got.Timeouts != want || got.RateLimit != (config.RateLimit{PerMinute: 5, Burst: 2}) || got.RedisDown != "strict" || got.MaxBodyBytes != 9 || got.HealthPath != "/up" {
		t.Errorf("stored %+v", got)
	}
	// What we send can be sent back unchanged.
	if again := f.api(acmeAdmin, "PUT", "/routes/orders", res.body); again.body != res.body {
		t.Errorf("round trip:\n%s%s", res.body, again.body)
	}

	n := f.changes()
	replace := func(old, new string) string { return strings.Replace(routeBody, old, new, 1) }
	for body, want := range map[string]string{
		replace(`"policy":"protected",`, ""):                          "policy: missing",
		replace(`"protected"`, `"open"`):                              "unknown policy",
		replace(`["orders:read"]`, `[]`):                              "at least one scope",
		replace(`["orders:read"]`, `[null]`):                          "not a valid scope",
		replace(`https://orders`, `https://user:pw@orders`):           "must not contain a user name",
		replace(`"id"`, `"rate_per_minute":0,"id"`):                   "rate_per_minute: ",
		replace(`"id"`, `"rate_per_minute":null,"id"`):                `\"rate_per_minute\" must not be null`,
		replace(`"id"`, `"rate_per_minute":1.5,"id"`):                 `\"rate_per_minute\" has the wrong type`,
		replace(`"id"`, `"total_timeout_ms":-1,"id"`):                 "total_timeout_ms: ",
		replace(`"id"`, `"connect_timeout_ms":99999999,"id"`):         "connect_timeout_ms: ",
		replace(`"id"`, `"total_timeout_ms":9e18,"id"`):               `total_timeout_ms`,
		replace(`"id"`, `"tenant":"globex","id"`):                     `Unknown field \"tenant\"`,
		replace(`/orders/`, `/_gateway/x`):                            "reserved",
		replace(`"orders"`, `"null"`):                                 "must match the route in the path",
		replace(`"orders"`, `"a\n    tenant: globex"`):                "may only contain",
		replace(`"API.acme.test"`, `"api.acme.test\", tenant: b`+`"`): "must not include a port",
	} {
		res := f.api(acmeAdmin, "PUT", "/routes/orders", body)
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(res.body, want) {
			t.Errorf("%s:\n%d %s, want %q", body, res.StatusCode, res.body, want)
		}
		if strings.Contains(res.body, "user:pw") {
			t.Errorf("the answer repeats a password: %s", res.body)
		}
	}
	if f.changes() != n {
		t.Error("a bad route reached the store")
	}
	f.store.err = &InvalidError{`route "orders": timeouts.connect: too long`}
	if res := f.api(acmeAdmin, "POST", "/routes", routeBody); !strings.Contains(res.body, "connect_timeout_ms: too long") {
		t.Errorf("problem found by the store: %d %s", res.StatusCode, res.body)
	}
	f.store.err = nil
	if res := f.api(acmeAdmin, "DELETE", "/routes/orders", ""); res.StatusCode != http.StatusNoContent || f.store.asked[1] != "orders" {
		t.Errorf("delete: %d, asked %v", res.StatusCode, f.store.asked)
	}
}

func TestS27_Clients(t *testing.T) {
	f := newFixture(t)
	if res := f.api(acmeAdmin, "POST", "/clients", `{"id":"shop-1"}`); res.object()["id"] != "shop-1" || f.store.asked[1] != "shop-1" {
		t.Errorf("create: %s, asked %v", res.body, f.store.asked)
	}
	for action, on := range map[string]bool{"enable": true, "disable": false} {
		f.api(acmeAdmin, "POST", "/clients/shop-1/"+action, "")
		if f.store.asked[1] != "shop-1" || f.store.asked[2] != on {
			t.Errorf("%s asked %v", action, f.store.asked)
		}
	}
	list := f.api(acmeAdmin, "GET", "/clients", "").object()["items"].([]any)
	if list[0].(node)["disabled_at"] != nil || list[1].(node)["disabled_at"] == nil {
		t.Errorf("disabled_at: %v", list)
	}
}

func TestS10_KeyIsShownOnceAndNeverLogged(t *testing.T) {
	f := newFixture(t)
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	res := f.api(acmeAdmin, "POST", "/keys", fmt.Sprintf(`{"client_id":"shop","scopes":["a","b"],"expires_at":%q}`, expires.Format(time.RFC3339)))
	key, _ := res.object()["key"].(string)
	parts := strings.Split(key, "_")
	if res.StatusCode != http.StatusCreated || len(parts) != 3 || res.object()["id"] != parts[1] {
		t.Fatalf("%d %v", res.StatusCode, res.object()["id"])
	}
	stored := f.store.asked[1].(identity.KeyRecord)
	if stored.Hash != sha256.Sum256([]byte(parts[2])) || !stored.ExpiresAt.Equal(expires) || stored.Tenant != "acme" ||
		stored.ClientID != "shop" || len(stored.Scopes) != 2 {
		t.Errorf("stored %+v", stored)
	}
	listed := f.api(acmeAdmin, "GET", "/keys", "")
	if !strings.Contains(listed.body, parts[1]) {
		t.Fatalf("the key is not in the list: %s", listed.body)
	}
	for where, text := range map[string]string{"list": listed.body, "log": f.logs.String(), "store": fmt.Sprintf("%+v", stored)} {
		if strings.Contains(text, parts[2]) {
			t.Errorf("the %s holds the secret", where)
		}
	}
	if !strings.Contains(f.logs.String(), "/keys") {
		t.Error("nothing was logged, so the log check proves nothing")
	}
}

func TestS27_Keys(t *testing.T) {
	f := newFixture(t)
	body := func(client, scopes, expires string) string {
		return fmt.Sprintf(`{"client_id":%s,"scopes":%s,"expires_at":%s}`, client, scopes, expires)
	}
	for text, want := range map[string]string{
		body(`"shop"`, `[]`, `null`):                          "scopes must list",
		body(`"shop"`, `["a b"]`, `null`):                     "not a valid scope",
		body(`"shop"`, `["a","a"]`, `null`):                   "listed twice",
		body(`"No"`, `["a"]`, `null`):                         "client_id must be",
		body(`"shop"`, `["a"]`, `"2020-01-01T00:00:00Z"`):     "in the future",
		body(`"shop"`, `["a"]`, `"tomorrow"`):                 "must be a time",
		body(`"shop"`, `["a"]`, `5`):                          "expires_at is required",
		`{"client_id":"shop","scopes":["a"]}`:                 "expires_at is required",
		`{"client_id":"shop","scopes":["a"],"expires":"now"}`: `Unknown field \"expires\"`,
	} {
		if res := f.api(acmeAdmin, "POST", "/keys", text); res.StatusCode != http.StatusBadRequest || !strings.Contains(res.body, want) {
			t.Errorf("%s: %d %s, want %q", text, res.StatusCode, res.body, want)
		}
	}
	f.store.err = ErrNotFound
	if res := f.api(acmeAdmin, "POST", "/keys", body(`"gone"`, `["a"]`, `null`)); res.StatusCode != 404 || !strings.Contains(res.body, "client_id") {
		t.Errorf("no such client: %d %s", res.StatusCode, res.body)
	}
	f.store.err = nil
	if res := f.api(acmeAdmin, "POST", "/keys/k1/revoke", ""); res.StatusCode != http.StatusNoContent || f.store.asked[1] != "k1" {
		t.Errorf("revoke: %d, asked %v", res.StatusCode, f.store.asked)
	}
}

func TestS27_WebhooksInTheConsole(t *testing.T) {
	f := newFixture(t)
	var seen []string
	for path, n := "/webhook-endpoints?limit=2", 0; path != "" && n < 5; n++ {
		res := f.api(acmeViewer, "GET", path, "").object()
		for _, e := range res["items"].([]any) {
			seen = append(seen, e.(node)["id"].(string))
		}
		path = ""
		if next, ok := res["next_cursor"].(string); ok {
			path = "/webhook-endpoints?limit=2&cursor=" + url.QueryEscape(next)
		}
	}
	if strings.Join(seen, " ") != "we_3 we_2 we_1" {
		t.Errorf("pages: %v", seen)
	}
	f.api(acmeAdmin, "GET", "/webhook-endpoints", "")
	if p := f.store.asked[1].(webhook.Page); p.Limit != 51 {
		t.Errorf("default limit asks for %d", p.Limit)
	}
	for action, on := range map[string]bool{"enable": true, "disable": false} {
		f.api(acmeAdmin, "POST", "/webhook-endpoints/we_1/"+action, "")
		if f.store.asked[1] != "we_1" || f.store.asked[2] != on {
			t.Errorf("%s asked %v", action, f.store.asked)
		}
	}
	f.api(acmeAdmin, "GET", "/deliveries?state=failed&endpoint_id=we_1", "")
	if got := f.store.asked[1]; got != (webhook.DeliveryFilter{EndpointID: "we_1", State: webhook.Failed}) {
		t.Errorf("filter: %+v", got)
	}
	log := f.api(acmeAdmin, "GET", "/deliveries/dlv_2", "").object()["attempt_log"].([]any)
	var results []string
	for _, a := range log {
		results = append(results, a.(node)["result"].(string))
	}
	if strings.Join(results, " ") != "bad_status success unknown" || log[2].(node)["duration_ms"] != nil {
		t.Errorf("attempts: %v", log)
	}
}

func TestS28_AuditPages(t *testing.T) {
	f := newFixture(t)
	first := f.api(acmeViewer, "GET", "/audit?limit=2", "").object()
	if first["next_cursor"] != "11" || len(first["items"].([]any)) != 2 {
		t.Fatalf("first page: %v", first)
	}
	second := f.api(acmeViewer, "GET", "/audit?limit=2&cursor=11", "").object()
	if list := second["items"].([]any); second["next_cursor"] != nil || len(list) != 1 || list[0].(node)["id"] != "9" {
		t.Errorf("second page: %v", second)
	}
}

func TestS30_Ranges(t *testing.T) {
	at := time.Date(2026, 12, 30, 13, 37, 42, 0, time.UTC)
	for name, want := range map[string]struct {
		points int
		step   time.Duration
		to     string
	}{
		"": {60, time.Minute, "13:38"}, "1h": {60, time.Minute, "13:38"}, "24h": {96, 15 * time.Minute, "13:45"}, "7d": {84, 2 * time.Hour, "14:00"},
	} {
		r, err := parseRange(url.Values{"range": {name}}, at)
		if err != nil || r.Step != want.step || int(r.To.Sub(r.From)/r.Step) != want.points || r.To.Format("15:04") != want.to || r.From.Unix()%int64(r.Step.Seconds()) != 0 {
			t.Errorf("%q: %+v, %v", name, r, err)
		}
	}
	f := newFixture(t)
	res := f.api(acmeViewer, "GET", "/traffic?range=24h&route=orders", "").object()
	points := res["points"].([]any)
	if res["step_seconds"] != 900.0 || f.store.asked[1] != "orders" || points[0].(node)["p95_ms"] != 9.0 || points[1].(node)["p95_ms"] != nil {
		t.Errorf("%v, asked %v", res, f.store.asked)
	}
}
