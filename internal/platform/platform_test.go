package platform

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

var (
	alice = identity.Client{Tenant: "acme", ID: "alice", Method: identity.MethodAPIKey}
	bob   = identity.Client{Tenant: "acme", ID: "bob", Method: identity.MethodAPIKey}
	// Same client name, another company.
	other = identity.Client{Tenant: "globex", ID: "alice", Method: identity.MethodAPIKey}
)

type fixture struct {
	t      *testing.T
	store  *fakeStore
	sealer *webhook.Sealer
	h      http.Handler
	logs   bytes.Buffer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, store: newFakeStore()}
	var err error
	if f.sealer, err = webhook.ParseSealer(base64.StdEncoding.EncodeToString(make([]byte, 32))); err != nil {
		t.Fatal(err)
	}
	f.h = New(f.store, f.sealer, false, slog.New(slog.NewJSONHandler(&f.logs, nil)))
	return f
}

type response struct {
	*httptest.ResponseRecorder
	t *testing.T
}

func (f *fixture) send(c identity.Client, r *http.Request) response {
	f.t.Helper()
	if r.Body == nil {
		r.Body = http.NoBody
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r.WithContext(identity.NewContext(r.Context(), c)))
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		f.t.Errorf("%s %s: Cache-Control = %q", r.Method, r.URL, got)
	}
	if w.Code >= 400 {
		checkDocumented(f.t, w)
	}
	return response{w, f.t}
}

// do sends body, if any, as JSON. headers alternate name and value.
func (f *fixture) do(c identity.Client, method, path, body string, headers ...string) response {
	f.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, "/_gateway/v1"+path, reader)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i < len(headers); i += 2 {
		if headers[i+1] == "" {
			r.Header.Del(headers[i])
		} else {
			r.Header.Add(headers[i], headers[i+1])
		}
	}
	return f.send(c, r)
}

func (r response) want(status int, code string) response {
	r.t.Helper()
	got := ""
	if status >= 400 {
		var body struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		if err := json.Unmarshal(r.Body.Bytes(), &body); err != nil {
			r.t.Fatalf("got %d %s, not a JSON error: %v", r.Code, r.Body, err)
		}
		got = body.Error.Code
	}
	if r.Code != status || got != code {
		r.t.Fatalf("got %d %s, want %d %s", r.Code, r.Body, status, code)
	}
	return r
}

func (r response) object() map[string]any {
	r.t.Helper()
	var v map[string]any
	if err := json.Unmarshal(r.Body.Bytes(), &v); err != nil {
		r.t.Fatalf("%d %q: %v", r.Code, r.Body, err)
	}
	return v
}

const createBody = `{"url":"https://hooks.example.com/in","event_types":["order.shipped"]}`

func (f *fixture) create(c identity.Client) (id, secret string) {
	f.t.Helper()
	v := f.do(c, "POST", "/webhook-endpoints", createBody).want(201, "").object()
	return v["id"].(string), v["secret"].(string)
}

func (f *fixture) seedDelivery(c identity.Client, id string, at time.Time) {
	f.store.deliveries = append(f.store.deliveries, webhook.Delivery{
		Tenant: c.Tenant, ClientID: c.ID, ID: id, EventID: "evt_1", EventType: "order.shipped",
		EndpointID: "we_1", State: webhook.Failed, Attempts: 3, CreatedAt: at,
	})
}

func TestS10_SecretIsShownOnceAndStoredSealed(t *testing.T) {
	f := newFixture(t)
	id, secret := f.create(alice)
	if !strings.HasPrefix(secret, "whsec_") || !strings.HasPrefix(id, "we_") {
		t.Fatalf("id %q secret %q", id, secret)
	}
	stored := f.store.sealed[id][0]
	if !strings.HasPrefix(stored.ID, "ws_") || bytes.Contains(stored.Sealed, []byte(secret)) {
		t.Fatalf("secret %+v", stored)
	}
	// Sealed for exactly this row, so it opens for delivery and nowhere else.
	if got, err := f.sealer.Open("acme", id, stored.ID, stored.Sealed); err != nil || got != secret {
		t.Fatalf("cannot open the stored secret: %v", err)
	}
	seen := []string{f.logs.String()}
	for _, r := range []response{
		f.do(alice, "GET", "/webhook-endpoints/"+id, ""),
		f.do(alice, "GET", "/webhook-endpoints", ""),
		f.do(alice, "POST", "/webhook-endpoints/"+id+"/disable", ""),
		f.do(alice, "POST", "/webhook-endpoints/"+id+"/enable", ""),
	} {
		seen = append(seen, r.want(200, "").Body.String())
	}
	next := f.do(alice, "POST", "/webhook-endpoints/"+id+"/rotate-secret", "").want(200, "").object()["secret"].(string)
	if next == secret || !strings.HasPrefix(next, "whsec_") {
		t.Fatalf("rotation returned %q", next)
	}
	seen = append(seen, f.do(alice, "GET", "/webhook-endpoints/"+id, "").Body.String(), f.logs.String())
	for _, s := range seen {
		for _, bad := range []string{secret, next, "whsec_", `"secret"`} {
			if strings.Contains(s, bad) {
				t.Errorf("%q appears again in %s", bad, s)
			}
		}
	}
}

func TestS29_EveryChangeIsLoggedWithoutURLsOrSecrets(t *testing.T) {
	f := newFixture(t)
	v := f.do(alice, "POST", "/webhook-endpoints", `{"url":"https://hooks.example.com/in?token=s3cret"}`).want(201, "").object()
	id := v["id"].(string)
	f.seedDelivery(alice, "dlv_1", time.Now())
	f.do(alice, "POST", "/webhook-endpoints/"+id+"/disable", "").want(200, "")
	f.do(alice, "POST", "/webhook-endpoints/"+id+"/enable", "").want(200, "")
	f.do(alice, "POST", "/webhook-endpoints/"+id+"/rotate-secret", "").want(200, "")
	f.do(alice, "POST", "/deliveries/dlv_1/replay", "").want(202, "")
	f.do(alice, "DELETE", "/webhook-endpoints/"+id, "").want(204, "")

	var actions []string
	for line := range strings.Lines(f.logs.String()) {
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e["tenant"] != "acme" || e["client"] != "alice" || e["id"] == "" {
			t.Errorf("log line %s", line)
		}
		if _, ok := e["request_id"]; !ok {
			t.Errorf("no request ID in %s", line)
		}
		actions = append(actions, fmt.Sprint(e["action"]))
	}
	if got := strings.Join(actions, " "); got != "create disable enable rotate replay delete" {
		t.Errorf("actions: %s", got)
	}
	for _, bad := range []string{"s3cret", "hooks.example", "whsec_"} {
		if strings.Contains(f.logs.String(), bad) {
			t.Errorf("log contains %q", bad)
		}
	}
}

func TestS13_OtherClientsIDsLookUnknown(t *testing.T) {
	f := newFixture(t)
	id, _ := f.create(alice)
	f.seedDelivery(alice, "dlv_1", time.Now())
	for _, c := range []identity.Client{bob, other} {
		for _, op := range []struct{ method, path, mine, unknown string }{
			{"GET", "/webhook-endpoints/%s", id, "we_nothing"},
			{"DELETE", "/webhook-endpoints/%s", id, "we_nothing"},
			{"POST", "/webhook-endpoints/%s/enable", id, "we_nothing"},
			{"POST", "/webhook-endpoints/%s/disable", id, "we_nothing"},
			{"POST", "/webhook-endpoints/%s/rotate-secret", id, "we_nothing"},
			{"GET", "/deliveries/%s", "dlv_1", "dlv_nothing"},
			{"POST", "/deliveries/%s/replay", "dlv_1", "dlv_nothing"},
		} {
			theirs := f.do(c, op.method, fmt.Sprintf(op.path, op.mine), "").want(404, "not_found")
			unknown := f.do(c, op.method, fmt.Sprintf(op.path, op.unknown), "").want(404, "not_found")
			if theirs.Body.String() != unknown.Body.String() {
				t.Errorf("%s %s: %s differs from %s", op.method, op.path, theirs.Body, unknown.Body)
			}
		}
		for _, path := range []string{"/webhook-endpoints", "/deliveries"} {
			if got := f.do(c, "GET", path, "").want(200, "").Body.String(); got != `{"data":[],"next_cursor":null}`+"\n" {
				t.Errorf("%s sees %s", c.ID, got)
			}
		}
	}
	f.do(alice, "GET", "/webhook-endpoints/"+id, "").want(200, "")
	if f.store.endpoints[0].Disabled != "" || len(f.store.sealed[id]) != 1 {
		t.Error("another client changed alice's endpoint")
	}
}

const publishBody = `{"client_id":"alice","type":"order.shipped","data":{"n":1}}`

func (f *fixture) publish(body, key string) response {
	f.t.Helper()
	return f.do(identity.Client{Tenant: "acme", ID: "backend"}, "POST", "/events", body, "Idempotency-Key", key)
}

func TestS18_PublishIsIdempotent(t *testing.T) {
	f := newFixture(t)
	f.store.fanout = 2
	first := f.publish(publishBody, "k1").want(202, "").Body.String()
	for name, body := range map[string]string{
		"the same":      publishBody,
		"other spacing": "{ \"type\" : \"order.shipped\",\n\"client_id\":\"alice\", \"data\" : { \"n\" : 1 } }\n",
	} {
		if again := f.publish(body, "k1").want(202, "").Body.String(); again != first {
			t.Errorf("%s: %s, first was %s", name, again, first)
		}
	}
	for name, body := range map[string]string{
		"data":   `{"client_id":"alice","type":"order.shipped","data":{"n":2}}`,
		"type":   `{"client_id":"alice","type":"order.paid","data":{"n":1}}`,
		"client": `{"client_id":"bob","type":"order.shipped","data":{"n":1}}`,
	} {
		t.Run(name, func(t *testing.T) { f.publish(body, "k1").want(409, "idempotency_key_reused") })
	}
	if len(f.store.events) != 1 {
		t.Errorf("%d events stored", len(f.store.events))
	}
	// The hash is what the real store compares, so each part must count.
	a := requestHash([]byte("ab"), []byte("c"), nil)
	if a == requestHash([]byte("a"), []byte("bc"), nil) || a == requestHash([]byte("ab"), nil, []byte("c")) {
		t.Error("request hash is ambiguous")
	}
	base := f.store.events[0].RequestHash
	for _, p := range [][3]string{{"bob", "order.shipped", `{"n":1}`}, {"alice", "order.paid", `{"n":1}`}, {"alice", "order.shipped", `{"n":2}`}} {
		if requestHash([]byte(p[0]), []byte(p[1]), []byte(p[2])) == base {
			t.Errorf("hash ignores a part: %v", p)
		}
	}
}

func TestS18_IdempotencyKeyIsRequired(t *testing.T) {
	f := newFixture(t)
	for name, key := range map[string]string{"missing": "", "space": "a b", "too long": strings.Repeat("k", 256), "not ASCII": "é", "control": "a\x7f"} {
		t.Run(name, func(t *testing.T) { f.publish(publishBody, key).want(400, "invalid_request") })
	}
	f.do(alice, "POST", "/events", publishBody, "Idempotency-Key", "a", "Idempotency-Key", "a").want(400, "invalid_request")
	if len(f.store.events) != 0 {
		t.Fatal("stored an event without a usable key")
	}
	f.publish(publishBody, strings.Repeat("k", 255)).want(202, "")
}

func TestS18_EventBodyKeepsThePublishersData(t *testing.T) {
	f := newFixture(t)
	const data = `{"big":12345678901234567890,"exact":0.1000,"e":1E400,"html":"<a&b>","esc":"\u0041é","nested":[{"x":null}]}`
	res := f.publish(`{"client_id":"alice","type":"order.shipped","data": `+strings.ReplaceAll(data, ",", " ,\n ")+`}`, "k").want(202, "").object()
	e := f.store.events[0]
	if e.Tenant != "acme" || e.ClientID != "alice" || e.PublisherID != "backend" || e.Type != "order.shipped" || e.IdempotencyKey != "k" {
		t.Errorf("event %+v", e)
	}
	if res["id"] != e.ID || !strings.HasPrefix(e.ID, "evt_") || res["client_id"] != "alice" || res["deliveries"] != 0.0 {
		t.Errorf("response %v", res)
	}
	at := e.CreatedAt.Format(time.RFC3339Nano)
	want := `{"id":"` + e.ID + `","type":"order.shipped","created_at":"` + at + `","data":` + data + `}`
	if string(e.Body) != want || res["created_at"] != at {
		t.Errorf("body %s\nwant %s", e.Body, want)
	}
	if e.CreatedAt.Location() != time.UTC || e.CreatedAt.Nanosecond()%1000 != 0 {
		t.Errorf("created_at %v would not survive Postgres", e.CreatedAt)
	}
}

func TestMalformedInputIsRefused(t *testing.T) {
	f := newFixture(t)
	id, _ := f.create(alice)
	event := func(client, typ, data string) string {
		return `{"client_id":` + client + `,"type":` + typ + `,"data":` + data + `}`
	}
	long := `"` + strings.Repeat("a", 129) + `"`
	rotate := "/webhook-endpoints/" + id + "/rotate-secret"
	var many []string
	for i := range 51 {
		many = append(many, fmt.Sprintf(`"t%d"`, i))
	}
	tests := []struct{ name, path, body, says string }{
		{"empty", "/events", "", "Content-Type"},
		{"not JSON", "/events", "hello", "JSON object"},
		{"null", "/events", "null", "JSON object"},
		{"array", "/events", "[]", "JSON object"},
		{"trailing value", "/events", publishBody + "{}", "JSON object"},
		{"trailing text", "/events", publishBody + "x", "JSON object"},
		{"invalid UTF-8", "/events", event(`"alice"`, `"a"`, "{\"x\":\"\xff\"}"), "JSON object"},
		{"too deep", "/events", event(`"alice"`, `"a"`, `{"x":`+strings.Repeat("[", 20000)+strings.Repeat("]", 20000)+"}"), "JSON object"},
		{"repeated name", "/events", `{"client_id":"bob","client_id":"alice","type":"a","data":{}}`, "repeats a name"},
		{"repeated name in data", "/events", event(`"alice"`, `"a"`, `{"x":1,"x":2}`), "repeats a name"},
		{"repeated escaped name", "/events", event(`"alice"`, `"a"`, `{"x":1,"\u0078":2}`), "repeats a name"},
		{"unknown field", "/events", `{"client_id":"alice","type":"a","data":{},"extra":1}`, `extra`},
		{"wrong case", "/events", `{"Client_ID":"alice","type":"a","data":{}}`, `Client_ID`},
		{"no client", "/events", `{"type":"a","data":{}}`, "client_id"},
		{"client a number", "/events", event("1", `"a"`, "{}"), "client_id"},
		{"client null", "/events", event("null", `"a"`, "{}"), "client_id"},
		{"client empty", "/events", event(`""`, `"a"`, "{}"), "client_id"},
		{"client NUL", "/events", event(`"a\u0000"`, `"a"`, "{}"), "client_id"},
		{"client too long", "/events", event(`"`+strings.Repeat("a", 256)+`"`, `"a"`, "{}"), "client_id"},
		{"no type", "/events", `{"client_id":"alice","data":{}}`, "type"},
		{"type upper case", "/events", event(`"alice"`, `"Order"`, "{}"), "type"},
		{"type empty part", "/events", event(`"alice"`, `"a..b"`, "{}"), "type"},
		{"type newline", "/events", event(`"alice"`, `"a\n"`, "{}"), "type"},
		{"type too long", "/events", event(`"alice"`, long, "{}"), "type"},
		{"no data", "/events", `{"client_id":"alice","type":"a"}`, "data"},
		{"data null", "/events", event(`"alice"`, `"a"`, "null"), "data"},
		{"data array", "/events", event(`"alice"`, `"a"`, "[]"), "data"},
		{"data text", "/events", event(`"alice"`, `"a"`, `"{}"`), "data"},

		{"no url", "/webhook-endpoints", `{}`, "url"},
		{"url number", "/webhook-endpoints", `{"url":1}`, "url"},
		{"url http", "/webhook-endpoints", `{"url":"http://hooks.example.com/"}`, "url"},
		{"url password", "/webhook-endpoints", `{"url":"https://u:hunter2@hooks.example.com/"}`, "url"},
		{"url too long", "/webhook-endpoints", `{"url":"https://hooks.example.com/` + strings.Repeat("a", 2048) + `"}`, "url"},
		{"unknown field", "/webhook-endpoints", `{"url":"https://hooks.example.com/","secret":"mine"}`, "secret"},
		{"types null", "/webhook-endpoints", `{"url":"https://hooks.example.com/","event_types":null}`, "event_types"},
		{"types text", "/webhook-endpoints", `{"url":"https://hooks.example.com/","event_types":"a"}`, "event_types"},
		{"types bad item", "/webhook-endpoints", `{"url":"https://hooks.example.com/","event_types":["A"]}`, "event_types"},
		{"types number", "/webhook-endpoints", `{"url":"https://hooks.example.com/","event_types":[1]}`, "event_types"},
		{"types repeated", "/webhook-endpoints", `{"url":"https://hooks.example.com/","event_types":["a","a"]}`, "event_types"},
		{"types too many", "/webhook-endpoints", `{"url":"https://hooks.example.com/","event_types":[` + strings.Join(many, ",") + `]}`, "event_types"},

		{"rotate not JSON", rotate, "x", "JSON object"},
		{"rotate unknown", rotate, `{"old_secret_expires":0}`, "old_secret_expires"},
		{"rotate negative", rotate, `{"old_secret_expires_in":-1}`, "old_secret_expires_in"},
		{"rotate too long", rotate, `{"old_secret_expires_in":604801}`, "old_secret_expires_in"},
		{"rotate fraction", rotate, `{"old_secret_expires_in":1.5}`, "old_secret_expires_in"},
		{"rotate text", rotate, `{"old_secret_expires_in":"0"}`, "old_secret_expires_in"},
		{"rotate null", rotate, `{"old_secret_expires_in":null}`, "old_secret_expires_in"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f.t = t
			res := f.do(alice, "POST", tc.path, tc.body, "Idempotency-Key", "k").want(400, "invalid_request")
			msg := res.object()["error"].(map[string]any)["message"].(string)
			if !strings.Contains(msg, tc.says) || strings.Contains(msg, "hunter2") || strings.Contains(msg, "jsontext") {
				t.Errorf("message %q, want it to mention %q", msg, tc.says)
			}
		})
	}
	f.t = t
	if len(f.store.events) != 0 || len(f.store.endpoints) != 1 || len(f.store.sealed[id]) != 1 {
		t.Fatal("refused input changed something")
	}
}

func TestContentTypeMustBeJSON(t *testing.T) {
	f := newFixture(t)
	for _, v := range []string{"", "text/plain", "application/x-www-form-urlencoded", "application/json; charset=latin1", "application/json, text/plain"} {
		f.do(alice, "POST", "/webhook-endpoints", createBody, "Content-Type", "", "Content-Type", v).want(400, "invalid_request")
	}
	for _, v := range []string{"application/json; charset=UTF-8", "Application/JSON"} {
		f.do(alice, "POST", "/webhook-endpoints", createBody, "Content-Type", "", "Content-Type", v).want(201, "")
	}
}

type failingBody struct{ err error }

func (b failingBody) Read([]byte) (int, error) { return 0, b.err }
func (failingBody) Close() error               { return nil }

func TestS02_BodyFailuresHaveTheirOwnAnswers(t *testing.T) {
	f := newFixture(t)
	id, _ := f.create(alice)
	for _, path := range []string{"/events", "/webhook-endpoints", "/webhook-endpoints/" + id + "/rotate-secret"} {
		for _, tc := range []struct {
			err    error
			status int
			code   string
		}{
			{&http.MaxBytesError{Limit: 1}, 413, "body_too_large"},
			{&net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, 408, "body_timeout"},
			{io.ErrUnexpectedEOF, 400, "invalid_request"},
		} {
			r := httptest.NewRequest("POST", "/_gateway/v1"+path, nil)
			r.Header.Set("Idempotency-Key", "k")
			r.Body = failingBody{tc.err}
			f.send(alice, r).want(tc.status, tc.code)
		}
	}
	if len(f.store.sealed[id]) != 1 {
		t.Error("a secret was rotated for a body that never arrived")
	}
}

func TestS13_EveryPageIsReachedOnce(t *testing.T) {
	f := newFixture(t)
	at := time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC)
	for i := range 5 {
		f.seedDelivery(alice, fmt.Sprintf("dlv_%d", i), at.Add(time.Duration(i/2)*time.Microsecond)) // some share a time
	}
	walk := func(limit int) (ids []string, pages int) {
		cursor := ""
		for {
			v := f.do(alice, "GET", fmt.Sprintf("/deliveries?limit=%d%s", limit, cursor), "").want(200, "").object()
			pages++
			for _, d := range v["data"].([]any) {
				ids = append(ids, d.(map[string]any)["id"].(string))
			}
			next, ok := v["next_cursor"].(string)
			if !ok || pages > 10 {
				return ids, pages
			}
			cursor = "&cursor=" + next
		}
	}
	for limit, wantPages := range map[int]int{1: 5, 2: 3, 4: 2, 5: 1, 100: 1} {
		ids, pages := walk(limit)
		if got := strings.Join(ids, " "); got != "dlv_4 dlv_3 dlv_2 dlv_1 dlv_0" || pages != wantPages {
			t.Errorf("limit %d: %s in %d pages, want %d", limit, got, pages, wantPages)
		}
	}
	for range 25 {
		f.create(alice)
	}
	v := f.do(alice, "GET", "/webhook-endpoints", "").want(200, "").object()
	if len(v["data"].([]any)) != 20 || v["next_cursor"] == nil {
		t.Errorf("default page holds %d", len(v["data"].([]any)))
	}
	rest := f.do(alice, "GET", "/webhook-endpoints?cursor="+v["next_cursor"].(string), "").want(200, "").object()
	if len(rest["data"].([]any)) != 5 || rest["next_cursor"] != nil {
		t.Errorf("second page: %v", rest["next_cursor"])
	}
}

func TestMalformedQueryIsRefused(t *testing.T) {
	f := newFixture(t)
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	queries := []string{
		"limit=0", "limit=101", "limit=-1", "limit=x", "limit=", "limit=1&limit=2", "limt=5", "a=%zz", "a=1;b=2",
		"cursor=", "cursor=!!", "cursor=" + enc("nothing"), "cursor=" + enc("x.dlv_1"), "cursor=" + enc("1."),
		"cursor=" + enc("1.DLV"), "cursor=" + enc("1.a\x00"), "cursor=" + enc("1.a") + "=", "cursor=" + strings.Repeat("A", 300),
		"endpoint_id=a%00", "event_id=A", "endpoint_id=", "state=done", "state=",
	}
	for _, q := range queries {
		f.do(alice, "GET", "/deliveries?"+q, "").want(400, "invalid_request")
	}
	// Filters belong to deliveries only.
	f.do(alice, "GET", "/webhook-endpoints?state=failed", "").want(400, "invalid_request")
	f.do(alice, "GET", "/deliveries?endpoint_id=we_1&event_id=evt_1&state=failed", "").want(200, "")
	if f.store.filter != (webhook.DeliveryFilter{EndpointID: "we_1", EventID: "evt_1", State: webhook.Failed}) {
		t.Errorf("filter %+v", f.store.filter)
	}
}

func TestRotate_ExpiryOfTheOldSecret(t *testing.T) {
	f := newFixture(t)
	for body, want := range map[string]time.Duration{
		"": 24 * time.Hour, "{}": 24 * time.Hour, `{"old_secret_expires_in":0}`: 0, `{"old_secret_expires_in":604800}`: 7 * 24 * time.Hour,
	} {
		id, _ := f.create(alice)
		f.do(alice, "POST", "/webhook-endpoints/"+id+"/rotate-secret", body).want(200, "")
		if got := f.store.oldExpires.Sub(f.store.sealed[id][0].CreatedAt); got != want {
			t.Errorf("%q: the old secret lasts %v, want %v", body, got, want)
		}
		if want == 0 && f.store.oldExpires.After(time.Now()) {
			t.Error("0 must end the old secret at once")
		}
	}
}

func TestDelivery_AttemptsSayOnlyWhatIsKnown(t *testing.T) {
	f := newFixture(t)
	f.seedDelivery(alice, "dlv_1", time.Now())
	f.store.attempts["dlv_1"] = []webhook.Attempt{
		{Number: 1, Finished: true, Duration: 1500 * time.Millisecond, StatusCode: 500, Outcome: webhook.OutcomeStatus},
		{Number: 2, Finished: true, Outcome: webhook.OutcomeTimeout},
		{Number: 3, Finished: true, StatusCode: 200, Replay: true},
		{Number: 4},
	}
	var got struct {
		Next     *string `json:"next_attempt_at"`
		Attempts []struct {
			Replay     bool   `json:"replay"`
			DurationMS *int   `json:"duration_ms"`
			StatusCode *int   `json:"status_code"`
			Result     string `json:"result"`
		} `json:"attempts"`
	}
	res := f.do(alice, "GET", "/deliveries/dlv_1", "").want(200, "")
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	a := got.Attempts
	if got.Next != nil || len(a) != 4 || a[0].Result != "bad_status" || *a[0].DurationMS != 1500 || *a[0].StatusCode != 500 ||
		a[1].Result != "timeout" || a[1].StatusCode != nil || a[2].Result != "success" || !a[2].Replay ||
		a[3].Result != "unknown" || a[3].DurationMS != nil || a[3].StatusCode != nil {
		t.Errorf("%s", res.Body)
	}
}

func TestStoreErrors(t *testing.T) {
	wrap := func(err error) error { return fmt.Errorf("store: create endpoint: %w", err) }
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{webhook.ErrNotFound, 404, "not_found"},
		{webhook.ErrNoClient, 404, "not_found"},
		{webhook.ErrTooManyEndpoints, 409, "endpoint_limit"},
		{webhook.ErrTooManySecrets, 409, "too_many_secrets"},
		{webhook.ErrStillPending, 409, "delivery_pending"},
		{webhook.ErrEndpointDisabled, 409, "endpoint_disabled"},
		{webhook.ErrIdempotencyReused, 409, "idempotency_key_reused"},
		{context.DeadlineExceeded, 503, "temporarily_unavailable"},
		{context.Canceled, 503, "temporarily_unavailable"},
		{&net.OpError{Op: "dial", Err: errors.New("refused 10.0.0.1")}, 503, "temporarily_unavailable"},
		{io.ErrUnexpectedEOF, 503, "temporarily_unavailable"},
		{&pgconn.PgError{Code: "57P01", Message: "shutting down 10.0.0.1"}, 503, "temporarily_unavailable"},
		{&pgconn.PgError{Code: "40P01"}, 503, "temporarily_unavailable"},
		{&pgconn.PgError{Code: "23505", Message: "duplicate 10.0.0.1"}, 500, "internal_error"},
		{errors.New("bug at 10.0.0.1"), 500, "internal_error"},
	} {
		f := newFixture(t)
		f.store.err = wrap(tc.err)
		res := f.do(alice, "POST", "/webhook-endpoints", createBody).want(tc.status, tc.code)
		if strings.Contains(res.Body.String(), "10.0.0.1") || strings.Contains(res.Body.String(), "store:") {
			t.Errorf("%v: response reveals details: %s", tc.err, res.Body)
		}
		if retry := res.Header().Get("Retry-After"); (retry != "") != (tc.status == 503) {
			t.Errorf("%v: Retry-After %q", tc.err, retry)
		}
		if logged := strings.Contains(f.logs.String(), "store: create endpoint"); logged != (tc.status >= 500) {
			t.Errorf("%v: logged = %v", tc.err, logged)
		}
		if strings.Contains(f.logs.String(), "webhook change") {
			t.Errorf("%v: logged a change that did not happen", tc.err)
		}
	}
}

// Every operation must report a failure, never a made-up success, and every
// database call must have a time limit.
func TestEveryOperationReportsStoreFailureWithinALimit(t *testing.T) {
	f := newFixture(t)
	f.store.err = errors.New("boom")
	for _, e := range (&api{}).endpoints() {
		path := strings.NewReplacer("{endpoint_id}", "we_1", "{delivery_id}", "dlv_1").Replace(e.path)
		body := map[string]string{"/events": publishBody, "/webhook-endpoints": createBody}[e.path]
		if e.method != "POST" {
			body = ""
		}
		f.store.deadline = 0
		f.do(alice, e.method, path, body, "Idempotency-Key", "k").want(500, "internal_error")
		if f.store.deadline <= 0 || f.store.deadline > StoreTimeout {
			t.Errorf("%s %s: store deadline %v", e.method, path, f.store.deadline)
		}
	}
}

func TestUnknownPathsAndMethods(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"", "/", "/nothing", "/events/", "/webhook-endpoints/we_1/nothing", "/deliveries/dlv_1/replay/x"} {
		f.do(alice, "GET", path, "").want(404, "not_found")
	}
	// An ID we could not have made never reaches the database, which here would fail.
	f.store.err = errors.New("queried")
	for _, path := range []string{"/webhook-endpoints/NOPE", "/webhook-endpoints/a%20b", "/webhook-endpoints/" + strings.Repeat("a", 65), "/deliveries/a%00"} {
		f.do(alice, "GET", path, "").want(404, "not_found")
	}
	for _, tc := range []struct{ method, path, allow string }{
		{"GET", "/events", "POST"},
		{"PUT", "/webhook-endpoints", "GET, HEAD, POST"},
		{"POST", "/webhook-endpoints/we_1", "DELETE, GET, HEAD"},
		{"GET", "/webhook-endpoints/we_1/enable", "POST"},
		{"OPTIONS", "/deliveries", "GET, HEAD"},
	} {
		res := f.do(alice, tc.method, tc.path, "").want(405, "method_not_allowed")
		if got := res.Header().Get("Allow"); got != tc.allow {
			t.Errorf("%s %s: Allow %q, want %q", tc.method, tc.path, got, tc.allow)
		}
	}
}

func TestS11_NoClientMeansNoAccess(t *testing.T) {
	f := newFixture(t)
	for _, c := range []identity.Client{{}, {Tenant: "acme"}, {ID: "alice"}} {
		f.do(c, "POST", "/webhook-endpoints", createBody).want(500, "internal_error")
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, httptest.NewRequest("GET", "/_gateway/v1/webhook-endpoints", nil))
	if w.Code != 500 || len(f.store.endpoints) != 0 {
		t.Errorf("served without a client: %d", w.Code)
	}
}

func TestS20_PlainHTTPOnlyWhenAllowed(t *testing.T) {
	f := newFixture(t)
	f.h = New(f.store, f.sealer, true, slog.New(slog.DiscardHandler))
	f.do(alice, "POST", "/webhook-endpoints", `{"url":"http://127.0.0.1:9000/hook"}`).want(201, "")
}
