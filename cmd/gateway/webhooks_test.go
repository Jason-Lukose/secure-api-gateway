package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace/noop"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apikey"
	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/gateway"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/store"
	"github.com/Jason-Lukose/secure-api-gateway/internal/testenv"
)

var testSealingKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

func TestS17_WebhookSettings(t *testing.T) {
	const secretLooking = "c2hvcnQta2V5LW5vdC0zMi1ieXRlcw=="
	for name, tc := range map[string]struct {
		key, allow string
		ok, http   bool
		says       string
	}{
		"no key":         {says: "WEBHOOK_SEALING_KEY is required"},
		"short key":      {key: secretLooking, says: "WEBHOOK_SEALING_KEY"},
		"a key":          {key: testSealingKey, ok: true},
		"http off":       {key: testSealingKey, allow: "false", ok: true},
		"http on":        {key: testSealingKey, allow: "true", ok: true, http: true},
		"unclear answer": {key: testSealingKey, allow: "1", says: "WEBHOOK_ALLOW_HTTP"},
	} {
		var logs bytes.Buffer
		env := map[string]string{"WEBHOOK_SEALING_KEY": tc.key, "WEBHOOK_ALLOW_HTTP": tc.allow}
		sealer, allow, err := webhookSettings(func(k string) string { return env[k] }, slog.New(slog.NewTextHandler(&logs, nil)))
		switch {
		case (err == nil) != tc.ok || (sealer != nil) != tc.ok || allow != tc.http:
			t.Errorf("%s: sealer %v, http %v, error %v", name, sealer != nil, allow, err)
		case err != nil && (!strings.Contains(err.Error(), tc.says) || strings.Contains(err.Error(), secretLooking)):
			t.Errorf("%s: %v", name, err)
		case strings.Contains(logs.String(), "level=WARN") != tc.http:
			t.Errorf("%s: log %q", name, logs.String())
		}
	}
}

// The whole API against the real database, wired the way the program wires it.
// It notices what a fake store cannot: ID shapes, grants, and row security.
func TestS13_WebhookAPIWorksAgainstPostgres(t *testing.T) {
	ctx := t.Context()
	if err := store.Migrate(ctx, testenv.Postgres(t, "owner")); err != nil {
		t.Fatal(err)
	}
	admin, err := store.OpenAdmin(ctx, testenv.Postgres(t, "admin"), "test")
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	tenant := testenv.Tenant(t)
	host := tenant + ".test"
	backend, _ := url.Parse("https://backend.example")
	if err := admin.Apply(ctx, &config.Snapshot{Tenants: map[string]config.Tenant{tenant: {ID: tenant}}, Routes: []config.Route{{
		ID: tenant, Tenant: tenant, Host: host, PathPrefix: "/", Policy: config.PolicyPublic, RedisDown: config.RedisDownAuto, Backend: backend, MaxBodyBytes: 1000,
		RateLimit: config.RateLimit{PerMinute: 60, Burst: 10},
		Timeouts:  config.Timeouts{Connect: time.Second, FirstByte: time.Second, ResponseIdle: time.Second, Total: 2 * time.Second},
	}}}); err != nil {
		t.Fatal(err)
	}
	newKey := func(client string, scopes ...string) string {
		t.Helper()
		if err := admin.CreateClient(ctx, tenant, client); err != nil {
			t.Fatal(err)
		}
		key, err := apikey.Generate()
		if err != nil {
			t.Fatal(err)
		}
		if err := admin.CreateKey(ctx, identity.KeyRecord{ID: key.ID, Tenant: tenant, ClientID: client, Hash: key.Hash, Scopes: scopes}); err != nil {
			t.Fatal(err)
		}
		return key.Plaintext
	}
	company := newKey("backend", "gateway:events")
	alice, bob := newKey("alice", "gateway:webhooks"), newKey("bob", "gateway:webhooks")

	env := map[string]string{"DATABASE_URL": testenv.Postgres(t, "app"), "REDIS_ADDR": testenv.Redis(t), "GATEWAY_LISTEN": "127.0.0.1:0", "WEBHOOK_SEALING_KEY": testSealingKey}
	log := slog.New(slog.DiscardHandler)
	src, err := openSource(ctx, "", func(k string) string { return env[k] }, log)
	if err != nil {
		t.Fatal(err)
	}
	defer src.close()
	src.deps.Tracer = noop.NewTracerProvider()
	gw, err := gateway.New(src.snap, src.deps)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw)
	defer srv.Close()

	call := func(key, method, path, body string, want int) map[string]any {
		t.Helper()
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(context.WithoutCancel(ctx), method, srv.URL+"/_gateway/v1"+path, reader)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("X-API-Key", key)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", "order-1")
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if res.StatusCode != want {
			t.Fatalf("%s %s: %d %s, want %d", method, path, res.StatusCode, raw, want)
		}
		out := map[string]any{}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}

	created := call(alice, "POST", "/webhook-endpoints", `{"url":"https://hooks.example.com/in"}`, 201)
	id := created["id"].(string)
	event := `{"client_id":"alice","type":"order.shipped","data":{"n":1}}`
	published := call(company, "POST", "/events", event, 202)
	if published["deliveries"] != 1.0 {
		t.Fatalf("published %v", published)
	}
	if again := call(company, "POST", "/events", event, 202); again["id"] != published["id"] || again["created_at"] != published["created_at"] || again["deliveries"] != 1.0 {
		t.Errorf("repeat %v, first %v", again, published)
	}
	call(company, "POST", "/events", strings.Replace(event, "1}", "2}", 1), 409)
	call(alice, "POST", "/events", event, 403)

	list := call(alice, "GET", "/deliveries?endpoint_id="+id+"&state=pending", "", 200)["data"].([]any)
	if len(list) != 1 {
		t.Fatalf("deliveries %v", list)
	}
	delivery := list[0].(map[string]any)["id"].(string)
	call(alice, "GET", "/deliveries/"+delivery, "", 200)
	call(alice, "POST", "/deliveries/"+delivery+"/replay", "", 409)

	call(bob, "GET", "/webhook-endpoints/"+id, "", 404)
	call(bob, "GET", "/deliveries/"+delivery, "", 404)
	call(bob, "DELETE", "/webhook-endpoints/"+id, "", 404)

	call(alice, "POST", "/webhook-endpoints/"+id+"/rotate-secret", "", 200)
	call(alice, "POST", "/webhook-endpoints/"+id+"/rotate-secret", "", 409)
	call(alice, "POST", "/webhook-endpoints/"+id+"/rotate-secret", `{"old_secret_expires_in":0}`, 200)
	if got := call(alice, "GET", "/webhook-endpoints/"+id, "", 200)["secrets"].([]any); len(got) != 1 {
		t.Errorf("after revoking, %d secrets", len(got))
	}
	if got := call(alice, "POST", "/webhook-endpoints/"+id+"/disable", "", 200); got["disabled_reason"] != "by_owner" {
		t.Errorf("disabled %v", got)
	}
	call(alice, "POST", "/webhook-endpoints/"+id+"/disable", "", 200) // safe to repeat
	call(alice, "POST", "/deliveries/"+delivery+"/replay", "", 409)
	call(alice, "POST", "/webhook-endpoints/"+id+"/enable", "", 200)
	call(alice, "POST", "/webhook-endpoints/"+id+"/enable", "", 200)
	call(alice, "POST", "/deliveries/"+delivery+"/replay", "", 202)
	call(alice, "DELETE", "/webhook-endpoints/"+id, "", 204)
	call(alice, "DELETE", "/webhook-endpoints/"+id, "", 404)
	call(alice, "GET", "/deliveries/"+delivery, "", 404)
}
