//go:build attack

package attack

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

const api = "/_gateway/v1"

// jsonCall sends JSON to the webhook API and decodes the answer.
func jsonCall(t *testing.T, method, host, path, key, body string, headers ...string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+target(t)+api+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("X-Api-Key", key)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	b, _ := io.ReadAll(res.Body)
	if len(b) > 0 {
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatalf("%s %s: %d, not JSON: %s", method, path, res.StatusCode, b)
		}
	}
	return res.StatusCode, out
}

func createEndpoint(t *testing.T, key, url string) (id, secret string) {
	t.Helper()
	status, e := jsonCall(t, "POST", acme, "/webhook-endpoints", key, `{"url":"`+url+`"}`)
	if status != 201 {
		t.Fatalf("create endpoint: %d %v", status, e)
	}
	id, secret = e["id"].(string), e["secret"].(string)
	t.Cleanup(func() { jsonCall(t, "DELETE", acme, "/webhook-endpoints/"+id, key, "") })
	return id, secret
}

func publish(t *testing.T, data string) string {
	t.Helper()
	status, e := jsonCall(t, "POST", acme, "/events", os.Getenv("PUBLISH_KEY"),
		`{"client_id":"partner-1","type":"attack.test","data":`+data+`}`, "Idempotency-Key", rand.Text())
	if status != 202 {
		t.Fatalf("publish: %d %v", status, e)
	}
	return e["id"].(string)
}

// finished waits until the event's delivery to one endpoint has at least one result.
func finished(t *testing.T, key, event, endpoint string) map[string]any {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		_, page := jsonCall(t, "GET", acme, "/deliveries?event_id="+event+"&endpoint_id="+endpoint, key, "")
		list, _ := page["data"].([]any)
		if len(list) != 1 {
			continue
		}
		_, d := jsonCall(t, "GET", acme, "/deliveries/"+list[0].(map[string]any)["id"].(string), key, "")
		attempts, _ := d["attempts"].([]any)
		if len(attempts) > 0 && attempts[0].(map[string]any)["result"] != "unknown" {
			return d
		}
	}
	t.Fatal("no attempt finished")
	return nil
}

func firstResult(d map[string]any) any {
	return d["attempts"].([]any)[0].(map[string]any)["result"]
}

func signature(secret, id, timestamp, body string) string {
	key, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	m := hmac.New(sha256.New, key)
	_, _ = io.WriteString(m, id+"."+timestamp+"."+body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// An attacker who captured a delivery sends it again with a newer time or another
// ID, so that it passes the partner's checks.
func TestAttack_WebhookReplayAndForgery(t *testing.T) {
	key := os.Getenv("KEY")
	type delivery struct{ id, timestamp, signature, body string }
	got := make(chan delivery, 10)
	receiver := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- delivery{r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp"), r.Header.Get("webhook-signature"), string(b)}
	}))
	defer receiver.Close()
	endpoint, secret := createEndpoint(t, key, receiver.URL)
	event := publish(t, `{"amount":12345678901234567890.10}`)
	var d delivery
	select {
	case d = <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("no delivery")
	}
	if d.id != event || !strings.Contains(d.body, "12345678901234567890.10") || d.signature != signature(secret, d.id, d.timestamp, d.body) {
		t.Fatalf("a real delivery does not verify: %+v", d)
	}
	for name, forged := range map[string]string{
		"later time":   signature(secret, d.id, "9999999999", d.body),
		"other ID":     signature(secret, "evt_other", d.timestamp, d.body),
		"other body":   signature(secret, d.id, d.timestamp, d.body+" "),
		"other secret": signature("whsec_"+base64.StdEncoding.EncodeToString(make([]byte, 32)), d.id, d.timestamp, d.body),
	} {
		if forged == d.signature {
			t.Errorf("the captured signature also fits: %s", name)
		}
	}
	if r := firstResult(finished(t, key, event, endpoint)); r != "success" {
		t.Errorf("result %v", r)
	}
}

func TestAttack_WebhookToInternalAddresses(t *testing.T) {
	key := os.Getenv("KEY")
	for _, url := range []string{"http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/", "http://[::1]:9001/", "http://[::ffff:10.0.0.1]/"} {
		status, e := jsonCall(t, "POST", acme, "/webhook-endpoints", key, `{"url":"`+url+`"}`)
		if status == 400 {
			continue // refused even earlier
		}
		if status != 201 {
			t.Fatalf("%s: %d %v", url, status, e)
		}
		id := e["id"].(string)
		defer jsonCall(t, "DELETE", acme, "/webhook-endpoints/"+id, key, "") // also after a failure
		event := publish(t, `{}`)
		if r := firstResult(finished(t, key, event, id)); r != "address_not_allowed" {
			t.Errorf("%s: %v", url, r)
		}
	}

	// A public-looking endpoint that redirects inside. The second server must see nothing.
	inside := make(chan string, 1)
	internal := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { inside <- r.URL.Path }))
	defer internal.Close()
	front := httptest.NewServer(http.RedirectHandler(internal.URL, http.StatusTemporaryRedirect))
	defer front.Close()
	id, _ := createEndpoint(t, key, front.URL)
	if r := firstResult(finished(t, key, publish(t, `{}`), id)); r != "redirect_refused" {
		t.Errorf("redirect: %v", r)
	}
	if len(inside) != 0 {
		t.Error("the redirect was followed")
	}
}

func TestAttack_WebhookAPIAcrossPartners(t *testing.T) {
	key, other, publisher := os.Getenv("KEY"), os.Getenv("GLOBEX_KEY"), os.Getenv("PUBLISH_KEY")
	id, _ := createEndpoint(t, key, "http://127.0.0.1:9001/ok")
	for _, c := range []struct {
		name, method, host, path, key string
		want                          int
	}{
		{"key of another tenant", "GET", acme, "/webhook-endpoints/" + id, other, 401},
		{"other tenant's host", "GET", globex, "/webhook-endpoints/" + id, other, 404},
		{"publisher reads endpoints", "GET", acme, "/webhook-endpoints/" + id, publisher, 403},
		{"partner publishes", "POST", acme, "/events", key, 403},
	} {
		if status, body := jsonCall(t, c.method, c.host, c.path, c.key, ""); status != c.want {
			t.Errorf("%s: %d %v, want %d", c.name, status, body, c.want)
		}
	}
	// The reserved prefix must not reach a backend in any spelling.
	for _, path := range []string{"/_GATEWAY/v1/events", "/%5fgateway/v1/events", "/_gateway%2fv1/events", "/x/../_gateway/v1/events", "/_gateway/", "/_gateway"} {
		status, _, body := call(t, "GET", acme, path, "X-Api-Key", key)
		if status == 200 || strings.Contains(body, `"method"`) {
			t.Errorf("%s: %d %s", path, status, body)
		}
	}
}
