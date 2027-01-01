//go:build attack

package attack

import (
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

const consoleOrigin = "http://localhost:8090"

var formAction = regexp.MustCompile(`<form[^>]*action="([^"]+)"`)

// browser keeps cookies itself: Go's cookie jar holds back Secure cookies on http,
// which browsers allow for localhost.
type browser struct {
	t       *testing.T
	cookies map[string]map[string]string // by host
}

func (b *browser) send(method, raw, body string, headers ...string) (*http.Response, string) {
	b.t.Helper()
	req, err := http.NewRequest(method, raw, strings.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	for name, value := range b.cookies[req.URL.Host] {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	c := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	text, _ := io.ReadAll(res.Body)
	jar := b.cookies[req.URL.Host]
	if jar == nil {
		jar = map[string]string{}
		b.cookies[req.URL.Host] = jar
	}
	for _, k := range res.Cookies() {
		if k.MaxAge < 0 {
			delete(jar, k.Name)
		} else {
			jar[k.Name] = k.Value
		}
	}
	return res, string(text)
}

// api calls the admin API the way the console's own pages do.
func (b *browser) api(method, path, body string) (int, string) {
	b.t.Helper()
	res, text := b.send(method, consoleOrigin+"/api/v1"+path, body,
		"Content-Type", "application/json", "Origin", consoleOrigin, "Sec-Fetch-Site", "same-origin")
	return res.StatusCode, text
}

// signIn goes through the real Dex login page and returns where it ends.
func signIn(t *testing.T, email string) (*browser, string) {
	t.Helper()
	b := &browser{t: t, cookies: map[string]map[string]string{}}
	at := consoleOrigin + "/auth/login"
	res, body := b.send("GET", at, "")
	for range 10 {
		next := res.Header.Get("Location")
		m := formAction.FindStringSubmatch(body)
		if next == "" && m == nil {
			t.Fatalf("stuck at %s: %d", at, res.StatusCode)
		}
		if next == "" {
			next = html.UnescapeString(m[1])
		}
		u, err := res.Request.URL.Parse(next)
		if err != nil {
			t.Fatal(err)
		}
		at = u.String()
		switch {
		case u.Host == "localhost:8090" && u.Path != "/auth/callback":
			return b, u.RequestURI()
		case m != nil && res.Header.Get("Location") == "":
			form := url.Values{"login": {email}, "password": {"local-only-password"}}
			res, body = b.send("POST", at, form.Encode(), "Content-Type", "application/x-www-form-urlencoded")
		default:
			res, body = b.send("GET", at, "")
		}
	}
	t.Fatal("too many steps")
	return nil, ""
}

func mustSignIn(t *testing.T, email string) *browser {
	t.Helper()
	b, end := signIn(t, email)
	if end != "/" {
		t.Fatalf("%s ended at %s", email, end)
	}
	return b
}

func TestAttack_ConsoleSignIn(t *testing.T) {
	if _, end := signIn(t, "stranger@acme.test"); end != "/signin?error=not_invited" {
		t.Errorf("a stranger ended at %s", end)
	}
	nobody := &browser{t: t, cookies: map[string]map[string]string{}}
	if code, _ := nobody.api("GET", "/keys", ""); code != 401 {
		t.Errorf("without a session: %d", code)
	}
	b := mustSignIn(t, "viewer@acme.test")
	stolen := b.cookies["localhost:8090"]["__Host-session"]
	if res, _ := b.send("POST", consoleOrigin+"/auth/logout", "", "Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"); res.StatusCode != 403 {
		t.Errorf("sign-out from another site: %d", res.StatusCode)
	}
	if res, _ := b.send("POST", consoleOrigin+"/auth/logout", "", "Origin", consoleOrigin, "Sec-Fetch-Site", "same-origin"); res.StatusCode != 204 {
		t.Errorf("sign-out: %d", res.StatusCode)
	}
	b.cookies["localhost:8090"]["__Host-session"] = stolen
	if code, _ := b.api("GET", "/me", ""); code != 401 {
		t.Errorf("a session works after sign-out: %d", code)
	}
}

func TestAttack_ViewerCannotChangeAnything(t *testing.T) {
	b := mustSignIn(t, "viewer@acme.test")
	if code, _ := b.api("GET", "/routes", ""); code != 200 {
		t.Fatalf("a viewer cannot read: %d", code)
	}
	for _, c := range [][3]string{
		{"POST", "/keys", `{"client_id":"partner-1","scopes":["admin"],"expires_at":null}`},
		{"POST", "/clients", `{"id":"mine"}`},
		{"POST", "/clients/partner-1/disable", ""},
		{"DELETE", "/routes/acme-orders", ""},
	} {
		if code, body := b.api(c[0], c[1], c[2]); code != 403 {
			t.Errorf("%s %s: %d %s", c[0], c[1], code, body)
		}
	}
}

func TestAttack_ConsoleCrossTenant(t *testing.T) {
	b := mustSignIn(t, "admin@globex.test")
	keyID := strings.Split(os.Getenv("KEY"), "_")[1] // of acme
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/keys/" + keyID + "/revoke", "", 404},
		{"DELETE", "/routes/acme-orders", "", 404},
		{"POST", "/clients/partner-2/disable", "", 404},
		{"POST", "/clients/acme-backend/disable", "", 404},
		{"POST", "/routes", `{"id":"globex-steal","host":"api.acme.test","path_prefix":"/steal","policy":"public","backend":"https://example.com"}`, 409},
		{"POST", "/routes", `{"id":"globex-steal","host":"unused.example","path_prefix":"/","policy":"public","backend":"https://example.com"}`, 409},
	} {
		if code, body := b.api(c.method, c.path, c.body); code != c.want {
			t.Errorf("%s %s: %d %s", c.method, c.path, code, body)
		}
	}
	for _, path := range []string{"/routes", "/hosts", "/clients", "/keys", "/users", "/audit?limit=100", "/webhook-endpoints", "/deliveries"} {
		if code, body := b.api("GET", path, ""); code != 200 || strings.Contains(body, "acme") || strings.Contains(body, keyID) {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	if code, _, _ := call(t, "GET", acme, "/orders/echo", "X-Api-Key", os.Getenv("KEY")); code != 200 {
		t.Errorf("acme's key stopped working: %d", code)
	}
}

// A key made in the console works at the gateway, and only the audit entry stays.
func TestAttack_ConsoleKeyIsShownOnce(t *testing.T) {
	b := mustSignIn(t, "admin@acme.test")
	body := `{"client_id":"partner-1","scopes":["orders:read"],"expires_at":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `"}`
	if res, _ := b.send("POST", consoleOrigin+"/api/v1/keys", body, "Content-Type", "text/plain", "Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"); res.StatusCode != 403 {
		t.Errorf("another site made a key: %d", res.StatusCode)
	}
	code, reply := b.api("POST", "/keys", body)
	var made struct{ ID, Key string }
	if err := json.Unmarshal([]byte(reply), &made); code != 201 || err != nil || made.Key == "" {
		t.Fatalf("create: %d %v", code, err)
	}
	if code, _, _ := call(t, "GET", acme, "/orders/echo", "X-Api-Key", made.Key); code != 200 {
		t.Errorf("the new key: %d", code)
	}
	secret := made.Key[strings.LastIndex(made.Key, "_")+1:]
	_, keys := b.api("GET", "/keys", "")
	_, audit := b.api("GET", "/audit", "")
	if !strings.Contains(audit, made.ID) || !strings.Contains(audit, "admin@acme.test") {
		t.Error("the audit log does not say who made the key")
	}
	logs := ""
	for _, file := range []string{"console.log", "gateway.log"} {
		text, err := os.ReadFile("../../tmp/" + file)
		if err != nil {
			t.Fatal(err)
		}
		logs += string(text)
	}
	if strings.Contains(keys+audit+logs, secret) {
		t.Error("the key can be read again")
	}
	if code, _ := b.api("POST", "/keys/"+made.ID+"/revoke", ""); code != 204 {
		t.Errorf("revoke: %d", code)
	}
}
