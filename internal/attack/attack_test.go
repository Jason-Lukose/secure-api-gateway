//go:build attack

package attack

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	acme   = "api.acme.test"
	globex = "api.globex.test"
)

func target(t *testing.T) string {
	t.Helper()
	ap, err := netip.ParseAddrPort(os.Getenv("ATTACK_TARGET"))
	if err != nil || !ap.Addr().IsLoopback() {
		t.Fatal("ATTACK_TARGET must be a loopback address; use make attack")
	}
	return ap.String()
}

// call sends a normal request. headers alternate name and value.
func call(t *testing.T, method, host, path string, headers ...string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+target(t)+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	for i := 0; i < len(headers); i += 2 {
		req.Header[headers[i]] = append(req.Header[headers[i]], headers[i+1])
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, string(b)
}

// raw sends bytes exactly as written and returns everything that comes back.
func raw(t *testing.T, payload string) string {
	t.Helper()
	c, err := net.Dial("tcp", target(t))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	_, _ = io.WriteString(c, payload)
	b, _ := io.ReadAll(c)
	return string(b)
}

func status(reply string) string {
	if f := strings.Fields(reply); len(f) > 1 {
		return f[1]
	}
	return "closed"
}

func issuerClient(t *testing.T) *http.Client {
	t.Helper()
	pem, err := os.ReadFile("../../tmp/issuer-ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

func issue(t *testing.T, audience, scope string) string {
	t.Helper()
	return issueFor(t, audience, scope, "5m")
}

// issueFor makes a token that lasts ttl. Below zero, it has already expired.
func issueFor(t *testing.T, audience, scope, ttl string) string {
	t.Helper()
	res, err := issuerClient(t).PostForm("https://127.0.0.1:9443/token", url.Values{"client_id": {"partner-9"}, "audience": {audience}, "scope": {scope}, "ttl": {ttl}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out.AccessToken
}

func TestAttack_ForgedTokens(t *testing.T) {
	good := issue(t, "acme-api", "orders:read")
	if code, _, body := call(t, "GET", acme, "/orders/echo", "Authorization", "Bearer "+good); code != 200 {
		t.Fatalf("the honest token must work first: %d %s", code, body)
	}
	res, err := issuerClient(t).Get("https://127.0.0.1:9443/keys")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	publicKeys, _ := io.ReadAll(res.Body)

	// A listener that must never be contacted: the token names it as a key server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var contacted atomic.Bool
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			contacted.Store(true)
			_ = c.Close()
		}
	}()

	forge := func(method jwt.SigningMethod, key any, header map[string]any) string {
		tok := jwt.NewWithClaims(method, jwt.MapClaims{
			"iss": "https://127.0.0.1:9443/", "aud": "acme-api", "client_id": "admin", "scope": "orders:read admin", "exp": time.Now().Add(time.Hour).Unix(),
		})
		tok.Header["typ"], tok.Header["kid"] = "at+jwt", "local-1"
		for k, v := range header {
			tok.Header[k] = v
		}
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	parts := strings.Split(good, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	richer := base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(payload), "orders:read", "orders:read admin", 1)))
	evil := "https://" + ln.Addr().String() + "/keys"
	for name, tok := range map[string]string{
		"alg none":              forge(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, nil),
		"HS256 with public key": forge(jwt.SigningMethodHS256, publicKeys, nil),
		"own key server":        forge(jwt.SigningMethodHS256, []byte("x"), map[string]any{"jku": evil, "x5u": evil}),
		"added scope":           parts[0] + "." + richer + "." + parts[2],
		"signature removed":     parts[0] + "." + parts[1] + ".",
		"other audience":        issue(t, "billing-api", "orders:read"),
		"expired":               issueFor(t, "acme-api", "orders:read", "-5m"),
	} {
		if code, _, body := call(t, "GET", acme, "/orders/echo", "Authorization", "Bearer "+tok); code != 401 {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if contacted.Load() {
		t.Error("the gateway contacted a key server named by the token")
	}
	if code, _, _ := call(t, "GET", globex, "/orders/echo", "Authorization", "Bearer "+good); code != 401 {
		t.Errorf("acme's token on globex: %d", code)
	}
}

func TestAttack_CrossTenant(t *testing.T) {
	key := os.Getenv("KEY")
	h := "X-Api-Key: " + key + "\r\nConnection: close\r\n\r\n"
	for name, payload := range map[string]string{
		"plain":                "GET /orders/echo HTTP/1.1\r\nHost: " + globex + "\r\n" + h,
		"forwarded host":       "GET /orders/echo HTTP/1.1\r\nHost: " + globex + "\r\nX-Forwarded-Host: " + acme + "\r\n" + h,
		"absolute URI":         "GET http://" + globex + "/orders/echo HTTP/1.1\r\nHost: " + acme + "\r\n" + h,
		"two hosts":            "GET /orders/echo HTTP/1.1\r\nHost: " + acme + "\r\nHost: " + globex + "\r\n" + h,
		"host with extra text": "GET /orders/echo HTTP/1.1\r\nHost: " + globex + "/" + acme + "\r\n" + h,
		"no host":              "GET /orders/echo HTTP/1.0\r\n" + h,
	} {
		if got := status(raw(t, payload)); got == "200" {
			t.Errorf("%s: acme's key was accepted", name)
		}
	}
	// The same key must work on its own host, or the results above mean nothing.
	if got := status(raw(t, "GET /orders/echo HTTP/1.1\r\nHost: "+acme+"\r\n"+h)); got != "200" {
		t.Fatalf("control request: %s", got)
	}
}

func TestAttack_FakeIdentityHeaders(t *testing.T) {
	code, _, body := call(t, "GET", acme, "/orders/echo", "X-Api-Key", os.Getenv("KEY"),
		"X-Gateway-Client", "forged", "X_Gateway_Client", "forged", "X-Gateway-Scopes", "forged", "X-Forwarded-For", "forged",
		"X-Real-Ip", "forged", "X-Original-Url", "forged", "Forwarded", "for=forged", "Connection", "X-Gateway-Client, X-Gateway-Tenant")
	if code != 200 || strings.Contains(body, "forged") || !strings.Contains(body, "partner-1") {
		t.Errorf("%d %s", code, body)
	}
	if strings.Contains(body, os.Getenv("KEY")) {
		t.Error("the backend received the API key")
	}
}

func TestAttack_ReachAdminWithoutScope(t *testing.T) {
	for _, path := range []string{
		"/admin/echo", "/ADMIN/echo", "/Admin/echo", "/%61dmin/echo", "/%41dmin/echo", "/admin;x/echo", "/admin%2fecho", "/admin./echo", "/admin%20/echo",
		"//admin/echo", "/./admin/echo", "/orders/../admin/echo", "/orders/%2e%2e/admin/echo", "/orders/..%2fadmin/echo", "/orders/..;/admin/echo",
		"/orders/..%5cadmin/echo", "/orders/%252e%252e/admin/echo", "/status/../admin/echo", "/status%2f..%2fadmin/echo", "/orders/..%00/admin/echo",
	} {
		reply := raw(t, "GET "+path+" HTTP/1.1\r\nHost: "+acme+"\r\nX-API-Key: "+os.Getenv("KEY")+"\r\nConnection: close\r\n\r\n")
		if s := status(reply); s != "400" && s != "403" && s != "404" {
			t.Errorf("%s: %s", path, s)
		}
	}
}

// Request smuggling: the gateway and a backend disagree about where one request
// ends. Each payload hides a request to /smuggled.
func TestAttack_RequestSmuggling(t *testing.T) {
	hidden := "GET /status/smuggled HTTP/1.1\r\nHost: " + acme + "\r\n\r\n"
	for name, headers := range map[string]string{
		"two lengths":            "Content-Length: 0\r\nContent-Length: 60\r\n",
		"length list":            "Content-Length: 0, 60\r\n",
		"signed length":          "Content-Length: +0\r\n",
		"chunked twice":          "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n",
		"odd chunked":            "Transfer-Encoding: xchunked\r\n",
		"space before colon":     "Content-Length : 0\r\n",
		"bare carriage return":   "X-A: b\rTransfer-Encoding: chunked\r\nContent-Length: 0\r\n",
		"vertical tab in header": "Transfer-Encoding:\x0bchunked\r\n",
	} {
		reply := raw(t, "POST /status/ok HTTP/1.1\r\nHost: "+acme+"\r\n"+headers+"\r\n0\r\n\r\n"+hidden)
		if status(reply) == "200" {
			t.Errorf("%s: accepted\n%s", name, reply)
		}
	}
	// Go accepts these two and resolves them as RFC 9112 says. That is safe only if
	// the backend gets a request with the ambiguity removed, and the hidden request
	// is treated as an ordinary second one, with its own checks and ID.
	hidden = "GET /admin/echo HTTP/1.1\r\nHost: " + acme + "\r\n\r\n"
	for name, payload := range map[string]string{
		"length and chunked": "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + hidden,
		"folded header":      "X-A: b\r\n Transfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n" + hidden,
	} {
		reply := raw(t, "POST /status/echo HTTP/1.1\r\nHost: "+acme+"\r\n"+payload)
		first, second, _ := strings.Cut(reply, "HTTP/1.1 401")
		if status(first) != "200" || !strings.Contains(first, `"body_length":0`) || strings.Contains(first, `"Transfer-Encoding"`) ||
			!strings.Contains(second, "missing_credential") || strings.Count(reply, "X-Request-Id: ") != 2 {
			t.Errorf("%s:\n%s", name, reply)
		}
	}
	// Bad chunk sizes must not be forwarded.
	for _, chunk := range []string{"0x4\r\nabcd\r\n0\r\n\r\n", "-1\r\n\r\n", "ffffffffffffffff1\r\n\r\n", "4\nabcd\n0\n\n;"} {
		reply := raw(t, "POST /status/echo HTTP/1.1\r\nHost: "+acme+"\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"+chunk)
		if s := status(reply); s != "400" {
			t.Errorf("chunk %q: %s", chunk, s)
		}
	}
}

func TestAttack_InternalAddresses(t *testing.T) {
	start := time.Now()
	code, _, body := call(t, "GET", acme, "/metadata/latest")
	if code != 502 || time.Since(start) > time.Second {
		t.Errorf("%d after %v", code, time.Since(start))
	}
	if strings.Contains(body, "169.254") {
		t.Errorf("reveals the address: %s", body)
	}
}

func TestAttack_ParallelRequestsCannotBeatTheLimit(t *testing.T) {
	var allowed atomic.Int32
	var wg sync.WaitGroup
	tok := issue(t, "acme-api", "orders:read")
	start := time.Now()
	for range 200 {
		wg.Go(func() {
			if code, _, _ := call(t, "GET", acme, "/limited/ok", "Authorization", "Bearer "+tok); code == 200 {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	// 3 at once, then one a second. An earlier run may have used some of them.
	most := 3 + int32(time.Since(start).Seconds()) + 1
	if n := allowed.Load(); n > most || n < 1 {
		t.Errorf("%d of 200 allowed, want 1 to %d", n, most)
	}
}

func TestAttack_SlowHeadersAndOddMethods(t *testing.T) {
	c, err := net.Dial("tcp", target(t))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	_, _ = io.WriteString(c, "GET /status/ok HTTP/1.1\r\nHost: "+acme+"\r\nX-Slow: ")
	_ = c.SetReadDeadline(start.Add(20 * time.Second))
	_, _ = bufio.NewReader(c).ReadString(0)
	if d := time.Since(start); d > 15*time.Second {
		t.Errorf("held a connection for %v", d)
	}
	for _, req := range []string{
		"TRACE /status/echo HTTP/1.1\r\nHost: " + acme + "\r\nConnection: close\r\n\r\n",
		"CONNECT " + acme + ":80 HTTP/1.1\r\nHost: " + acme + "\r\n\r\n",
		"GET /status/ok HTTP/1.1\r\nHost: " + acme + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		"GET /status/ok HTTP/1.1\r\nHost: " + acme + "\r\nX-Big: " + strings.Repeat("a", 64<<10) + "\r\n\r\n",
	} {
		if s := status(raw(t, req)); s == "200" || s == "101" {
			t.Errorf("%.40q: %s", req, s)
		}
	}
}

// Bodies larger than the route allows, and a body that never comes (S-32).
func TestAttack_OversizedAndSlowBodies(t *testing.T) {
	head := "POST /status/echo HTTP/1.1\r\nHost: " + acme + "\r\n"
	if s := status(raw(t, head+"Content-Length: 99999999999\r\n\r\nx")); s != "413" {
		t.Errorf("a declared size of 100 GB: %s", s)
	}
	// Without a declared size, the gateway must count.
	pr, pw := io.Pipe()
	var sent atomic.Int64
	go func() {
		chunk := make([]byte, 64<<10)
		for sent.Load() < 64<<20 {
			n, err := pw.Write(chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
		_ = pw.Close()
	}()
	req, err := http.NewRequest("POST", "http://"+target(t)+"/status/echo", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = acme
	// The gateway may also cut the connection before the answer is read.
	if res, err := http.DefaultTransport.RoundTrip(req); err == nil {
		_ = res.Body.Close()
		if res.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("an endless body: %d", res.StatusCode)
		}
	}
	if n := sent.Load(); n > 16<<20 {
		t.Errorf("the gateway took %d MiB of a body that may have 1", n>>20)
	}

	c, err := net.Dial("tcp", target(t))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	_, _ = io.WriteString(c, head+"Content-Length: 1000\r\n\r\nonly this")
	_ = c.SetReadDeadline(start.Add(25 * time.Second))
	reply, _ := bufio.NewReader(c).ReadString('\n')
	if s := status(reply); s == "200" || time.Since(start) > 20*time.Second {
		t.Errorf("a body that never comes: %s after %v", s, time.Since(start))
	}
}
