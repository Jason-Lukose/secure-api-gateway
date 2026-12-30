package gateway

import (
	"bufio"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace/noop"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/ratelimit"
	"github.com/Jason-Lukose/secure-api-gateway/internal/server"
)

const host = "api.acme.test"

// start runs the whole gateway on a real listener and returns its address.
func start(t *testing.T, backend http.HandlerFunc, policy config.Policy) string {
	t.Helper()
	be := httptest.NewServer(backend)
	t.Cleanup(be.Close)
	return startWithBackend(t, be.URL, policy)
}

func startWithBackend(t *testing.T, backend string, policy config.Policy) string {
	t.Helper()
	u, err := url.Parse(backend)
	if err != nil {
		t.Fatal(err)
	}
	snap := &config.Snapshot{
		Limits: config.Limits{
			ReadHeaderTimeout: time.Second, IdleTimeout: 5 * time.Second, BodyIdleTimeout: 200 * time.Millisecond,
			MaxHeaderBytes: 16 << 10, MaxHeaderCount: 100,
		},
		Routes: []config.Route{{
			ID: "orders", Tenant: "acme", Host: host, PathPrefix: "/orders", Policy: policy, Backend: u, MaxBodyBytes: 1000,
			RateLimit: config.RateLimit{PerMinute: 6000, Burst: 1000}, RedisDown: config.RedisDownAuto,
			Timeouts: config.Timeouts{Connect: time.Second, FirstByte: 2 * time.Second, ResponseIdle: time.Second, Total: 5 * time.Second},
		}},
	}
	gw, err := New(snap, testDeps(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatal(err)
	}
	srv := server.New("127.0.0.1:0", snap.Limits, gw)
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); gw.Close() })
	return ln.Addr().String()
}

func testDeps(log *slog.Logger) Deps {
	return Deps{
		Limiter: ratelimit.New(nil, 0), Log: log, Tracer: noop.NewTracerProvider(),
		Dialer: func(d time.Duration) *net.Dialer { return &net.Dialer{Timeout: d} },
	}
}

func echo(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(w, r.Body) }

func TestGateway_Statuses(t *testing.T) {
	addr := start(t, echo, config.PolicyPublic)
	tests := []struct {
		name, method, host, path string
		body                     io.Reader
		want                     int
	}{
		{"S01 match", "GET", host, "/orders/1", nil, 200},
		{"S01 other path", "GET", host, "/orders-admin", nil, 404},
		{"S01 other host", "GET", "evil.test", "/orders", nil, 404},
		{"S01 encoded traversal", "GET", host, "/orders/%2e%2e/admin", nil, 400},
		{"S02 body at limit", "POST", host, "/orders", strings.NewReader(strings.Repeat("a", 1000)), 200},
		{"S02 declared body too large", "POST", host, "/orders", strings.NewReader(strings.Repeat("a", 1001)), 413},
		{"S02 chunked body too large", "POST", host, "/orders", struct{ io.Reader }{strings.NewReader(strings.Repeat("a", 5000))}, 413},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, "http://"+addr+tc.path, tc.body)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = tc.host
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != tc.want {
				b, _ := io.ReadAll(res.Body)
				t.Errorf("status %d, want %d: %s", res.StatusCode, tc.want, b)
			}
			if len(res.Header.Values("X-Request-Id")) != 1 {
				t.Errorf("S-29: request IDs = %v, want exactly one", res.Header.Values("X-Request-Id"))
			}
		})
	}
}

func TestS11_RouteWithoutPolicyIsDeniedAtRuntime(t *testing.T) {
	addr := start(t, func(http.ResponseWriter, *http.Request) { t.Error("request reached the backend") }, "")
	req, _ := http.NewRequest("GET", "http://"+addr+"/orders", nil)
	req.Host = host
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403", res.StatusCode)
	}
}

// A client that promises a body and never sends it must not hold a connection,
// whether or not a route matched.
func TestS02_StalledBodyIsCutOff(t *testing.T) {
	addr := start(t, echo, config.PolicyPublic)
	for path, want := range map[string]int{"/orders": 408, "/nowhere": 404} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(c, "POST "+path+" HTTP/1.1\r\nHost: "+host+"\r\nContent-Length: 100\r\n\r\nabc")
		br := bufio.NewReader(c)
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		if res.StatusCode != want {
			t.Errorf("%s: status %d, want %d", path, res.StatusCode, want)
		}
		if _, err := br.ReadByte(); err != io.EOF {
			t.Errorf("%s: connection still open: %v", path, err)
		}
		_ = c.Close()
	}
}

// Deadlines from one request must not leak into the next on the same connection.
func TestS02_KeepAliveSurvivesOldDeadlines(t *testing.T) {
	addr := start(t, echo, config.PolicyPublic)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	for i, path := range []string{"/orders", "/nowhere", "/orders"} {
		_, _ = io.WriteString(c, "POST "+path+" HTTP/1.1\r\nHost: "+host+"\r\nContent-Length: 2\r\n\r\nhi")
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		time.Sleep(300 * time.Millisecond) // longer than BodyIdleTimeout
	}
}

// net/http would answer "OPTIONS *" by itself, outside every limit and log.
func TestS02_OptionsStarGoesThroughThePipeline(t *testing.T) {
	addr := start(t, echo, config.PolicyPublic)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c, "OPTIONS * HTTP/1.1\r\nHost: "+host+"\r\nContent-Length: 100\r\n\r\n")
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	if res.StatusCode != 400 || res.Header.Get("X-Request-Id") == "" {
		t.Errorf("status %d, request ID %q", res.StatusCode, res.Header.Get("X-Request-Id"))
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Errorf("connection still open: %v", err)
	}
}

// A client that is still connected must get a real answer when the backend is
// down, even if its upload was slow.
func TestGateway_BackendDownDuringSlowUpload(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	_ = ln.Close()
	addr := startWithBackend(t, "http://"+dead, config.PolicyPublic)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c, "POST /orders HTTP/1.1\r\nHost: "+host+"\r\nContent-Length: 6\r\n\r\nabc")
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	if (res.StatusCode != 502 && res.StatusCode != 408) || !strings.Contains(string(b), "request_id") {
		t.Fatalf("status %d body %q", res.StatusCode, b)
	}
}
