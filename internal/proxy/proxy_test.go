package proxy

import (
	"bufio"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace/noop"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func testRoute(t *testing.T, backend string) config.Route {
	t.Helper()
	u := mustURL(t, backend)
	return config.Route{
		ID: "r1", Tenant: "acme", Host: "api.acme.test", PathPrefix: "/", Policy: config.PolicyPublic, Backend: u,
		Timeouts: config.Timeouts{Connect: time.Second, FirstByte: 5 * time.Second, ResponseIdle: 5 * time.Second, Total: 30 * time.Second},
	}
}

// startGateway serves one route through the real middleware on a real socket.
func startGateway(t *testing.T, route config.Route) (*httptest.Server, *Proxy) {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	p, err := New([]config.Route{route}, Options{Dialer: plainDialer, Log: log}, nil)
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(observe.Middleware(log, noop.NewTracerProvider(), p.Handler(&route), nil))
	t.Cleanup(func() { gw.Close(); p.Close() })
	return gw, p
}

func startBackend(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}

func do(t *testing.T, req *http.Request) (*http.Response, string) {
	t.Helper()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(b)
}

func newReq(t *testing.T, method, url string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestS03_ReusesOneBackendConnection(t *testing.T) {
	var conns atomic.Int32
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	backend.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	backend.Start()
	defer backend.Close()
	gw, _ := startGateway(t, testRoute(t, backend.URL))
	for range 200 {
		if res, _ := do(t, newReq(t, "GET", gw.URL, nil)); res.StatusCode != 200 {
			t.Fatalf("status %d", res.StatusCode)
		}
	}
	if got := conns.Load(); got != 1 {
		t.Fatalf("200 requests used %d backend connections, want 1", got)
	}
}

func TestS03_StreamsLargeResponseWithoutBuffering(t *testing.T) {
	const size = 1 << 30
	chunk := make([]byte, 1<<20)
	backend := startBackend(t, func(w http.ResponseWriter, _ *http.Request) {
		for range size / len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	gw, _ := startGateway(t, testRoute(t, backend.URL))

	heap := func() uint64 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	runtime.GC()
	before, peak := heap(), uint64(0)

	res, err := http.Get(gw.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	buf, total, reads := make([]byte, 256<<10), 0, 0
	for {
		n, err := res.Body.Read(buf)
		total += n
		if reads++; reads%200 == 0 {
			peak = max(peak, heap())
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if total != size {
		t.Fatalf("got %d bytes, want %d", total, size)
	}
	if peak > before+32<<20 {
		t.Fatalf("heap grew by %d MiB, want under 32", (peak-before)>>20)
	}
	t.Logf("streamed 1 GiB, peak heap growth %d KiB", (int64(peak)-int64(before))>>10)
}

func TestS03_FirstChunkArrivesBeforeTheLast(t *testing.T) {
	release := make(chan struct{})
	backend := startBackend(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "last\n")
	})
	gw, _ := startGateway(t, testRoute(t, backend.URL))
	res, err := http.Get(gw.URL)
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	defer res.Body.Close()
	r := bufio.NewReader(res.Body)
	line, _ := r.ReadString('\n') // would block forever if the gateway buffered
	close(release)
	last, _ := r.ReadString('\n')
	if line != "first\n" || last != "last\n" {
		t.Fatalf("got %q then %q", line, last)
	}
}

func TestS04_CallerCannotFakeIdentityHeaders(t *testing.T) {
	seen := make(chan *http.Request, 1)
	backend := startBackend(t, func(_ http.ResponseWriter, r *http.Request) { seen <- r })
	gw, _ := startGateway(t, testRoute(t, backend.URL))

	req := newReq(t, "GET", gw.URL+"/orders?x=1", nil)
	req.Host = "API.acme.test:99999"
	faked := []string{
		"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-User", "X-Forwarded-Port",
		"X-Real-IP", "X-Client-IP", "True-Client-IP", "X-Original-URL", "X-Rewrite-URL", "X-HTTP-Method-Override",
		"X-Gateway-Client", "X-Request-ID", "X-Remote-User", "Traceparent", "Tracestate", "Baggage",
		"Client-IP", "X-Forwarded", "X-Original-Forwarded-For", "X-Original-URI", "X-Envoy-External-Address",
		"X-Auth-Request-User", "Proxy",
	}
	for _, h := range faked {
		req.Header.Set(h, "evil")
	}
	req.Header["X_Forwarded_For"] = []string{"evil"}
	req.Header["x_real_ip"] = []string{"evil"}
	req.Header["X-Forwarded.For"] = []string{"evil"}
	req.Header.Set("X-Secret-Hop", "evil")
	req.Header.Set("Connection", "X-Secret-Hop, X-Request-Id, X-Forwarded-For")
	req.Header.Set("Proxy-Authorization", "evil")
	req.Header.Set("X-Custom", "kept")
	res, _ := do(t, req)

	got := <-seen
	for name, vals := range got.Header {
		if strings.Contains(strings.Join(vals, ","), "evil") {
			t.Errorf("caller value reached the backend in %s: %v", name, vals)
		}
	}
	want := map[string]string{
		"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Host": "api.acme.test", "X-Forwarded-Proto": "http", "X-Custom": "kept",
		"X-Request-Id": res.Header.Get("X-Request-Id"),
	}
	for name, v := range want {
		if g := got.Header.Values(name); len(g) != 1 || g[0] != v {
			t.Errorf("%s = %v, want [%s]", name, g, v)
		}
	}
	if got.URL.RequestURI() != "/orders?x=1" {
		t.Errorf("path changed to %q", got.URL.RequestURI())
	}
	if want["X-Request-Id"] == "" {
		t.Error("response has no request ID")
	}
}

func TestS04_BackendCannotReplaceRequestID(t *testing.T) {
	for _, early := range []bool{false, true} {
		backend := startBackend(t, func(w http.ResponseWriter, _ *http.Request) {
			if early {
				w.Header().Set("Link", "</a.css>")
				w.WriteHeader(http.StatusEarlyHints)
			}
			w.Header().Set("X-Request-Id", "backend")
		})
		gw, _ := startGateway(t, testRoute(t, backend.URL))
		res, _ := do(t, newReq(t, "GET", gw.URL, nil))
		if ids := res.Header.Values("X-Request-Id"); len(ids) != 1 || ids[0] == "backend" || ids[0] == "" {
			t.Errorf("early hints %v: request IDs = %v, want one from the gateway", early, ids)
		}
	}
}

func TestS04_RejectsUpgrade(t *testing.T) {
	backend := startBackend(t, func(http.ResponseWriter, *http.Request) { t.Error("upgrade reached the backend") })
	gw, _ := startGateway(t, testRoute(t, backend.URL))
	req := newReq(t, "GET", gw.URL, nil)
	req.Header.Set("Connection", "keep-alive, Upgrade")
	req.Header.Set("Upgrade", "websocket")
	if res, _ := do(t, req); res.StatusCode != http.StatusNotImplemented {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestS02_BackendTimeouts(t *testing.T) {
	stop := make(chan struct{})
	backend := startBackend(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stall" {
			_, _ = io.WriteString(w, "partial")
			w.(http.Flusher).Flush()
		}
		<-stop
	})
	defer close(stop)

	tests := []struct {
		name string
		set  func(*config.Timeouts)
	}{
		{"first byte", func(x *config.Timeouts) { x.FirstByte = 50 * time.Millisecond }},
		{"total", func(x *config.Timeouts) { x.Total = 50 * time.Millisecond }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			route := testRoute(t, backend.URL)
			tc.set(&route.Timeouts)
			gw, _ := startGateway(t, route)
			res, body := do(t, newReq(t, "GET", gw.URL, nil))
			if res.StatusCode != http.StatusGatewayTimeout || !strings.Contains(body, apierr.CodeBackendTimeout) {
				t.Fatalf("status %d body %s", res.StatusCode, body)
			}
		})
	}
	t.Run("stalled response is cut, not completed", func(t *testing.T) {
		route := testRoute(t, backend.URL)
		route.Timeouts.ResponseIdle = 50 * time.Millisecond
		gw, _ := startGateway(t, route)
		begin := time.Now()
		res, err := http.Get(gw.URL + "/stall")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if _, err := io.ReadAll(res.Body); err == nil {
			t.Fatal("truncated response looked complete to the client")
		}
		if d := time.Since(begin); d > 5*time.Second {
			t.Fatalf("cut off after %v; that was the total timeout, not the idle one", d)
		}
	})
}

func TestS05_RetriesOnlySafeRequests(t *testing.T) {
	tests := []struct {
		name, method, body string
		header             [2]string
		fail               int // status for the first attempt
		retryAfter         bool
		wantCalls          int32
		wantStatus         int
	}{
		{"GET after 503", "GET", "", [2]string{}, 503, false, 2, 200},
		{"HEAD after 502", "HEAD", "", [2]string{}, 502, false, 2, 200},
		{"GET with a body", "GET", "x", [2]string{}, 503, false, 1, 503},
		{"GET after 500", "GET", "", [2]string{}, 500, false, 1, 500},
		{"GET told to wait", "GET", "", [2]string{}, 503, true, 1, 503},
		{"POST", "POST", "x", [2]string{}, 503, false, 1, 503},
		{"POST with idempotency key", "POST", "", [2]string{"Idempotency-Key", "k"}, 503, false, 1, 503},
		{"PUT", "PUT", "x", [2]string{}, 503, false, 1, 503},
		{"DELETE", "DELETE", "", [2]string{}, 503, false, 1, 503},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			backend := startBackend(t, func(w http.ResponseWriter, _ *http.Request) {
				if calls.Add(1) == 1 {
					if tc.retryAfter {
						w.Header().Set("Retry-After", "1")
					}
					w.WriteHeader(tc.fail)
				}
			})
			gw, _ := startGateway(t, testRoute(t, backend.URL))
			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req := newReq(t, tc.method, gw.URL, body)
			if tc.header[0] != "" {
				req.Header.Set(tc.header[0], tc.header[1])
			}
			res, _ := do(t, req)
			if calls.Load() != tc.wantCalls || res.StatusCode != tc.wantStatus {
				t.Fatalf("calls=%d status=%d, want %d and %d", calls.Load(), res.StatusCode, tc.wantCalls, tc.wantStatus)
			}
		})
	}
}

func TestS05_BudgetLimitsExtraLoadOnFailingBackend(t *testing.T) {
	var calls atomic.Int32
	backend := startBackend(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	gw, p := startGateway(t, testRoute(t, backend.URL))
	p.breakers[target{tenant: "acme", backend: backendKey(mustURL(t, backend.URL))}].minRequests = 1 << 30 // measure the budget alone
	const requests, workers = 500, 10
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range requests / workers {
				res, err := http.Get(gw.URL)
				if err != nil {
					t.Error(err)
					return
				}
				_ = res.Body.Close()
			}
		})
	}
	wg.Wait()
	extra := int(calls.Load()) - requests
	if limit := int(budgetBurst + requests*budgetPerCall); extra > limit || extra < 1 {
		t.Fatalf("%d extra calls, want 1 to %d", extra, limit)
	}
	t.Logf("%d requests caused %d retries", requests, extra)
}

func TestS05_DoesNotRetryTimeouts(t *testing.T) {
	var calls atomic.Int32
	stop := make(chan struct{})
	backend := startBackend(t, func(http.ResponseWriter, *http.Request) { calls.Add(1); <-stop })
	defer close(stop)
	route := testRoute(t, backend.URL)
	route.Timeouts.FirstByte = 50 * time.Millisecond
	gw, _ := startGateway(t, route)
	do(t, newReq(t, "GET", gw.URL, nil))
	if calls.Load() != 1 {
		t.Fatalf("backend called %d times", calls.Load())
	}
}

// http.Transport repeats a request once per dead pooled connection. Our single
// budgeted retry must be the only repeat, however many connections are waiting.
func TestS05_TransportNeverReplays(t *testing.T) {
	const pooled = 50
	tests := []struct {
		name, method string
		header       http.Header
		want         int32 // most copies the backend may receive
	}{
		{"GET", "GET", nil, 2},
		{"POST", "POST", nil, 1},
		{"POST with key", "POST", http.Header{"Idempotency-Key": {"k"}}, 1},
		{"POST with empty key", "POST", http.Header{"Idempotency-Key": {""}}, 1},
		{"DELETE with empty X- key", "DELETE", http.Header{"X-Idempotency-Key": {""}}, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var crashes, waiting atomic.Int32
			release := make(chan struct{})
			backend := startBackend(t, func(_ http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/crash" {
					crashes.Add(1)
					panic(http.ErrAbortHandler) // closes the connection without answering
				}
				if waiting.Add(1) == pooled {
					close(release)
				}
				<-release
			})
			gw, _ := startGateway(t, testRoute(t, backend.URL))
			var wg sync.WaitGroup
			for range pooled { // held open together, so each needs its own connection
				wg.Go(func() {
					if res, err := http.Get(gw.URL + "/warm"); err == nil {
						_ = res.Body.Close()
					}
				})
			}
			wg.Wait()
			req := newReq(t, tc.method, gw.URL+"/crash", nil)
			for k, v := range tc.header {
				req.Header[k] = v
			}
			res, _ := do(t, req)
			if n := crashes.Load(); n < 1 || n > tc.want || res.StatusCode != http.StatusBadGateway {
				t.Fatalf("backend received %d copies, want at most %d; status %d", n, tc.want, res.StatusCode)
			}
		})
	}
}

func TestS05_StalledErrorBodyDoesNotDelayRetry(t *testing.T) {
	var calls atomic.Int32
	stop := make(chan struct{})
	backend := startBackend(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "partial")
			w.(http.Flusher).Flush()
			<-stop
		}
	})
	defer close(stop)
	gw, _ := startGateway(t, testRoute(t, backend.URL))
	begin := time.Now()
	res, _ := do(t, newReq(t, "GET", gw.URL, nil))
	if res.StatusCode != 200 || time.Since(begin) > 2*time.Second {
		t.Fatalf("status %d after %v", res.StatusCode, time.Since(begin))
	}
}

func TestS05_OneBudgetPerBackendAddress(t *testing.T) {
	keys := map[string]bool{}
	for _, s := range []string{"http://localhost", "http://LOCALHOST:80", "http://Localhost:80/"} {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		keys[backendKey(u)] = true
	}
	if len(keys) != 1 {
		t.Fatalf("one backend has %d budgets: %v", len(keys), keys)
	}
}

func TestProxy_QueryIsForwardedExactlyOrRefused(t *testing.T) {
	var got atomic.Value
	backend := startBackend(t, func(_ http.ResponseWriter, r *http.Request) { got.Store(r.URL.RawQuery) })
	gw, _ := startGateway(t, testRoute(t, backend.URL))
	for query, want := range map[string]int{
		"ids=1;2&confirm=yes": 400, "note=100%&z=1": 400,
		"z=1&a=2&a=1&empty=&x=%2F+y": 200,
	} {
		got.Store("not called")
		res, _ := do(t, newReq(t, "DELETE", gw.URL+"/orders?"+query, nil))
		if res.StatusCode != want {
			t.Errorf("%q: status %d, want %d", query, res.StatusCode, want)
		}
		if want == 200 && got.Load() != query || want == 400 && got.Load() != "not called" {
			t.Errorf("%q: backend saw %q", query, got.Load())
		}
	}
}

func TestProxy_CallerFaultsAreNotBlamedOnBackend(t *testing.T) {
	backend := startBackend(t, func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) })
	gw, _ := startGateway(t, testRoute(t, backend.URL))
	c, err := net.Dial("tcp", gw.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nhello\r\n0\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(res.Body); res.StatusCode != 400 || !strings.Contains(string(b), apierr.CodeBadBody) {
		t.Fatalf("status %d: %s", res.StatusCode, b)
	}
}

func TestProxy_UnrequestedUpgradeClosesConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closed := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_, _ = br.ReadByte() // returns when the gateway hangs up
		close(closed)
	}()
	gw, _ := startGateway(t, testRoute(t, "http://"+ln.Addr().String()))
	if res, _ := do(t, newReq(t, "POST", gw.URL, nil)); res.StatusCode != http.StatusBadGateway {
		t.Errorf("status %d", res.StatusCode)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("backend connection left open")
	}
}

// Ending the backend call is not enough: the handler itself must return, or a
// client that never reads keeps a goroutine and a socket forever.
func TestS02_ClientThatStopsReadingIsDisconnected(t *testing.T) {
	t.Parallel()
	backend := startBackend(t, func(w http.ResponseWriter, _ *http.Request) {
		chunk := make([]byte, 1<<20)
		for {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	route := testRoute(t, backend.URL)
	route.Timeouts.Total = 200 * time.Millisecond
	log := slog.New(slog.DiscardHandler)
	p, err := New([]config.Route{route}, Options{Dialer: plainDialer, Log: log}, nil)
	if err != nil {
		t.Fatal(err)
	}
	returned := make(chan struct{})
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(returned)
		p.Handler(&route).ServeHTTP(w, r)
	}))
	c, err := net.Dial("tcp", gw.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// Close the client first: Server.Close waits for open handlers.
	t.Cleanup(func() { _ = c.Close(); gw.Close(); p.Close() })
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n") // and never read the reply
	select {
	case <-returned:
	case <-time.After(writeGrace + 5*time.Second):
		t.Fatal("the handler is still blocked writing to a client that never reads")
	}
}

func TestProxy_ErrorsDoNotRevealBackendAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // nothing listens here now
	gw, _ := startGateway(t, testRoute(t, "http://"+addr))
	res, body := do(t, newReq(t, "GET", gw.URL, nil))
	_, port, _ := net.SplitHostPort(addr)
	if res.StatusCode != http.StatusBadGateway || strings.Contains(body, port) || strings.Contains(body, "dial") {
		t.Fatalf("status %d body %s", res.StatusCode, body)
	}
}

func plainDialer(timeout time.Duration) *net.Dialer { return &net.Dialer{Timeout: timeout} }

func TestS29_BackendTrailersCannotForgeTheRequestID(t *testing.T) {
	for _, declared := range []bool{true, false} {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			name := http.TrailerPrefix + "X-Request-Id"
			if declared {
				name = "X-Request-Id"
				w.Header().Set("Trailer", name)
			}
			_, _ = io.WriteString(w, "body")
			w.(http.Flusher).Flush()
			w.Header().Set(name, "forged")
		}))
		u, _ := url.Parse(backend.URL)
		route := config.Route{ID: "r", Host: "h", Backend: u, Timeouts: config.Timeouts{Connect: time.Second, FirstByte: time.Second, ResponseIdle: time.Second, Total: 5 * time.Second}}
		p, err := New([]config.Route{route}, Options{Dialer: plainDialer, Log: slog.New(slog.DiscardHandler)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		front := httptest.NewServer(p.Handler(&route))
		res, err := http.Get(front.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		if got, announced := res.Trailer["X-Request-Id"]; announced {
			t.Errorf("declared=%v: trailer request ID %q", declared, got)
		}
		front.Close()
		p.Close()
		backend.Close()
	}
}
