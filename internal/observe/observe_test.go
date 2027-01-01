package observe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
)

// syncBuffer lets the test read logs while the server goroutine writes them.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type harness struct {
	url   string
	logs  *syncBuffer
	spans *tracetest.SpanRecorder
	srv   *httptest.Server
}

func newHarness(t *testing.T, next http.HandlerFunc) *harness {
	t.Helper()
	h := &harness{logs: &syncBuffer{}, spans: tracetest.NewSpanRecorder()}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(h.spans))
	h.srv = httptest.NewServer(Middleware(slog.New(slog.NewJSONHandler(h.logs, nil)), tp, next, nil))
	h.url = h.srv.URL
	t.Cleanup(h.srv.Close)
	return h
}

// reply is what the client got back, with the body already read and closed.
type reply struct {
	StatusCode int
	Header     http.Header
}

func (h *harness) do(t *testing.T, method, target string, header http.Header) (reply, string, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, h.url+target, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	res, err := h.srv.Client().Do(req)
	if err != nil {
		return reply{}, "", err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	return reply{res.StatusCode, res.Header}, string(body), err
}

// line closes the server, so every handler has finished, and returns the single
// access log line.
func (h *harness) line(t *testing.T) map[string]any {
	t.Helper()
	h.srv.Close()
	out := strings.TrimSuffix(h.logs.String(), "\n")
	if out == "" || strings.Contains(out, "\n") {
		t.Fatalf("want exactly one log line, got %q", out)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func (h *harness) span(t *testing.T) (sdktrace.ReadOnlySpan, map[string]any) {
	t.Helper()
	ended := h.spans.Ended()
	if len(ended) != 1 {
		t.Fatalf("want 1 span, got %d", len(ended))
	}
	attrs := map[string]any{}
	for _, a := range ended[0].Attributes() {
		attrs[string(a.Key)] = a.Value.AsInterface()
	}
	return ended[0], attrs
}

func TestS29_SameIDInResponseLogSpanAndBackendRequest(t *testing.T) {
	var fromCtx, fromHeader string
	h := newHarness(t, func(w http.ResponseWriter, r *http.Request) {
		fromCtx, fromHeader = RequestID(r.Context()), r.Header.Get(apierr.RequestIDHeader)
		SetRoute(r.Context(), "acme", "acme-orders")
		AddRetry(r.Context())
		AddRetry(r.Context())
		_, _ = io.WriteString(w, "hello")
	})
	res, _, err := h.do(t, http.MethodGet, "/orders/1", nil)
	if err != nil {
		t.Fatal(err)
	}
	id := res.Header.Get(apierr.RequestIDHeader)
	line := h.line(t)
	span, attrs := h.span(t)

	if len(id) < 22 || url.QueryEscape(id) != id {
		t.Fatalf("weak or unsafe ID %q", id)
	}
	for name, got := range map[string]any{"context": fromCtx, "request header": fromHeader, "log": line["request_id"], "span": attrs["request_id"]} {
		if got != id {
			t.Errorf("%s ID = %v, want %s", name, got, id)
		}
	}
	want := map[string]any{
		"method": "GET", "path": "/orders/1", "status": 200.0, "bytes": 5.0, "tenant": "acme",
		"route": "acme-orders", "retries": 2.0, "remote_ip": "127.0.0.1", "client_request_id": "",
		"trace_id": span.SpanContext().TraceID().String(),
	}
	for k, v := range want {
		if line[k] != v {
			t.Errorf("log %s = %v, want %v", k, line[k], v)
		}
	}
	if attrs["tenant"] != "acme" || attrs["route"] != "acme-orders" || attrs["http.response.status_code"] != int64(200) {
		t.Errorf("span attributes = %v", attrs)
	}
}

func TestS29_IDsDiffer(t *testing.T) {
	h := newHarness(t, func(http.ResponseWriter, *http.Request) {})
	a, _, errA := h.do(t, http.MethodGet, "/", nil)
	b, _, errB := h.do(t, http.MethodGet, "/", nil)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	if a.Header.Get(apierr.RequestIDHeader) == b.Header.Get(apierr.RequestIDHeader) {
		t.Fatal("two requests got the same ID")
	}
}

func TestS29_SecretsNeverLoggedOrTraced(t *testing.T) {
	h := newHarness(t, func(http.ResponseWriter, *http.Request) {})
	req := "/p?api_key=SECRET-query"
	_, _, err := h.do(t, http.MethodGet, req, http.Header{
		"Authorization": {"Bearer SECRET-auth"},
		"Cookie":        {"session=SECRET-cookie"},
		"X-Api-Key":     {"SECRET-header"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.line(t)
	span, attrs := h.span(t)
	traced, err := json.Marshal([]any{span.Name(), attrs, span.Events(), span.Status()})
	if err != nil {
		t.Fatal(err)
	}
	if all := h.logs.String() + string(traced); strings.Contains(all, "SECRET") {
		t.Fatalf("secret leaked: %s", all)
	}
}

func TestS29_ForgedIDIsNotTrusted(t *testing.T) {
	tests := []struct{ name, sent, logged string }{
		{"plausible", "abc-123_x.y", "abc-123_x.y"},
		{"injection", `a" ,"status":999 <x>`, "astatus999x"},
		{"long", strings.Repeat("a", 500), strings.Repeat("a", 64)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var forwarded []string
			h := newHarness(t, func(_ http.ResponseWriter, r *http.Request) {
				forwarded = r.Header.Values(apierr.RequestIDHeader)
			})
			res, _, err := h.do(t, http.MethodGet, "/", http.Header{apierr.RequestIDHeader: {tc.sent, "second"}})
			if err != nil {
				t.Fatal(err)
			}
			id := res.Header.Get(apierr.RequestIDHeader)
			line := h.line(t)
			if id == tc.sent || line["request_id"] != id || len(forwarded) != 1 || forwarded[0] != id {
				t.Fatalf("id=%q forwarded=%q log=%v", id, forwarded, line["request_id"])
			}
			if line["client_request_id"] != tc.logged {
				t.Fatalf("client_request_id = %q, want %q", line["client_request_id"], tc.logged)
			}
		})
	}
}

func TestS29_InputCannotForgeLogLinesAndIsBounded(t *testing.T) {
	h := newHarness(t, func(http.ResponseWriter, *http.Request) {})
	if _, _, err := h.do(t, http.MethodGet, "/a%0A%7B%22msg%22:1%7D/"+strings.Repeat("x", 3000), nil); err != nil {
		t.Fatal(err)
	}
	path, _ := h.line(t)["path"].(string) // line also fails on a second line
	if len(path) != maxPath || strings.ContainsAny(path, "\r\n") {
		t.Fatalf("path len=%d %q", len(path), path)
	}
}

func TestS29_CallerTraceIsLinkedNotJoined(t *testing.T) {
	const caller = "4bf92f3577b34da6a3ce929d0e0e4736"
	h := newHarness(t, func(http.ResponseWriter, *http.Request) {})
	_, _, err := h.do(t, http.MethodGet, "/", http.Header{"Traceparent": {"00-" + caller + "-00f067aa0ba902b7-01"}})
	if err != nil {
		t.Fatal(err)
	}
	line := h.line(t)
	span, _ := h.span(t)
	if span.SpanContext().TraceID().String() == caller || line["trace_id"] == caller || span.Parent().IsValid() {
		t.Fatal("joined the caller's trace")
	}
	if len(span.Links()) != 1 || span.Links()[0].SpanContext.TraceID().String() != caller {
		t.Fatalf("links = %+v", span.Links())
	}
}

func TestS29_BackendCannotReplaceID(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(apierr.RequestIDHeader, "from-backend")
		if r.URL.Path == "/hints" {
			w.WriteHeader(http.StatusEarlyHints) // the proxy clears headers after this
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(backend.Close)
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) { p.SetURL(target) }}

	for _, path := range []string{"/", "/hints"} {
		h := newHarness(t, proxy.ServeHTTP)
		res, _, err := h.do(t, http.MethodGet, path, nil)
		if err != nil {
			t.Fatal(err)
		}
		line := h.line(t)
		if got := res.Header.Values(apierr.RequestIDHeader); len(got) != 1 || got[0] != line["request_id"] {
			t.Errorf("%s: response IDs %q, log %v", path, got, line["request_id"])
		}
		if line["status"] != 202.0 {
			t.Errorf("%s: status = %v, want 202 (1xx is not final)", path, line["status"])
		}
	}
}

func TestS29_HandlerThatWritesNothingCannotReplaceID(t *testing.T) {
	h := newHarness(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(apierr.RequestIDHeader, "forged")
	})
	res, _, err := h.do(t, http.MethodGet, "/", nil)
	if err != nil {
		t.Fatal(err)
	}
	line := h.line(t)
	if res.Header.Get(apierr.RequestIDHeader) != line["request_id"] || line["status"] != 200.0 || line["bytes"] != 0.0 {
		t.Fatalf("header=%q line=%v", res.Header.Get(apierr.RequestIDHeader), line)
	}
}

func TestS29_StreamingFlushAndResponseController(t *testing.T) {
	flushers := map[string]func(http.ResponseWriter) error{
		"ResponseController": func(w http.ResponseWriter) error { return http.NewResponseController(w).Flush() },
		"Flusher": func(w http.ResponseWriter) error {
			f, ok := w.(http.Flusher)
			if !ok {
				return http.ErrNotSupported
			}
			f.Flush()
			return nil
		},
	}
	for name, flush := range flushers {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			h := newHarness(t, func(w http.ResponseWriter, _ *http.Request) {
				// Deadlines are only reachable through Unwrap.
				if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Minute)); err != nil {
					t.Error(err)
				}
				_, _ = io.WriteString(w, "first\n")
				if err := flush(w); err != nil {
					t.Error(err)
				}
				<-release
				_, _ = io.WriteString(w, "second\n")
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.url, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			res, err := h.srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = res.Body.Close() }()
			br := bufio.NewReader(res.Body)
			// Arrives while the handler is still blocked, or the context times out.
			first, err := br.ReadString('\n')
			close(release)
			if err != nil || first != "first\n" {
				t.Fatalf("first=%q err=%v", first, err)
			}
			if rest, err := io.ReadAll(br); err != nil || string(rest) != "second\n" {
				t.Fatalf("rest=%q err=%v", rest, err)
			}
			if line := h.line(t); line["bytes"] != 13.0 || line["status"] != 200.0 {
				t.Fatalf("line = %v", line)
			}
		})
	}
}

func TestS29_PanicBeforeWriteGivesGeneric500(t *testing.T) {
	h := newHarness(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Set-Cookie", "a=b")
		panic("db password is hunter2")
	})
	res, body, err := h.do(t, http.MethodGet, "/", nil)
	if err != nil {
		t.Fatal(err)
	}
	id := res.Header.Get(apierr.RequestIDHeader)
	if res.StatusCode != 500 || !strings.Contains(body, apierr.CodeInternal) || !strings.Contains(body, id) ||
		strings.Contains(body, "hunter2") || res.Header.Get("Set-Cookie") != "" {
		t.Fatalf("status=%d headers=%v body=%s", res.StatusCode, res.Header, body)
	}
	line := h.line(t)
	if line["status"] != 500.0 || line["panic"] != "db password is hunter2" || line["level"] != "ERROR" || line["request_id"] != id {
		t.Fatalf("line = %v", line)
	}
	if span, attrs := h.span(t); attrs["http.response.status_code"] != int64(500) || span.Status().Description != "panic" {
		t.Fatalf("span status=%+v attrs=%v", span.Status(), attrs)
	}
}

func TestS29_AbortedRequestsDropTheConnectionAndAreLogged(t *testing.T) {
	tests := []struct {
		name   string
		value  any
		write  bool
		status float64
	}{
		{"abort before write", http.ErrAbortHandler, false, 0},
		{"abort after write", http.ErrAbortHandler, true, 200},
		{"panic after write", "boom", true, 200},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, func(w http.ResponseWriter, _ *http.Request) {
				if tc.write {
					_, _ = io.WriteString(w, "partial")
					_ = http.NewResponseController(w).Flush()
				}
				panic(tc.value)
			})
			// POST, so the client does not silently retry.
			if _, body, err := h.do(t, http.MethodPost, "/", nil); err == nil {
				t.Fatalf("client saw a complete response %q", body)
			}
			line := h.line(t)
			if line["aborted"] != true || line["status"] != tc.status {
				t.Fatalf("line = %v", line)
			}
			h.span(t)
		})
	}
}

func TestS29_HelpersWithoutRequestState(t *testing.T) {
	ctx := context.Background()
	SetRoute(ctx, "t", "r")
	AddRetry(ctx)
	if id := RequestID(ctx); id != "" {
		t.Fatalf("RequestID = %q", id)
	}
}

func TestS29_HelpersAreRaceFree(t *testing.T) {
	h := newHarness(t, func(_ http.ResponseWriter, r *http.Request) {
		var wg sync.WaitGroup
		for range 50 {
			wg.Go(func() {
				SetRoute(r.Context(), "t", "r")
				AddRetry(r.Context())
			})
		}
		wg.Wait()
	})
	if _, _, err := h.do(t, http.MethodGet, "/", nil); err != nil {
		t.Fatal(err)
	}
	if got := h.line(t)["retries"]; got != 50.0 {
		t.Fatalf("retries = %v", got)
	}
}

func TestS29_TracingOffStillLogs(t *testing.T) {
	tp, shutdown, err := NewTracerProvider(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tp.(noop.TracerProvider); !ok {
		t.Fatalf("provider = %T, want noop", tp)
	}
	var logs bytes.Buffer
	handler := Middleware(slog.New(slog.NewJSONHandler(&logs, nil)), tp, http.NotFoundHandler(), nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", http.NoBody))
	if !strings.Contains(logs.String(), `"trace_id":""`) || !strings.Contains(logs.String(), rec.Header().Get(apierr.RequestIDHeader)) {
		t.Fatalf("logs = %s", logs.String())
	}
	if err := shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestS29_TracerProviderExportsOverHTTP(t *testing.T) {
	paths := make(chan string, 1)
	collector := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		paths <- r.URL.Path
	}))
	defer collector.Close()

	tp, shutdown, err := NewTracerProvider(t.Context(), collector.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, span := tp.Tracer("test").Start(t.Context(), "x")
	span.End()
	if err := shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-paths:
		if p != "/v1/traces" {
			t.Fatalf("path = %q", p)
		}
	default:
		t.Fatal("nothing exported")
	}
}

func TestS29_TracerProviderRejectsBadEndpoint(t *testing.T) {
	for _, endpoint := range []string{"localhost:4318", "ftp://x", "http://", "://"} {
		if _, _, err := NewTracerProvider(t.Context(), endpoint); err == nil {
			t.Errorf("%q accepted", endpoint)
		}
	}
}

func TestS29_LoggedReasonIsBounded(t *testing.T) {
	h := newHarness(t, func(_ http.ResponseWriter, r *http.Request) { SetReason(r.Context(), strings.Repeat("x", 5000)) })
	if _, _, err := h.do(t, http.MethodGet, "/", nil); err != nil {
		t.Fatal(err)
	}
	if reason, _ := h.line(t)["reason"].(string); len(reason) != maxReason {
		t.Errorf("logged a reason of %d characters, want %d", len(reason), maxReason)
	}
}
