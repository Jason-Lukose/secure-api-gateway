package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// newTestServer runs the handler with the same server settings as main.
func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	h := newHandler()
	ts := httptest.NewUnstartedServer(h)
	ts.Config = newServer(h)
	ts.Start()
	t.Cleanup(ts.Close)
	return ts
}

func get(t *testing.T, c *http.Client, url string) (int, []byte) {
	t.Helper()
	res, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, body
}

func TestStatusCodes(t *testing.T) {
	ts := newTestServer(t)
	tests := []struct {
		path string
		want int
	}{
		{"/ok", 200},
		{"/orders/ok", 200},
		{"/a/b/c/echo", 200},
		{"/delay?ms=0", 200},
		{"/stream?mb=0", 200},
		{"/", 404},
		{"/nope", 404},
		{"/ok/extra", 404},
		{"/notok", 404},
		{"/ok/", 404},
		{"/delay", 400},
		{"/delay?ms=-1", 400},
		{"/delay?ms=abc", 400},
		{"/delay?ms=60001", 400},
		{"/fail?times=1", 400},
		{"/fail?key=a", 400},
		{"/fail?key=a&times=-1", 400},
		{"/fail?key=" + strings.Repeat("k", maxKeyLen+1) + "&times=1", 400},
		{"/stream", 400},
		{"/stream?mb=-1", 400},
		{"/stream?mb=2049", 400},
		{"/echo?bad=%zz", 400},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if got, body := get(t, ts.Client(), ts.URL+tt.path); got != tt.want {
				t.Errorf("status = %d, want %d (body %s)", got, tt.want, body)
			}
		})
	}
}

func TestEcho(t *testing.T) {
	ts := newTestServer(t)
	tests := []struct {
		name, method, path, body string
	}{
		{"no body", http.MethodGet, "/echo", ""},
		{"prefixed post", http.MethodPost, "/orders/echo", "hello"},
		{"large body", http.MethodPut, "/echo", strings.Repeat("abc", 1<<20)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest(tt.method, ts.URL+tt.path+"?a=1&a=2", strings.NewReader(tt.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "api.acme.test"
			req.Header.Add("X-Test", "one")
			req.Header.Add("X-Test", "two")
			res, err := ts.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = res.Body.Close() }()
			var got echoResponse
			if err := json.NewDecoder(res.Body).Decode(&got); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256([]byte(tt.body))
			if got.Method != tt.method || got.Host != "api.acme.test" || got.Path != tt.path {
				t.Errorf("got %s %s %s", got.Method, got.Host, got.Path)
			}
			if strings.Join(got.Query["a"], ",") != "1,2" {
				t.Errorf("query = %v", got.Query)
			}
			if strings.Join(got.Headers["X-Test"], ",") != "one,two" {
				t.Errorf("headers = %v", got.Headers)
			}
			if got.BodyLength != int64(len(tt.body)) || got.BodySHA256 != hex.EncodeToString(sum[:]) {
				t.Errorf("body length %d hash %s", got.BodyLength, got.BodySHA256)
			}
		})
	}
}

func TestDelayWaits(t *testing.T) {
	ts := newTestServer(t)
	start := time.Now()
	if status, _ := get(t, ts.Client(), ts.URL+"/delay?ms=100"); status != 200 {
		t.Fatalf("status = %d", status)
	}
	if d := time.Since(start); d < 100*time.Millisecond {
		t.Errorf("answered after %v, want at least 100ms", d)
	}
}

func TestDelayStopsWhenRequestIsCancelled(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/delay?ms=60000", nil)
	rec := httptest.NewRecorder()
	start := time.Now()
	newHandler().ServeHTTP(rec, req)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("handler ran for %v after cancel", d)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("wrote %q after cancel", rec.Body)
	}
}

func TestDelayStopsWhenClientWithBodyLeaves(t *testing.T) {
	h := newHandler()
	done := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		h.ServeHTTP(w, r)
	}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/delay?ms=60000", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	if res, err := ts.Client().Do(req); err == nil {
		_ = res.Body.Close()
		t.Fatal("want the client to time out")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("handler still waiting after the client left")
	}
}

func TestFail(t *testing.T) {
	ts := newTestServer(t)
	tests := []struct {
		query string
		want  []int
	}{
		{"key=a&times=2", []int{503, 503, 200, 200}},
		{"key=b&times=1", []int{503, 200}},
		{"key=c&times=0", []int{200}},
	}
	for _, tt := range tests {
		for i, want := range tt.want {
			if got, _ := get(t, ts.Client(), ts.URL+"/fail?"+tt.query); got != want {
				t.Errorf("%s request %d: status = %d, want %d", tt.query, i+1, got, want)
			}
		}
	}
}

func TestFailIsConcurrencySafe(t *testing.T) {
	h := newHandler()
	var mu sync.Mutex
	counts := map[int]int{}
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/fail?key=x&times=30", nil))
			mu.Lock()
			counts[rec.Code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if counts[503] != 30 || counts[200] != 70 {
		t.Errorf("counts = %v, want 30x503 and 70x200", counts)
	}
}

func TestFailKeyLimit(t *testing.T) {
	h := newHandler()
	call := func(key string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/fail?key="+key+"&times=2", nil))
		return rec.Code
	}
	for i := range maxFailKeys {
		call(strconv.Itoa(i))
	}
	if got := call("new"); got != http.StatusInsufficientStorage {
		t.Errorf("new key when full: status = %d, want 507", got)
	}
	if got := call("0"); got != http.StatusServiceUnavailable {
		t.Errorf("known key when full: status = %d, want 503", got)
	}
	if len(h.fails) != maxFailKeys {
		t.Errorf("stored %d keys, want %d", len(h.fails), maxFailKeys)
	}
}

func TestStream(t *testing.T) {
	ts := newTestServer(t)
	res, err := ts.Client().Get(ts.URL + "/big/stream?mb=3")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	n, err := io.Copy(io.Discard, res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3<<20 {
		t.Errorf("read %d bytes, want %d", n, 3<<20)
	}
	if res.ContentLength != -1 {
		t.Errorf("ContentLength = %d, want -1 (chunked)", res.ContentLength)
	}
}

func TestStats(t *testing.T) {
	ts := newTestServer(t)
	stats := func(c *http.Client) (s struct{ Requests, Connections int }) {
		_, body := get(t, c, ts.URL+"/stats")
		if err := json.Unmarshal(body, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	// One client reuses its connection.
	get(t, ts.Client(), ts.URL+"/ok")
	if s := stats(ts.Client()); s.Requests != 2 || s.Connections != 1 {
		t.Errorf("reused: %+v, want 2 requests, 1 connection", s)
	}

	// A separate transport has to open a second one.
	other := &http.Transport{}
	defer other.CloseIdleConnections()
	if s := stats(&http.Client{Transport: other}); s.Requests != 3 || s.Connections != 2 {
		t.Errorf("new transport: %+v, want 3 requests, 2 connections", s)
	}
}

func TestServeShutsDownOnCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, newServer(newHandler()), ln) }()

	if status, _ := get(t, http.DefaultClient, "http://"+ln.Addr().String()+"/ok"); status != 200 {
		t.Fatalf("status = %d", status)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve: %v", err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("serve did not return")
	}
}

func TestSlowFile(t *testing.T) {
	h := newHandler()
	h.slowFile = filepath.Join(t.TempDir(), "slow")
	took := func() time.Duration {
		start := time.Now()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/ok", nil))
		return time.Since(start)
	}
	if d := took(); d > 50*time.Millisecond {
		t.Errorf("without the file it took %v", d)
	}
	if err := os.WriteFile(h.slowFile, []byte("60\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if d := took(); d < 60*time.Millisecond {
		t.Errorf("with the file it took only %v", d)
	}
}
