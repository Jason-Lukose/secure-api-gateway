package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func respond(status int) (*http.Response, error) {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: http.NoBody}, nil
}

func testBreaker() *breaker {
	return newBreaker(target{tenant: "acme", backend: "http://b.test:80"}, slog.New(slog.DiscardHandler))
}

func TestS06_BreakerOpensAndRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		status, calls := 503, 0
		b := testBreaker()
		rt := &retrier{budget: newBudget(), breaker: b, next: roundTrip(func(*http.Request) (*http.Response, error) {
			calls++
			return respond(status)
		})}
		post := func() (int, time.Duration) {
			req, _ := http.NewRequestWithContext(t.Context(), "POST", "http://b.test", strings.NewReader("x"))
			res, err := rt.RoundTrip(req)
			var ue *unavailableError
			if errors.As(err, &ue) {
				return 0, ue.wait
			}
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			return res.StatusCode, 0
		}
		for i := range breakerRequests {
			if got, _ := post(); got != 503 {
				t.Fatalf("request %d: %d, want the backend's own 503", i, got)
			}
		}
		calls = 0
		budget := rt.budget.tokens
		for range 100 {
			got, wait := post()
			if got != 0 || wait <= 0 || wait > breakerOpen+breakerSpread {
				t.Fatalf("open: status %d, wait %v", got, wait)
			}
		}
		if calls != 0 || rt.budget.tokens != budget {
			t.Fatalf("open: %d calls, budget went from %v to %v", calls, budget, rt.budget.tokens)
		}

		// One probe finds it still broken, so the pause starts again.
		time.Sleep(breakerOpen + breakerSpread)
		if got, _ := post(); got != 503 || calls != 1 {
			t.Fatalf("probe: status %d, %d calls", got, calls)
		}
		if got, _ := post(); got != 0 || calls != 1 {
			t.Fatalf("after a failed probe: status %d, %d calls", got, calls)
		}

		// A working backend gets one probe, then everything.
		status = 200
		time.Sleep(breakerOpen + breakerSpread)
		for range 50 {
			if got, _ := post(); got != 200 {
				t.Fatalf("recovered: status %d", got)
			}
		}
	})
}

// A GET is retried, but a probe must stay single.
func TestS06_ProbeIsNotRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		rt := &retrier{budget: newBudget(), breaker: testBreaker(), next: roundTrip(func(*http.Request) (*http.Response, error) {
			calls++
			return nil, errors.New("connection refused")
		})}
		get := func() {
			req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://b.test", nil)
			if _, err := rt.RoundTrip(req); err == nil { //nolint:bodyclose // there is no response
				t.Fatal("no error")
			}
		}
		for range breakerRequests {
			get()
		}
		time.Sleep(breakerOpen + breakerSpread)
		calls, rt.budget.tokens = 0, budgetBurst // so that only the breaker can stop a retry
		get()
		if calls != 1 {
			t.Fatalf("the probe reached the backend %d times", calls)
		}
	})
}

func TestS06_OneProbeAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := testBreaker()
		for range breakerRequests {
			p, _ := b.allow()
			b.report(p, failed)
		}
		stale := permit{} // from before the breaker opened
		time.Sleep(breakerOpen + breakerSpread)

		var passed atomic.Int32
		var probe permit
		var wg sync.WaitGroup
		for range 50 {
			wg.Go(func() {
				if p, err := b.allow(); err == nil {
					passed.Add(1)
					probe = p
				}
			})
		}
		wg.Wait()
		if n := passed.Load(); n != 1 {
			t.Fatalf("%d probes at once, want 1", n)
		}
		b.report(stale, worked)
		if _, err := b.allow(); err == nil {
			t.Fatal("a result from before the outage closed the breaker")
		}
		// A probe whose caller left must not keep the backend out of use.
		b.report(probe, ignored)
		probe, err := b.allow()
		if err != nil {
			t.Fatal("no new probe after one that learned nothing")
		}
		// Neither must one that hangs, but its late success still counts.
		time.Sleep(probeLease)
		if _, err := b.allow(); err != nil {
			t.Fatal("no new probe after one that hangs")
		}
		b.report(probe, worked)
		if b.open {
			t.Fatal("a slow but successful probe did not close the breaker")
		}
	})
}

func TestS06_BreakerNeedsEnoughFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		feed := func(b *breaker, n int, o outcome) {
			for range n {
				if p, err := b.allow(); err == nil {
					b.report(p, o)
				}
			}
		}
		b := testBreaker()
		feed(b, breakerRequests-1, failed)
		if b.open {
			t.Error("opened before the minimum number of requests")
		}
		time.Sleep((windowSeconds + 3) * time.Second)
		feed(b, 1, failed)
		if b.open {
			t.Error("old failures still count")
		}
		b = testBreaker()
		feed(b, 60, worked)
		feed(b, 59, failed)
		if b.open {
			t.Error("opened below the failure ratio")
		}
		feed(b, 1, failed)
		if !b.open {
			t.Error("did not open at the failure ratio")
		}
		b = testBreaker()
		feed(b, 1000, ignored)
		if b.open {
			t.Error("results that say nothing opened the breaker")
		}
	})
}

func TestS06_WhatCountsAsAFailure(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	brokenUpload := context.WithValue(context.Background(), callKey{}, &call{body: &trackedBody{err: &http.MaxBytesError{}}})
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		status int
		err    error
		want   outcome
	}{
		{"200", nil, 200, nil, worked},
		{"404", nil, 404, nil, worked},
		{"429", nil, 429, nil, worked},
		{"500", nil, 500, nil, worked},
		{"502", nil, 502, nil, failed},
		{"503", nil, 503, nil, failed},
		{"504", nil, 504, nil, failed},
		{"refused", nil, 0, errors.New("connection refused"), failed},
		{"timeout", nil, 0, context.DeadlineExceeded, failed},
		{"client left", canceled, 0, context.Canceled, ignored},
		{"upload too large", brokenUpload, 0, errors.New("write failed"), ignored},
		{"no certificate", nil, 0, &unavailableError{}, ignored},
	} {
		ctx := tc.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://b.test", nil)
		var res *http.Response
		if tc.err == nil {
			res = &http.Response{StatusCode: tc.status}
		}
		if got := judge(req, res, tc.err); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Through a real gateway: the answer callers see, one tenant's trouble staying its
// own, and a reload that does not forget.
func TestS06_OpenBreakerAnswersWithoutTheBackend(t *testing.T) {
	var calls atomic.Int32
	backend := startBackend(t, func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(502) })
	mine, other := testRoute(t, backend.URL), testRoute(t, backend.URL)
	other.ID, other.Tenant = "r2", "globex"
	opt := Options{Dialer: plainDialer, Log: slog.New(slog.DiscardHandler)}
	p, err := New([]config.Route{mine, other}, opt, nil)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(p *Proxy, r config.Route) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		p.Handler(&r).ServeHTTP(w, httptest.NewRequest("POST", "/", nil))
		return w
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range breakerRequests {
				ask(p, mine)
			}
		})
	}
	wg.Wait()
	calls.Store(0)
	check := func(p *Proxy, when string) {
		t.Helper()
		w := ask(p, mine)
		seconds, _ := strconv.Atoi(w.Header().Get("Retry-After"))
		if w.Code != 503 || !strings.Contains(w.Body.String(), `"backend_unavailable"`) || seconds < 1 || seconds > 8 || calls.Load() != 0 {
			t.Fatalf("%s: status %d, Retry-After %d, %d calls: %s", when, w.Code, seconds, calls.Load(), w.Body)
		}
	}
	check(p, "open")

	mine.Timeouts.Total++ // a change that leaves the backend alone
	next, err := New([]config.Route{mine, other}, opt, p)
	if err != nil {
		t.Fatal(err)
	}
	p.Replace(next)
	defer next.Close()
	check(next, "after a reload")
	if w := ask(next, other); w.Code != 502 || calls.Load() != 1 {
		t.Errorf("another tenant with the same backend: status %d, %d calls", w.Code, calls.Load())
	}
}

func TestS06_HealthCheckTurnsARouteOffAndOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		r := testRoute(t, "http://b.test")
		r.HealthPath = "/healthz"
		p, err := New([]config.Route{r}, Options{Dialer: plainDialer, Log: slog.New(slog.NewTextHandler(&logs, nil))}, nil)
		if err != nil {
			t.Fatal(err)
		}
		var status atomic.Int32
		var asked atomic.Int32
		status.Store(200)
		var check *healthCheck
		for _, check = range p.checks { //nolint:revive // the only one
		}
		ask := roundTrip(func(req *http.Request) (*http.Response, error) {
			asked.Add(1)
			if req.URL.String() != "http://b.test/healthz" || req.Method != "GET" {
				t.Errorf("asked %s %s", req.Method, req.URL)
			}
			return respond(int(status.Load()))
		})
		check.next = ask
		p.Start()
		p.Start() // must not start a second one
		want := func(down bool, when string) {
			t.Helper()
			synctest.Wait()
			if check.down.Load() != down {
				t.Fatalf("%s: down = %v", when, !down)
			}
		}
		want(false, "working")
		status.Store(302) // a redirect is not an answer, and is not followed
		time.Sleep(2*healthEvery + time.Second)
		want(false, "two failures")
		time.Sleep(healthEvery)
		want(true, "three failures")
		w := httptest.NewRecorder()
		p.Handler(&r).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != 503 || w.Header().Get("Retry-After") != "10" {
			t.Fatalf("down: status %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
		}

		// A reload keeps the running check and what it knows.
		next, err := New([]config.Route{r}, Options{Dialer: plainDialer, Log: slog.New(slog.DiscardHandler)}, p)
		if err != nil {
			t.Fatal(err)
		}
		next.Start()
		p.Replace(next)
		want(true, "after a reload")
		status.Store(204)
		time.Sleep(healthEvery)
		want(false, "one success")
		if n := asked.Load(); n != 5 {
			t.Errorf("asked %d times in 41 seconds, want 5", n)
		}

		// Without its route, the check stops.
		empty, err := New(nil, Options{Dialer: plainDialer, Log: slog.New(slog.DiscardHandler)}, next)
		if err != nil {
			t.Fatal(err)
		}
		next.Replace(empty)
		asked.Store(0)
		time.Sleep(10 * healthEvery)
		if n := asked.Load(); n != 0 {
			t.Errorf("asked %d times after the route was gone", n)
		}
		if n := strings.Count(logs.String(), "health check"); n != 2 {
			t.Errorf("%d log lines, want one for each change:\n%s", n, logs.String())
		}
	})
}

// The real check: a slow backend fails it, an endless body does not hold it, and
// it stops with the proxy.
func TestS06_HealthCheckOverTheNetwork(t *testing.T) {
	var redirected atomic.Bool
	release := make(chan struct{})
	backend := startBackend(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/endless":
			for r.Context().Err() == nil {
				if _, err := io.WriteString(w, strings.Repeat("x", 1<<16)); err != nil {
					return
				}
			}
		case "/redirect":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case "/elsewhere":
			redirected.Store(true)
		case "/slow":
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
	})
	defer close(release)
	for path, ok := range map[string]bool{"/ok": true, "/endless": true, "/redirect": false, "/slow": false} {
		r := testRoute(t, backend.URL)
		r.HealthPath = path
		c := newHealthCheck(target{path: path}, r, Options{Dialer: plainDialer, Log: slog.New(slog.DiscardHandler)})
		begin := time.Now()
		if err := c.ask(t.Context()); (err == nil) != ok {
			t.Errorf("%s: %v", path, err)
		}
		if took := time.Since(begin); took > healthTimeout+time.Second {
			t.Errorf("%s took %v", path, took)
		}
	}
	if redirected.Load() {
		t.Error("the check followed a redirect")
	}
}
