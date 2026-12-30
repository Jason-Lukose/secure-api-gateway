package proxy

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
)

const (
	budgetBurst   = 10.0 // retries allowed before any traffic has earned more
	budgetPerCall = 0.1  // each request earns a tenth of a retry: about 10% extra load
	maxRetryDelay = 25 * time.Millisecond
)

// budget caps retries for one backend. Without it, a failing backend would get
// twice its normal traffic at the moment it can least handle it (S-05).
type budget struct {
	mu     sync.Mutex
	tokens float64
}

func newBudget() *budget { return &budget{tokens: budgetBurst} }

func (b *budget) earn() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens = min(b.tokens+budgetPerCall, budgetBurst)
}

// spend takes one retry if the budget allows it.
func (b *budget) spend() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// retrier sends a request and repeats it at most once when that is safe.
type retrier struct {
	next    http.RoundTripper
	budget  *budget
	breaker *breaker
	health  *healthCheck // nil when the route has none
}

func (t *retrier) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.health != nil && t.health.down.Load() {
		return nil, &unavailableError{reason: "backend failed its health check", wait: healthEvery}
	}
	pass, err := t.breaker.allow()
	if err != nil {
		return nil, err
	}
	t.budget.earn()
	if !safeToRepeat(req) {
		if claimsIdempotent(req) {
			req = withoutReplay(req)
		}
		return t.send(req, pass)
	}
	res, err := t.send(withoutReplay(req), pass)
	if !worthRetrying(req.Context(), res, err) {
		return res, err
	}
	// The first try may have opened the breaker, or been its single probe.
	pass, open := t.breaker.allow()
	if open != nil {
		return res, err
	}
	if !t.budget.spend() {
		t.breaker.report(pass, ignored)
		return res, err
	}
	if res != nil {
		// Do not drain the body to save the connection: a failing backend may
		// never finish sending it.
		_ = res.Body.Close()
	}
	if err := sleep(req.Context(), rand.N(maxRetryDelay)); err != nil { //nolint:gosec // jitter, not a secret
		t.breaker.report(pass, ignored)
		return nil, err
	}
	observe.AddRetry(req.Context())
	return t.send(withoutReplay(req), pass)
}

// send makes one attempt and tells the breaker how it went.
func (t *retrier) send(req *http.Request, pass permit) (*http.Response, error) {
	res, err := t.next.RoundTrip(req)
	t.breaker.report(pass, judge(req, res, err))
	return res, err
}

// withoutReplay stops http.Transport from repeating the request by itself. It
// does so once for every dead connection in the pool, so a backend that crashes
// on a request could receive it hundreds of times. A body the transport cannot
// rewind disables that, and this one adds nothing to the request.
func withoutReplay(req *http.Request) *http.Request {
	if req.Body != nil && req.Body != http.NoBody {
		return req // a caller's body cannot be rewound either
	}
	out := req.WithContext(req.Context()) // shallow copy: a RoundTripper must not change its input
	out.Body = emptyBody{}
	return out
}

type emptyBody struct{}

func (emptyBody) Read([]byte) (int, error) { return 0, io.EOF }
func (emptyBody) Close() error             { return nil }

// claimsIdempotent reports whether the transport would treat an unsafe request as
// repeatable. It checks that the header is present, as the transport does; an
// empty value counts. We do not know that the backend honors the header.
func claimsIdempotent(req *http.Request) bool {
	return len(req.Header["Idempotency-Key"]) > 0 || len(req.Header["X-Idempotency-Key"]) > 0
}

func safeToRepeat(req *http.Request) bool {
	if req.Body != nil && req.Body != http.NoBody {
		return false
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// worthRetrying accepts failures that a second try could fix. Timeouts are left
// out: the backend is already slow, and repeating the call adds to its load.
func worthRetrying(ctx context.Context, res *http.Response, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	if err != nil {
		var ue *unavailableError
		if errors.As(err, &ue) {
			return false
		}
		var ne net.Error
		return !errors.As(err, &ne) || !ne.Timeout()
	}
	if res.Header.Get("Retry-After") != "" {
		return false // the backend asked us to wait
	}
	return res.StatusCode == http.StatusBadGateway || res.StatusCode == http.StatusServiceUnavailable
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
