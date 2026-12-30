package proxy

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
)

const (
	budgetBurst   = 10.0 // retries allowed before any traffic has earned more
	budgetPerCall = 0.1  // each request earns a tenth of a retry: about 10% extra load
	maxRetryDelay = 25 * time.Millisecond
	drainLimit    = 4 << 10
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

// charge records a retry that has already happened. It may push the budget below
// zero, which blocks our own retries until traffic earns it back.
func (b *budget) charge() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens--
}

// retrier sends a request and repeats it at most once when that is safe.
type retrier struct {
	next   http.RoundTripper
	budget *budget
}

func (t *retrier) RoundTrip(req *http.Request) (*http.Response, error) {
	t.budget.earn()
	if !safeToRepeat(req) {
		blockTransportReplay(req)
		return t.send(req)
	}
	res, err := t.send(req)
	if !worthRetrying(req.Context(), res, err) || !t.budget.spend() {
		return res, err
	}
	if res != nil {
		// Drain a little so the connection can be reused, then discard it.
		_, _ = io.CopyN(io.Discard, res.Body, drainLimit)
		_ = res.Body.Close()
	}
	if err := sleep(req.Context(), rand.N(maxRetryDelay)); err != nil { //nolint:gosec // jitter, not a secret
		return nil, err
	}
	observe.AddRetry(req.Context())
	return t.send(req)
}

// send makes one attempt. http.Transport may repeat a request by itself when a
// reused connection turns out to be dead. That is hidden from callers, so count
// the connections it takes and charge the extra ones to the budget.
func (t *retrier) send(req *http.Request) (*http.Response, error) {
	conns := 0
	ctx := httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) {
			conns++
			if conns > 1 {
				t.budget.charge()
				observe.AddRetry(req.Context())
			}
		},
	})
	return t.next.RoundTrip(req.WithContext(ctx))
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

// blockTransportReplay stops http.Transport from repeating a body-less POST that
// carries an Idempotency-Key. The transport trusts that header, but we do not
// know whether the backend honors it. A body it cannot rewind disables replay.
func blockTransportReplay(req *http.Request) {
	if req.Body == nil || req.Body == http.NoBody {
		if req.Header.Get("Idempotency-Key") != "" || req.Header.Get("X-Idempotency-Key") != "" {
			req.Body = emptyBody{}
		}
	}
}

type emptyBody struct{}

func (emptyBody) Read([]byte) (int, error) { return 0, io.EOF }
func (emptyBody) Close() error             { return nil }

// worthRetrying accepts failures that a second try could fix. Timeouts are left
// out: the backend is already slow, and repeating the call adds to its load.
func worthRetrying(ctx context.Context, res *http.Response, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	if err != nil {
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
