package proxy

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"
)

const (
	windowSeconds   = 10                      // long enough to smooth a blip, short enough to notice an outage
	breakerRequests = 20                      // fewer say little: one failure of two is not an outage
	breakerRatio    = 0.5                     // below this, most callers still get an answer
	breakerOpen     = 5 * time.Second         // a restarting backend gets a pause, and callers a short outage
	breakerSpread   = 2500 * time.Millisecond // added at random, so gateways do not all probe together
	probeLease      = 5 * time.Second         // a probe slower than this lets another request try
)

// unavailableError means that the request was not sent to the backend.
type unavailableError struct {
	reason string
	wait   time.Duration // when trying again makes sense
}

func (e *unavailableError) Error() string { return e.reason }

type outcome int

const (
	worked outcome = iota
	failed
	ignored // says nothing about the backend
)

// judge decides what an attempt says about the backend. A 500 may be about one
// request, and 4xx is about the caller, so both count as answers.
func judge(req *http.Request, res *http.Response, err error) outcome {
	if err == nil {
		switch res.StatusCode {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return failed
		}
		return worked
	}
	var ue *unavailableError
	if errors.As(err, &ue) || errors.Is(err, context.Canceled) {
		return ignored
	}
	ctx := req.Context()
	if c, ok := ctx.Value(callKey{}).(*call); ok && c.body != nil {
		// The caller's upload broke, or used up the time for the whole request.
		if c.body.failure() != nil || ctx.Err() != nil {
			return ignored
		}
	}
	return failed
}

// breaker stops sending requests to a backend that keeps failing (S-06). After a
// pause it lets one request through, and its result decides what happens next.
type breaker struct {
	at          target
	log         *slog.Logger
	minRequests int

	mu     sync.Mutex
	window [windowSeconds]second
	open   bool
	until  time.Time // while open: when the next probe may go
	era    int       // changes when the breaker opens or closes
}

type second struct {
	at            int64
	total, failed int
}

// permit remembers when an attempt was allowed. A result from before the last
// change says nothing about the state now.
type permit struct{ era int }

func newBreaker(at target, log *slog.Logger) *breaker {
	return &breaker{at: at, log: log, minRequests: breakerRequests}
}

// allow must be followed by report, unless it returns an error.
func (b *breaker) allow() (permit, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open {
		if wait := time.Until(b.until); wait > 0 {
			return permit{}, &unavailableError{reason: "circuit breaker is open", wait: wait}
		}
		b.until = time.Now().Add(probeLease) // this request is the probe
	}
	return permit{b.era}, nil
}

func (b *breaker) report(p permit, o outcome) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p.era != b.era {
		return
	}
	now := time.Now()
	switch {
	case b.open && o == worked:
		b.open = false
		b.era++
		b.log.Info("backend works again", "tenant", b.at.tenant, "backend", b.at.backend)
	case b.open && o == failed:
		b.trip(now)
	case b.open:
		b.until = now // the probe learned nothing, so the next request may try
	case o != ignored && b.count(now, o):
		b.trip(now)
		b.log.Warn("backend keeps failing; pausing requests to it", "tenant", b.at.tenant, "backend", b.at.backend)
	}
}

func (b *breaker) trip(now time.Time) {
	b.open = true
	b.era++
	b.until = now.Add(breakerOpen + rand.N(breakerSpread)) //nolint:gosec // spread, not a secret
	b.window = [windowSeconds]second{}
}

// count adds one result and reports whether failures have become too common.
func (b *breaker) count(now time.Time, o outcome) bool {
	sec := now.Unix()
	s := &b.window[sec%windowSeconds]
	if s.at != sec {
		*s = second{at: sec}
	}
	s.total++
	if o == worked {
		return false
	}
	s.failed++
	total, bad := 0, 0
	for _, s := range b.window {
		if s.at > sec-windowSeconds {
			total += s.total
			bad += s.failed
		}
	}
	return total >= b.minRequests && float64(bad) >= breakerRatio*float64(total)
}
