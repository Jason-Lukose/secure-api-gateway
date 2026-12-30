package ratelimit

import (
	"log/slog"
	"sync"
	"time"
)

// retryEvery is how long Redis is skipped after a failure.
const retryEvery = 500 * time.Millisecond

// breaker stops every request from waiting out the timeout while Redis is down.
// After a failure all calls skip Redis for retryEvery, then one call at a time
// tries it. Only that probe can mark Redis as up again.
type breaker struct {
	mu      sync.Mutex
	log     *slog.Logger
	down    bool
	probing bool
	retryAt time.Time
	lastOK  time.Time // end of the last call that worked
}

// enter reports whether to call Redis, and whether this call is the probe.
func (b *breaker) enter() (call, probe bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.down {
		return true, false
	}
	if b.probing || time.Now().Before(b.retryAt) {
		return false, false
	}
	b.probing = true
	return true, true
}

// leave records the result of a call that began at started. It logs only when the
// state changes. One slow call is not an outage if others worked meanwhile.
func (b *breaker) leave(probe bool, started time.Time, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if probe {
		b.probing = false
	}
	if err == nil {
		b.lastOK = time.Now()
	}
	switch {
	case err != nil && !b.down && b.lastOK.After(started):
	case err != nil:
		if !b.down {
			b.log.Warn("rate limiter: Redis unavailable", "error", err)
		}
		b.down = true
		b.retryAt = time.Now().Add(retryEvery)
	case probe:
		b.down = false
		b.log.Info("rate limiter: Redis available again")
	}
}
