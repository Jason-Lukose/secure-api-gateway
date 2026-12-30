package ratelimit

import (
	"sync"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

const maxDenied = 100_000

// denials remembers who is over a limit and until when. Such a caller would only
// be refused again, so there is no need to ask Redis. Without this, one flood of
// refused requests can slow Redis down for every tenant.
type denials struct {
	mu sync.Mutex
	m  map[[32]byte]denial
}

type denial struct {
	limit config.RateLimit // a changed limit makes the entry void
	until time.Time
}

// check returns how long the caller is still refused, or 0 to ask Redis. When a
// refusal ends, one request asks first; for up to lease, others are refused.
func (d *denials) check(hash [32]byte, limit config.RateLimit, lease time.Duration) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	e, ok := d.m[hash]
	if !ok || e.limit != limit {
		return 0
	}
	if wait := time.Until(e.until); wait > 0 {
		return wait
	}
	d.m[hash] = denial{limit: limit, until: time.Now().Add(lease)}
	return 0
}

// record stores Redis's answer. wait is 0 unless the request was refused.
func (d *denials) record(hash [32]byte, limit config.RateLimit, wait time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if wait <= 0 {
		delete(d.m, hash)
		return
	}
	now := time.Now()
	if _, ok := d.m[hash]; !ok && len(d.m) >= maxDenied {
		for k, e := range d.m {
			if !now.Before(e.until) {
				delete(d.m, k)
			}
		}
		if len(d.m) >= maxDenied {
			return // memory stays bounded; Redis still knows
		}
	}
	d.m[hash] = denial{limit: limit, until: now.Add(wait)}
}
