package ratelimit

import (
	"sync"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

const (
	// unitsPerToken is the number of microseconds in a minute. See bucket.lua.
	unitsPerToken = 60_000_000
	// maxBurst keeps burst*unitsPerToken exact in Lua, whose numbers are doubles.
	maxBurst = 100_000_000

	// maxBuckets bounds the memory used by local buckets.
	maxBuckets    = 100_000
	sweepInterval = time.Second
)

type bucket struct {
	level int64 // units; unitsPerToken is one request
	at    int64 // when level was correct, in microseconds
	full  int64 // when the bucket is full again, so can be forgotten
}

// take is the Go form of bucket.lua.
func take(b *bucket, now int64, l config.RateLimit) Decision {
	perMinute := int64(l.PerMinute)
	capacity := int64(l.Burst) * unitsPerToken

	level := min(b.level, capacity)
	elapsed := max(now-b.at, 0)
	if elapsed >= ceilDiv(capacity-level, perMinute) {
		level = capacity
	} else {
		level += elapsed * perMinute
	}

	var d Decision
	if level >= unitsPerToken {
		d.Allowed = true
		level -= unitsPerToken
	} else {
		d.RetryAfter = time.Duration(ceilDiv(unitsPerToken-level, perMinute)) * time.Microsecond
	}
	d.Remaining = int(level / unitsPerToken)

	*b = bucket{level: level, at: now, full: now + ceilDiv(capacity-level, perMinute)}
	return d
}

func ceilDiv(a, b int64) int64 { return (a + b - 1) / b }

// localBuckets holds this instance's own counters.
//
// A live bucket is never evicted, because a caller could then reset its limit by
// flooding new names. Only full buckets are dropped. When there is no room, new
// subjects of one route share that route's overflow bucket.
type localBuckets struct {
	mu        sync.Mutex
	max       int
	now       func() time.Time
	start     time.Time // times are measured from here, on the monotonic clock
	buckets   map[[32]byte]*bucket
	overflow  map[[2]string]*bucket // by tenant and route, so bounded by the config
	nextSweep int64
}

func newLocalBuckets() *localBuckets {
	return &localBuckets{
		max:      maxBuckets,
		now:      time.Now,
		start:    time.Now(),
		buckets:  map[[32]byte]*bucket{},
		overflow: map[[2]string]*bucket{},
	}
}

func (s *localBuckets) allow(hash [32]byte, k Key, l config.RateLimit) Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().Sub(s.start).Microseconds()

	b := s.buckets[hash]
	if b == nil {
		if len(s.buckets) >= s.max && now >= s.nextSweep {
			s.sweep(now)
		}
		fresh := &bucket{level: int64(l.Burst) * unitsPerToken, at: now}
		if len(s.buckets) < s.max {
			b = fresh
			s.buckets[hash] = b
		} else {
			route := [2]string{k.Tenant, k.Route}
			if b = s.overflow[route]; b == nil {
				b = fresh
				s.overflow[route] = b
			}
		}
	}
	return take(b, now, l)
}

// sweep drops full buckets. It reads the whole map, so it runs at most once per
// sweepInterval.
func (s *localBuckets) sweep(now int64) {
	for hash, b := range s.buckets {
		if now >= b.full {
			delete(s.buckets, hash)
		}
	}
	s.nextSweep = now + sweepInterval.Microseconds()
}
