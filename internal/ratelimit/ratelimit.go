// Package ratelimit limits requests with a token bucket kept in Redis, so the
// limit holds across gateway instances (S-14).
package ratelimit

import (
	"context"
	"crypto/sha256"
	_ "embed" // for bucket.lua
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

// Decision is the answer for one request.
type Decision struct {
	Allowed    bool
	Remaining  int           // whole requests that could be made right now
	RetryAfter time.Duration // when denied, time until one request is allowed
}

// Key names one counter.
type Key struct {
	Tenant, Route, Subject string // Subject is a client ID or an address
}

// ErrUnavailable means Redis is down and the request must be refused.
var ErrUnavailable = errors.New("rate limiter unavailable")

const (
	keyPrefix      = "rl:v1:" // change the version if the stored format changes
	defaultTimeout = 100 * time.Millisecond
	// outageShare divides the limit for local buckets during an outage, because
	// each instance then counts alone.
	outageShare = 10
)

//go:embed bucket.lua
var luaSource string

// script.Run sends EVALSHA, and EVAL if Redis no longer has the script.
var script = redis.NewScript(luaSource)

// Limiter decides whether requests are within their limit. It is safe for
// concurrent use.
type Limiter struct {
	rdb     redis.UniversalClient
	timeout time.Duration
	breaker breaker
	denied  denials
	local   *localBuckets
}

// New returns a Limiter. With a nil rdb there is only one instance, so it
// counts in memory with the full limit.
func New(rdb redis.UniversalClient, timeout time.Duration) *Limiter {
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &Limiter{
		rdb:     rdb,
		timeout: timeout,
		breaker: breaker{log: slog.Default()},
		denied:  denials{m: map[[32]byte]denial{}},
		local:   newLocalBuckets(),
	}
}

// Allow takes one request from the bucket for k. When Redis is down, down and
// unsafeMethod choose between ErrUnavailable and a smaller local limit.
func (l *Limiter) Allow(ctx context.Context, k Key, limit config.RateLimit, down config.RedisDown, unsafeMethod bool) (Decision, error) {
	// A caller who has gone away says nothing about Redis.
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	limit.PerMinute = max(limit.PerMinute, 1)
	limit.Burst = min(max(limit.Burst, 1), maxBurst)
	hash := hashKey(k)

	if l.rdb == nil {
		return l.local.allow(hash, k, limit), nil
	}

	if wait := l.denied.check(hash, limit, l.timeout); wait > 0 {
		return Decision{RetryAfter: wait}, nil
	}
	if call, probe := l.breaker.enter(); call {
		started := time.Now()
		d, err := l.redisAllow(ctx, keyPrefix+hex.EncodeToString(hash[:]), limit)
		l.breaker.leave(probe, started, err)
		l.denied.record(hash, limit, d.RetryAfter) // 0 after an error
		if err == nil {
			return d, nil
		}
	}

	// Anything not listed here, including an unknown mode, is refused.
	if down == config.RedisDownLocal || (down == config.RedisDownAuto && !unsafeMethod) {
		limit.PerMinute = max(limit.PerMinute/outageShare, 1)
		limit.Burst = max(limit.Burst/outageShare, 1)
		return l.local.allow(hash, k, limit), nil
	}
	return Decision{}, ErrUnavailable
}

// redisAllow runs the script and waits at most l.timeout.
func (l *Limiter) redisAllow(ctx context.Context, key string, limit config.RateLimit) (Decision, error) {
	// Detached from the caller's cancellation, so that a disconnect cannot look
	// like a Redis failure. The wait is still bounded by the timeout.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), l.timeout)
	defer cancel()

	type result struct {
		values []int64
		err    error
	}
	done := make(chan result, 1) // buffered, so a late reply does not block
	// A goroutine, because go-redis ignores context deadlines while reading
	// unless the client was built with ContextTimeoutEnabled.
	go func() {
		v, err := script.Run(ctx, l.rdb, []string{key}, limit.PerMinute, limit.Burst).Int64Slice()
		done <- result{v, err}
	}()

	select {
	case <-ctx.Done():
		return Decision{}, fmt.Errorf("rate limit script: %w", ctx.Err())
	case r := <-done:
		if r.err != nil {
			return Decision{}, fmt.Errorf("rate limit script: %w", r.err)
		}
		if len(r.values) != 3 {
			return Decision{}, fmt.Errorf("rate limit script: got %d values, want 3", len(r.values))
		}
		return Decision{
			Allowed:    r.values[0] == 1,
			Remaining:  int(r.values[1]),
			RetryAfter: time.Duration(r.values[2]) * time.Microsecond,
		}, nil
	}
}

// hashKey gives every Key a different, fixed-length name. Each part is preceded
// by its length, so ("ab", "c") and ("a", "bc") differ (T-44).
func hashKey(k Key) [32]byte {
	var b []byte
	for _, part := range []string{k.Tenant, k.Route, k.Subject} {
		b = binary.BigEndian.AppendUint64(b, uint64(len(part)))
		b = append(b, part...)
	}
	return sha256.Sum256(b)
}

// RetryAfterHeader formats d for the Retry-After header of a 429: whole
// seconds, rounded up, at least 1.
func RetryAfterHeader(d time.Duration) string {
	seconds := int64(d / time.Second)
	if d%time.Second > 0 {
		seconds++
	}
	return strconv.FormatInt(max(seconds, 1), 10)
}
