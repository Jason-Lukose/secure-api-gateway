package ratelimit

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/testenv"
)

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

func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	old := slog.Default()
	t.Cleanup(func() { slog.SetDefault(old) })
	buf := &syncBuffer{}
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	return buf
}

func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// recovers waits until a strict route is served again.
func recovers(t *testing.T, l *Limiter, limit config.RateLimit) Decision {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		d, err := l.Allow(context.Background(), randomKey(), limit, config.RedisDownStrict, true)
		if err == nil {
			return d
		}
		if time.Now().After(deadline) {
			t.Fatalf("no recovery: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestS16_RedisDownBehaviour(t *testing.T) {
	limit := config.RateLimit{PerMinute: 600, Burst: 50}
	const localBurst = 5 // one tenth

	tests := []struct {
		mode   config.RedisDown
		unsafe bool
		local  bool // false: refused
	}{
		{config.RedisDownAuto, false, true},
		{config.RedisDownAuto, true, false},
		{config.RedisDownStrict, false, false},
		{config.RedisDownStrict, true, false},
		{config.RedisDownLocal, false, true},
		{config.RedisDownLocal, true, true},
		{"", false, false}, // unset: deny
	}
	addr := closedPort(t)
	for _, tc := range tests {
		l := New(client(t, addr), 50*time.Millisecond)
		k := randomKey()
		allowed, refused := 0, 0
		for range 20 {
			d, err := l.Allow(context.Background(), k, limit, tc.mode, tc.unsafe)
			switch {
			case errors.Is(err, ErrUnavailable):
				refused++
			case err != nil:
				t.Fatalf("%+v: %v", tc, err)
			}
			if d.Allowed {
				allowed++
			}
		}
		wantAllowed, wantRefused := 0, 20
		if tc.local {
			wantAllowed, wantRefused = localBurst, 0
		}
		if allowed != wantAllowed || refused != wantRefused {
			t.Errorf("mode %q unsafe %v: allowed %d refused %d, want %d and %d",
				tc.mode, tc.unsafe, allowed, refused, wantAllowed, wantRefused)
		}
	}

	// A small burst still leaves one request.
	l := New(client(t, addr), 50*time.Millisecond)
	d, err := l.Allow(context.Background(), randomKey(), config.RateLimit{PerMinute: 5, Burst: 3}, config.RedisDownLocal, false)
	if err != nil || !d.Allowed || d.Remaining != 0 {
		t.Errorf("small limit: %+v %v", d, err)
	}
}

func TestS16_RedisDownAndRecovery(t *testing.T) {
	limit := config.RateLimit{PerMinute: 600, Burst: 50}
	for _, outage := range []string{"refuse", "stall"} {
		t.Run(outage, func(t *testing.T) {
			logs := captureLog(t)
			p := newProxy(t)
			const timeout = 300 * time.Millisecond
			// Default client options: the limiter must bound the wait itself.
			l := New(client(t, p.addr), timeout)
			recovers(t, l, limit)

			p.set(outage)
			start := time.Now()
			_, err := l.Allow(context.Background(), randomKey(), limit, config.RedisDownStrict, true)
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("during outage: %v", err)
			}
			if took := time.Since(start); took > timeout+200*time.Millisecond {
				t.Errorf("first failure took %v, timeout is %v", took, timeout)
			}

			// Later requests must not each wait for the timeout.
			start = time.Now()
			for range 100 {
				_, _ = l.Allow(context.Background(), randomKey(), limit, config.RedisDownStrict, true)
			}
			if took := time.Since(start); took > timeout {
				t.Errorf("100 requests during the outage took %v", took)
			}

			// Stay down over several probes, with concurrent callers.
			var wg sync.WaitGroup
			stop := time.Now().Add(1500 * time.Millisecond)
			for range 8 {
				wg.Go(func() {
					for time.Now().Before(stop) {
						if _, err := l.Allow(context.Background(), randomKey(), limit, config.RedisDownAuto, false); err != nil {
							t.Errorf("safe method during outage: %v", err)
							return
						}
						time.Sleep(time.Millisecond)
					}
				})
			}
			wg.Wait()

			p.set("up")
			start = time.Now()
			// The full limit again proves the answer comes from Redis.
			if d := recovers(t, l, limit); d.Remaining != 49 {
				t.Errorf("after recovery: %+v, want 49 remaining", d)
			}
			t.Logf("recovered in %v", time.Since(start))

			got := logs.String()
			if strings.Count(got, "\n") != 2 || !strings.Contains(got, "Redis unavailable") || !strings.Contains(got, "available again") {
				t.Errorf("want one line per state change, got:\n%s", got)
			}
		})
	}
}

func TestS16_OnlyOneProbeAtATime(t *testing.T) {
	captureLog(t)
	b := breaker{log: slog.Default()}
	b.leave(false, time.Now(), errors.New("boom"))
	if call, _ := b.enter(); call {
		t.Fatal("called Redis right after a failure")
	}
	b.retryAt = time.Now()
	if call, probe := b.enter(); !call || !probe {
		t.Fatal("no probe after the pause")
	}
	b.retryAt = time.Now()
	if call, _ := b.enter(); call {
		t.Fatal("second probe while the first is running")
	}
	b.leave(false, time.Now(), nil) // a slow call from before the outage
	if !b.down {
		t.Fatal("only the probe may end the outage")
	}
	b.leave(true, time.Now(), nil)
	if call, probe := b.enter(); !call || probe {
		t.Fatal("not back to normal")
	}
}

func TestS16_CancelledCallerIsNotAnOutage(t *testing.T) {
	logs := captureLog(t)
	p := newProxy(t)
	l := New(client(t, p.addr), testTimeout)
	limit := config.RateLimit{PerMinute: 600, Burst: 50}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := l.Allow(ctx, randomKey(), limit, config.RedisDownStrict, false); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled before: %v", err)
	}

	// Cancelled while Redis is answering.
	recovers(t, l, limit)
	for i := range 200 {
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(time.Duration(i) * time.Microsecond)
			cancel()
		}()
		_, err := l.Allow(ctx, randomKey(), limit, config.RedisDownStrict, false)
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel during the call: %v", err)
		}
		cancel()
	}
	if got := logs.String(); got != "" {
		t.Errorf("cancellation logged an outage:\n%s", got)
	}
}

func TestS16_NoRedisUsesFullLimit(t *testing.T) {
	l := New(nil, 0)
	n, _ := drain(t, l, randomKey(), config.RateLimit{PerMinute: 1, Burst: 50})
	if n != 50 {
		t.Errorf("allowed %d, want the full burst of 50", n)
	}
}

func TestS16_LocalMemoryIsBounded(t *testing.T) {
	l := New(nil, 0)
	now := time.Now()
	l.local.now = func() time.Time { return now }
	l.local.max = 100
	limit := config.RateLimit{PerMinute: 60, Burst: 3}

	victim := Key{"acme", "r", "victim"}
	drain(t, l, victim, limit)

	var mu sync.Mutex
	allowed := 0
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Go(func() {
			for i := range 1000 {
				d := mustAllow(t, l, Key{"acme", "r", strings.Repeat("x", w+1) + "-" + time.Duration(i).String()}, limit)
				if d.Allowed {
					mu.Lock()
					allowed++
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()

	if n := len(l.local.buckets); n > 100 {
		t.Errorf("%d buckets, want at most 100", n)
	}
	// 99 new buckets got one request each; the rest shared one overflow bucket.
	if allowed != 99+3 {
		t.Errorf("flood was allowed %d requests, want %d", allowed, 99+3)
	}
	if mustAllow(t, l, victim, limit).Allowed {
		t.Error("the flood reset an existing bucket")
	}
	if !mustAllow(t, l, Key{"other", "r", "s"}, limit).Allowed {
		t.Error("one route's overflow affected another route")
	}

	// Once buckets are full again they are dropped, and there is room.
	now = now.Add(time.Hour)
	mustAllow(t, l, Key{"acme", "r", "later"}, limit)
	if n := len(l.local.buckets); n != 1 {
		t.Errorf("%d buckets after an hour, want 1", n)
	}
}

func TestS16_OneSlowCallIsNotAnOutage(t *testing.T) {
	captureLog(t)
	b := breaker{log: slog.Default()}
	started := time.Now()
	time.Sleep(time.Millisecond)
	b.leave(false, time.Now(), nil) // another call works while the slow one waits
	b.leave(false, started, errors.New("timeout"))
	if call, _ := b.enter(); !call {
		t.Fatal("one slow call switched Redis off for every tenant")
	}
	time.Sleep(time.Millisecond)
	b.leave(false, time.Now(), errors.New("refused")) // nothing has worked since
	if call, _ := b.enter(); call {
		t.Fatal("a real outage was not noticed")
	}
}

// A refused caller who keeps sending must not cost Redis anything.
func TestS14_RefusedFloodDoesNotReachRedis(t *testing.T) {
	addr := testenv.Redis(t)
	rdb := client(t, addr)
	var calls atomic.Int64
	rdb.AddHook(countCalls{&calls})
	l := New(rdb, testTimeout)
	k, limit := randomKey(), config.RateLimit{PerMinute: 60, Burst: 3}
	drain(t, l, k, limit)
	calls.Store(0)
	for range 10_000 {
		if d := mustAllow(t, l, k, limit); !d.Allowed && (d.RetryAfter <= 0 || d.RetryAfter > time.Second) {
			t.Fatalf("RetryAfter %v", d.RetryAfter)
		}
	}
	if n := calls.Load(); n > 5 {
		t.Errorf("10,000 refused requests made %d Redis calls", n)
	}
	// Raising the limit works at once.
	if !mustAllow(t, l, k, config.RateLimit{PerMinute: 6_000_000, Burst: 3}).Allowed {
		time.Sleep(time.Millisecond)
		if !mustAllow(t, l, k, config.RateLimit{PerMinute: 6_000_001, Burst: 3}).Allowed {
			t.Error("still refused after the limit was raised")
		}
	}
}

type countCalls struct{ n *atomic.Int64 }

func (c countCalls) DialHook(next redis.DialHook) redis.DialHook { return next }
func (c countCalls) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (c countCalls) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error { c.n.Add(1); return next(ctx, cmd) }
}
