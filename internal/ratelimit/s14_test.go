package ratelimit

import (
	"context"
	"encoding/hex"
	"math"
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

func hexString(b []byte) string { return hex.EncodeToString(b) }

func TestS14_LimitHoldsAcrossInstances(t *testing.T) {
	addr := testenv.Redis(t)
	limit := config.RateLimit{PerMinute: 60_000, Burst: 100} // 1,000 a second
	k := randomKey()
	clock := client(t, addr)
	redisNow := func() time.Time {
		now, err := clock.Time(context.Background()).Result()
		if err != nil {
			t.Fatal(err)
		}
		return now
	}

	var instances []*Limiter
	for range 3 {
		instances = append(instances, New(client(t, addr), testTimeout))
	}

	var allowed, denied atomic.Int64
	var wg sync.WaitGroup
	begin := redisNow()
	stop := time.Now().Add(3 * time.Second)
	for _, l := range instances {
		for range 4 {
			wg.Go(func() {
				for time.Now().Before(stop) {
					d, err := l.Allow(context.Background(), k, limit, config.RedisDownStrict, false)
					switch {
					case err != nil:
						t.Errorf("Allow: %v", err)
						return
					case d.Allowed:
						allowed.Add(1)
					default:
						denied.Add(1)
					}
				}
			})
		}
	}
	wg.Wait()
	elapsed := redisNow().Sub(begin)

	want := float64(limit.Burst) + 1000*elapsed.Seconds()
	got := float64(allowed.Load())
	t.Logf("allowed %.0f, denied %d, limit allows %.1f over %v (%+.3f%%)",
		got, denied.Load(), want, elapsed, 100*(got-want)/want)
	if got > want || got < 0.99*want {
		t.Errorf("allowed %.0f, want between %.1f and %.1f", got, 0.99*want, want)
	}
}

// The stored state must account for every microsecond and request exactly:
// level = start + elapsed*per_minute - allowed*unitsPerToken.
// Any rounding between calls breaks the equality.
func TestS14_SteadyRateHasNoDrift(t *testing.T) {
	rdb := client(t, testenv.Redis(t))
	l := New(rdb, testTimeout)
	ctx := context.Background()

	for _, perMinute := range []int{7, 59, 601, 6000, 100_000} {
		k := randomKey()
		name := redisName(k)
		limit := config.RateLimit{PerMinute: perMinute, Burst: 1_000_000}
		now, err := rdb.Time(ctx).Result()
		if err != nil {
			t.Fatal(err)
		}
		// Start one minute ago with an empty bucket: per_minute tokens are due.
		start := now.UnixMicro() - 60_000_000
		if err := rdb.HSet(ctx, name, "level", 0, "at", start).Err(); err != nil {
			t.Fatal(err)
		}

		var allowed int64
		for range 200 {
			if mustAllow(t, l, k, limit).Allowed {
				allowed++
			}
		}

		v, err := rdb.HMGet(ctx, name, "level", "at").Result()
		if err != nil {
			t.Fatal(err)
		}
		level, at := parseInt(t, v[0]), parseInt(t, v[1])
		if want := (at-start)*int64(perMinute) - allowed*unitsPerToken; level != want {
			t.Errorf("per_minute %d: level %d, want exactly %d", perMinute, level, want)
		}
		if want := int64(min(perMinute, 200)); allowed < want {
			t.Errorf("per_minute %d: allowed %d, want at least %d", perMinute, allowed, want)
		}
		if err := rdb.Del(ctx, name).Err(); err != nil {
			t.Fatal(err)
		}
	}
}

// The local buckets use the same arithmetic; a fake clock runs them for an hour.
func TestS14_LocalSteadyRate(t *testing.T) {
	for _, perMinute := range []int{7, 59, 601, 6000, 100_000} {
		limit := config.RateLimit{PerMinute: perMinute, Burst: 1000}
		b := &bucket{}
		allowed := 0
		// An awkward step, so that refills rarely land on a whole token.
		step := int64(1_234_567)
		if perMinute > 6000 {
			step = 12_347
		}
		var now int64
		for ; now < 3600*1_000_000; now += step {
			for take(b, now, limit).Allowed {
				allowed++
			}
		}
		last := now - step
		want := float64(perMinute) * float64(last) / 60_000_000
		if math.Abs(float64(allowed)-want) > 1 {
			t.Errorf("per_minute %d: allowed %d, want %.1f", perMinute, allowed, want)
		}
	}
}

func TestS14_CountersCannotCollide(t *testing.T) {
	keys := []Key{
		{"ab", "c", "d"}, {"a", "bc", "d"}, {"a", "b", "cd"}, {"abc", "", "d"}, {"", "abc", "d"},
		{"a:b", "c", "d"}, {"a", "b:c", "d"}, {"a\x00b", "c", "d"}, {"a", "b\x00c", "d"},
		{"a", "b", strings.Repeat("x", 10_000)},
	}
	seen := map[string]Key{}
	for _, k := range keys {
		name := redisName(k)
		if len(name) != len(keyPrefix)+64 || !strings.HasPrefix(name, "rl:v1:") {
			t.Errorf("%q: bad name %q", k, name)
		}
		if other, ok := seen[name]; ok {
			t.Errorf("%q and %q share a counter", k, other)
		}
		seen[name] = k
	}

	// One client running out does not affect a look-alike.
	l := New(client(t, testenv.Redis(t)), testTimeout)
	limit := config.RateLimit{PerMinute: 1, Burst: 1}
	a := randomKey()
	a.Route, a.Subject = "r:x", "s"
	b := a
	b.Route, b.Subject = "r", "x:s"
	drain(t, l, a, limit)
	if !mustAllow(t, l, b, limit).Allowed {
		t.Error("a look-alike key shares the counter")
	}
}

func TestS14_KeyExpiresWhenFull(t *testing.T) {
	rdb := client(t, testenv.Redis(t))
	l := New(rdb, testTimeout)
	k := randomKey()
	limit := config.RateLimit{PerMinute: 60, Burst: 10} // one a second
	for range 3 {
		mustAllow(t, l, k, limit)
	}
	ttl, err := rdb.PTTL(context.Background(), redisName(k)).Result()
	if err != nil {
		t.Fatal(err)
	}
	if ttl < 2500*time.Millisecond || ttl > 3*time.Second {
		t.Errorf("TTL %v, want about 3s", ttl)
	}
}

func TestS14_LimitChange(t *testing.T) {
	l := New(client(t, testenv.Redis(t)), testTimeout)
	k := randomKey()
	mustAllow(t, l, k, config.RateLimit{PerMinute: 1, Burst: 1000})

	if d := mustAllow(t, l, k, config.RateLimit{PerMinute: 1, Burst: 5}); !d.Allowed || d.Remaining != 4 {
		t.Errorf("after lowering the burst: %+v, want 4 remaining", d)
	}
	// Raising it again grants nothing that was not there.
	if d := mustAllow(t, l, k, config.RateLimit{PerMinute: 1, Burst: 1000}); !d.Allowed || d.Remaining != 3 {
		t.Errorf("after raising the burst: %+v, want 3 remaining", d)
	}
	// The largest values the config accepts stay sane.
	huge := config.RateLimit{PerMinute: math.MaxInt32, Burst: math.MaxInt32}
	if d := mustAllow(t, l, k, huge); !d.Allowed || d.Remaining < 0 || d.Remaining > maxBurst {
		t.Errorf("huge limit: %+v", d)
	}
}

// noScript makes EVALSHA ask for a script Redis does not have, which is what
// happens after SCRIPT FLUSH or a restart, without flushing the shared Redis.
type noScript struct{ used atomic.Int64 }

func (h *noScript) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return next(ctx, network, addr)
	}
}

func (h *noScript) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if cmd.Name() == "evalsha" {
			h.used.Add(1)
			cmd.Args()[1] = strings.Repeat("0", 40)
		}
		return next(ctx, cmd)
	}
}

func (h *noScript) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func TestS14_ScriptMissingFallsBackToEval(t *testing.T) {
	rdb := client(t, testenv.Redis(t))
	hook := &noScript{}
	rdb.AddHook(hook)
	l := New(rdb, testTimeout)
	if d := mustAllow(t, l, randomKey(), config.RateLimit{PerMinute: 60, Burst: 2}); !d.Allowed || d.Remaining != 1 {
		t.Errorf("%+v", d)
	}
	if hook.used.Load() == 0 {
		t.Error("EVALSHA was not tried")
	}
}
