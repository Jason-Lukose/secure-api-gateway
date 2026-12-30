package ratelimit

import (
	"context"
	"testing"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/testenv"
)

func TestS15_RetryAfter(t *testing.T) {
	limiters := map[string]*Limiter{
		"redis": New(client(t, testenv.Redis(t)), testTimeout),
		"local": New(nil, 0),
	}
	limit := config.RateLimit{PerMinute: 120, Burst: 2} // one every 500ms
	const period, early = 500 * time.Millisecond, 100 * time.Millisecond

	for name, l := range limiters {
		t.Run(name, func(t *testing.T) {
			k := randomKey()
			n, d := drain(t, l, k, limit)
			if n != 2 {
				t.Fatalf("allowed %d, want the burst of 2", n)
			}
			// Denied requests must not push the time back.
			for range 50 {
				d = mustAllow(t, l, k, limit)
			}
			if d.Allowed || d.RetryAfter <= early || d.RetryAfter > period {
				t.Fatalf("%+v, want a wait of at most %v", d, period)
			}

			time.Sleep(d.RetryAfter - early)
			d = mustAllow(t, l, k, limit)
			if d.Allowed || d.RetryAfter <= 0 || d.RetryAfter > early {
				t.Fatalf("%v early: %+v, want denied with at most %v left", early, d, early)
			}
			time.Sleep(d.RetryAfter)
			if d = mustAllow(t, l, k, limit); !d.Allowed {
				t.Fatalf("after waiting RetryAfter: %+v, want allowed", d)
			}
		})
	}
}

// The same promise to the microsecond, with a fake clock.
func TestS15_RetryAfterIsExact(t *testing.T) {
	for _, perMinute := range []int{7, 59, 601, 6000, 100_000} {
		limit := config.RateLimit{PerMinute: perMinute, Burst: 1}
		b := bucket{level: unitsPerToken}
		take(&b, 0, limit)
		d := take(&b, 1, limit)
		if d.Allowed {
			t.Fatalf("per_minute %d: allowed twice", perMinute)
		}
		ready := 1 + d.RetryAfter.Microseconds()

		early := b
		if take(&early, ready-1, limit).Allowed {
			t.Errorf("per_minute %d: allowed 1us before RetryAfter", perMinute)
		}
		if !take(&b, ready, limit).Allowed {
			t.Errorf("per_minute %d: denied after RetryAfter", perMinute)
		}
	}
}

func TestS15_RetryAfterHeader(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0:                        "1",
		time.Microsecond:         "1",
		time.Second:              "1",
		time.Second + 1:          "2",
		8_571_429 * 1000:         "9",
		100 * time.Second:        "100",
		time.Duration(1<<63 - 1): "9223372037",
	} {
		if got := RetryAfterHeader(d); got != want {
			t.Errorf("RetryAfterHeader(%d) = %s, want %s", d, got, want)
		}
	}
}

// The script's answer must match its own stored level, rounded up.
func TestS15_RedisRetryAfterRoundsUp(t *testing.T) {
	rdb := client(t, testenv.Redis(t))
	l := New(rdb, testTimeout)
	for _, perMinute := range []int{7, 59, 601} {
		k := randomKey()
		limit := config.RateLimit{PerMinute: perMinute, Burst: 1}
		mustAllow(t, l, k, limit)
		time.Sleep(time.Millisecond)
		d := mustAllow(t, l, k, limit)
		v, err := rdb.HGet(context.Background(), redisName(k), "level").Result()
		if err != nil {
			t.Fatal(err)
		}
		want := time.Duration(ceilDiv(unitsPerToken-parseInt(t, v), int64(perMinute))) * time.Microsecond
		if d.Allowed || d.RetryAfter != want {
			t.Errorf("per_minute %d: %+v, want a wait of %v", perMinute, d, want)
		}
	}
}
