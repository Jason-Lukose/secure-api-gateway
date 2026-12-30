package ratelimit

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/testenv"
)

// testTimeout is generous, so that a busy machine is not mistaken for an outage.
const testTimeout = 2 * time.Second

func client(t *testing.T, addr string) *redis.Client {
	t.Helper()
	c := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// randomKey keeps tests apart in the shared Redis, which is never flushed.
func randomKey() Key {
	return Key{Tenant: "t-" + rand.Text(), Route: "r", Subject: "s"}
}

func redisName(k Key) string {
	h := hashKey(k)
	return keyPrefix + hexString(h[:])
}

func mustAllow(t *testing.T, l *Limiter, k Key, limit config.RateLimit) Decision {
	t.Helper()
	d, err := l.Allow(context.Background(), k, limit, config.RedisDownStrict, false)
	if err != nil {
		t.Fatalf("Allow: %v", err)
	}
	return d
}

// drain uses up the bucket and returns how many requests were allowed.
func drain(t *testing.T, l *Limiter, k Key, limit config.RateLimit) (int, Decision) {
	t.Helper()
	for n := 0; n <= 10_000; n++ {
		if d := mustAllow(t, l, k, limit); !d.Allowed {
			return n, d
		}
	}
	t.Fatal("never denied")
	return 0, Decision{}
}

// proxy is a TCP proxy to Redis that a test can break.
type proxy struct {
	addr string

	mu       sync.Mutex
	mode     string // "up", "refuse", or "stall"
	accepted int
	conns    []net.Conn
}

func newProxy(t *testing.T) *proxy {
	t.Helper()
	target := testenv.Redis(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{addr: ln.Addr().String(), mode: "up"}
	t.Cleanup(func() {
		_ = ln.Close()
		p.set("refuse")
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.serve(c, target)
		}
	}()
	return p
}

func (p *proxy) serve(c net.Conn, target string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.accepted++
	switch p.mode {
	case "refuse":
		_ = c.Close()
	case "stall": // accept, then never answer
		p.conns = append(p.conns, c)
	default:
		up, err := net.DialTimeout("tcp", target, time.Second)
		if err != nil {
			_ = c.Close()
			return
		}
		p.conns = append(p.conns, c, up)
		go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
		go func() { _, _ = io.Copy(c, up); _ = c.Close() }()
	}
}

// set changes the mode and cuts every open connection.
func (p *proxy) set(mode string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode = mode
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

func parseInt(t *testing.T, v any) int64 {
	t.Helper()
	s, _ := v.(string)
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		t.Fatalf("stored value %v: %v", v, err)
	}
	return n
}
