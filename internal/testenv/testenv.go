// Package testenv gives tests the addresses of the local containers. A missing
// container fails the test instead of skipping it, so a green run always means
// the check really ran.
package testenv

import (
	"net"
	"net/url"
	"os"
	"testing"
	"time"
)

const (
	defaultPostgres = "127.0.0.1:55432"
	defaultRedis    = "127.0.0.1:56379"
)

// Postgres returns a connection URL for one role: "owner", "admin", or "app".
func Postgres(t testing.TB, role string) string {
	t.Helper()
	addr := envOr("TEST_POSTGRES_ADDR", defaultPostgres)
	mustReach(t, addr)
	u := url.URL{
		Scheme: "postgres", User: url.UserPassword("gateway_"+role, "local-"+role),
		Host: addr, Path: "/gateway", RawQuery: "sslmode=disable",
	}
	return u.String()
}

// Redis returns the host:port of the local Redis.
func Redis(t testing.TB) string {
	t.Helper()
	addr := envOr("TEST_REDIS_ADDR", defaultRedis)
	mustReach(t, addr)
	return addr
}

func mustReach(t testing.TB, addr string) {
	t.Helper()
	c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("%s is not reachable; run \"make up\" first: %v", addr, err)
	}
	_ = c.Close()
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
