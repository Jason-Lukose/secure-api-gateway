// Package testenv gives tests the addresses of the local containers. A missing
// container fails the test instead of skipping it, so a green run always means
// the check really ran.
package testenv

import (
	"context"
	"crypto/rand"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	defaultPostgres = "127.0.0.1:55432"
	defaultRedis    = "127.0.0.1:56379"
)

// Postgres returns a connection URL for one role: "owner", "admin", "app", "worker", or "console".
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

// Tenant returns a new random tenant ID and removes its rows after the test. It
// connects past row security; the password is the local one from compose.yaml.
func Tenant(t testing.TB) string {
	t.Helper()
	u, err := url.Parse(Postgres(t, "owner"))
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("postgres", "local-superuser-only")
	conn, err := pgx.Connect(t.Context(), u.String())
	if err != nil {
		t.Fatal(err)
	}
	id := "t-" + strings.ToLower(rand.Text()[:12])
	t.Cleanup(func() {
		ctx := context.Background() // the test's own context has ended
		defer func() { _ = conn.Close(ctx) }()
		for _, q := range []string{
			"DELETE FROM webhook_endpoints WHERE tenant_id = $1", // and secrets, deliveries, attempts
			"DELETE FROM webhook_events WHERE tenant_id = $1",
			"DELETE FROM api_keys WHERE tenant_id = $1",
			"DELETE FROM clients WHERE tenant_id = $1",
			"DELETE FROM routes WHERE tenant_id = $1",
			"DELETE FROM tenant_hosts WHERE tenant_id = $1",
			"DELETE FROM console_users WHERE tenant_id = $1", // and sessions
			"DELETE FROM audit_log WHERE tenant_id = $1",
			"DELETE FROM traffic_minutes WHERE tenant_id = $1",
			"DELETE FROM issuers WHERE tenant_id = $1",
			"DELETE FROM tenants WHERE id = $1",
		} {
			if _, err := conn.Exec(ctx, q, id); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})
	return id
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
