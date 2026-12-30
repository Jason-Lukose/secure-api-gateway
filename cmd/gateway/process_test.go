package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/console"
	"github.com/Jason-Lukose/secure-api-gateway/internal/store"
	"github.com/Jason-Lukose/secure-api-gateway/internal/testenv"
)

// TestMain lets this test binary act as the gateway, so a test can run the real
// program and notice if a part is no longer connected.
func TestMain(m *testing.M) {
	if os.Getenv("RUN_GATEWAY") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

func TestS02_RunningGatewayReloadsRoutesAndCapsConnections(t *testing.T) {
	ctx := t.Context()
	if err := store.Migrate(ctx, testenv.Postgres(t, "owner")); err != nil {
		t.Fatal(err)
	}
	admin, err := store.OpenAdmin(ctx, testenv.Postgres(t, "admin"), "test")
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	tenant := testenv.Tenant(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer backend.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	cmd := exec.CommandContext(context.WithoutCancel(ctx), os.Args[0])
	cmd.Env = append(os.Environ(), "RUN_GATEWAY=1", "DATABASE_URL="+testenv.Postgres(t, "app"), "REDIS_ADDR="+testenv.Redis(t),
		"GATEWAY_LISTEN="+addr, "GATEWAY_ALLOW_PRIVATE=127.0.0.1/32", "GATEWAY_MAX_CONNECTIONS=2", "WEBHOOK_SEALING_KEY="+testSealingKey)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		if err := cmd.Wait(); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})
	defer stop()

	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	served := int64(0)
	get := func() int {
		req, _ := http.NewRequest("GET", "http://"+addr+"/x", nil)
		req.Host = tenant + ".test"
		res, err := client.Do(req)
		if err != nil {
			return 0
		}
		_ = res.Body.Close()
		if res.StatusCode == 200 {
			served++
		}
		return res.StatusCode
	}
	waitFor := func(want int, limit time.Duration) {
		t.Helper()
		got := 0
		for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if got = get(); got == want {
				return
			}
		}
		t.Fatalf("status %d, want %d within %v", got, want, limit)
	}

	waitFor(404, 10*time.Second)
	u, _ := url.Parse(backend.URL)
	if err := admin.Apply(ctx, &config.Snapshot{Tenants: map[string]config.Tenant{tenant: {ID: tenant}}, Routes: []config.Route{{
		ID: tenant, Tenant: tenant, Host: tenant + ".test", PathPrefix: "/", Policy: config.PolicyPublic, RedisDown: config.RedisDownAuto, Backend: u, MaxBodyBytes: 1000,
		RateLimit: config.RateLimit{PerMinute: 60000, Burst: 1000},
		Timeouts:  config.Timeouts{Connect: time.Second, FirstByte: time.Second, ResponseIdle: time.Second, Total: 2 * time.Second},
	}}}); err != nil {
		t.Fatal(err)
	}
	waitFor(200, 2*reloadEvery)

	// Two idle connections use the whole cap of two.
	var held []net.Conn
	for range 2 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		held = append(held, c)
	}
	time.Sleep(100 * time.Millisecond)
	if got := get(); got != 0 {
		t.Errorf("third connection was served (%d) with a cap of two", got)
	}
	_ = held[0].Close()
	waitFor(200, 3*time.Second)

	// Stopping saves every request that reached the route (S-30). The caller who gave
	// up waiting for a connection counts as refused, never as an error.
	stop()
	con, err := store.OpenConsole(ctx, testenv.Postgres(t, "console"))
	if err != nil {
		t.Fatal(err)
	}
	defer con.Close()
	now := time.Now().Truncate(time.Minute)
	points, err := con.Traffic(ctx, tenant, tenant, console.Range{From: now.Add(-5 * time.Minute), To: now.Add(time.Minute), Step: 6 * time.Minute})
	if err != nil || len(points) != 1 || points[0].Requests-points[0].Refused != served || points[0].Errors != 0 {
		t.Errorf("saved %+v, %v; want %d requests", points, err, served)
	}
}
