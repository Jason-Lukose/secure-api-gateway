package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/netguard"
	"github.com/Jason-Lukose/secure-api-gateway/internal/store"
	"github.com/Jason-Lukose/secure-api-gateway/internal/testenv"
)

func routes(ids ...string) *config.Snapshot {
	s := &config.Snapshot{}
	for _, id := range ids {
		s.Routes = append(s.Routes, config.Route{ID: id})
	}
	return s
}

func TestReload_KeepsServingThroughAnOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stored, loadErr, applyErr := routes("a"), error(nil), error(nil)
		var applied []*config.Snapshot
		var logs bytes.Buffer
		var mu sync.Mutex // held by the test except while it waits
		mu.Lock()
		defer mu.Unlock()
		load := func(context.Context) (*config.Snapshot, error) {
			mu.Lock()
			defer mu.Unlock()
			if loadErr != nil {
				return nil, loadErr
			}
			return routes(stored.Routes[0].ID), nil // a new copy each time, like Postgres
		}
		apply := func(s *config.Snapshot) error {
			mu.Lock()
			defer mu.Unlock()
			if applyErr == nil {
				applied = append(applied, s)
			}
			return applyErr
		}
		ctx, cancel := context.WithCancel(t.Context())
		go reload(ctx, time.Second, routes("a"), load, apply, slog.New(slog.NewTextHandler(&logs, nil)))
		wait := func(d time.Duration) {
			mu.Unlock()
			time.Sleep(d)
			synctest.Wait()
			mu.Lock()
		}

		wait(5500 * time.Millisecond)
		if len(applied) != 0 {
			t.Fatal("unchanged routes were applied again")
		}
		stored = routes("b")
		wait(time.Second)
		if len(applied) != 1 || applied[0].Routes[0].ID != "b" {
			t.Fatalf("change not applied: %v", applied)
		}
		loadErr = errors.New("postgres is down")
		wait(10 * time.Second)
		if n := strings.Count(logs.String(), "cannot reload"); n != 1 || len(applied) != 1 {
			t.Fatalf("outage: %d log lines, %d applied", n, len(applied))
		}
		loadErr = nil
		wait(time.Second)
		if !strings.Contains(logs.String(), "works again") {
			t.Error("recovery was not logged")
		}
		// Unusable routes are tried again, because they may be corrected.
		stored, applyErr = routes("c"), errors.New("bad route")
		wait(3 * time.Second)
		applyErr = nil
		wait(time.Second)
		if len(applied) != 2 || applied[1].Routes[0].ID != "c" {
			t.Fatalf("did not recover from a bad route: %v", applied)
		}
		cancel()
	})
}

func TestOpenSource_RefusesUnsafeSettings(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	wants := map[string]string{
		"database without Redis": "REDIS_ADDR", "listen everywhere": "GATEWAY_LISTEN", "allow every address": "GATEWAY_ALLOW_PRIVATE", "missing CA file": "GATEWAY_EXTRA_CA_FILE",
	}
	for name, env := range map[string]map[string]string{
		"database without Redis": {"DATABASE_URL": "postgres://x", "GATEWAY_LISTEN": "127.0.0.1:0"},
		"listen everywhere":      {"DATABASE_URL": "postgres://x", "REDIS_ADDR": "127.0.0.1:1", "GATEWAY_LISTEN": "0.0.0.0:8080", "WEBHOOK_SEALING_KEY": testSealingKey},
		"allow every address":    {"GATEWAY_ALLOW_PRIVATE": "0.0.0.0/0"},
		"missing CA file":        {"DATABASE_URL": "postgres://x", "REDIS_ADDR": "127.0.0.1:1", "GATEWAY_LISTEN": "127.0.0.1:0", "GATEWAY_EXTRA_CA_FILE": "/does/not/exist", "WEBHOOK_SEALING_KEY": testSealingKey},
	} {
		if _, err := openSource(t.Context(), "../../config/routes.yaml", func(k string) string { return env[k] }, log); err == nil || !strings.Contains(err.Error(), wants[name]) {
			t.Errorf("%s: %v, want an error about %s", name, err, wants[name])
		}
	}
}

// The guard has its own tests. This one proves that the gateway really uses it,
// for backends and for key servers.
func TestS20_GatewayUsesTheAddressGuard(t *testing.T) {
	if err := store.Migrate(t.Context(), testenv.Postgres(t, "owner")); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var contacted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			contacted.Add(1)
			_ = c.Close()
		}
	}()
	env := map[string]string{"DATABASE_URL": testenv.Postgres(t, "app"), "REDIS_ADDR": testenv.Redis(t), "GATEWAY_LISTEN": "127.0.0.1:0", "WEBHOOK_SEALING_KEY": testSealingKey}
	src, err := openSource(t.Context(), "", func(k string) string { return env[k] }, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer src.close()

	if _, err := src.deps.Dialer(time.Second).DialContext(t.Context(), "tcp", ln.Addr().String()); !errors.Is(err, netguard.ErrBlocked) {
		t.Errorf("backend dial: %v, want ErrBlocked", err)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{})
	tok.Header["typ"], tok.Header["kid"], tok.Header["alg"] = "at+jwt", "k", "RS256"
	raw, err := tok.SignedString([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = src.deps.Tokens.Verify(t.Context(), config.Tenant{ID: "t", Issuer: &config.Issuer{
		URL: "https://i.test", Audience: "a", Algorithms: []string{"RS256"}, JWKSURL: "https://" + ln.Addr().String() + "/keys",
	}}, raw)
	if !errors.Is(err, identity.ErrUnavailable) {
		t.Errorf("key fetch: %v, want ErrUnavailable", err)
	}
	if n := contacted.Load(); n != 0 {
		t.Errorf("%d connections reached a private address", n)
	}
}

func TestReload_OneBadTenantDoesNotAffectOthers(t *testing.T) {
	route := func(id, tenant, host, prefix, backend string) config.Route {
		u, _ := url.Parse(backend)
		return config.Route{
			ID: id, Tenant: tenant, Host: host, PathPrefix: prefix, Policy: config.PolicyPublic, RedisDown: config.RedisDownAuto, Backend: u, MaxBodyBytes: 1,
			RateLimit: config.RateLimit{PerMinute: 1, Burst: 1}, Timeouts: config.Timeouts{Connect: 1, FirstByte: 1, ResponseIdle: 1, Total: 1},
		}
	}
	good := route("good", "good", "good.test", "/", "https://good.example")
	for name, bad := range map[string][]config.Route{
		"case conflict":       {route("x", "bad", "bad.test", "/pub", "https://b.example"), route("y", "bad", "bad.test", "/PUB", "https://b.example")},
		"password in backend": {route("x", "bad", "bad.test", "/", "http://user:pw@b.example")},
		"unparsable backend":  {route("x", "bad", "bad.test", "/", "http://[")},
	} {
		var logs bytes.Buffer
		u := &usable{log: slog.New(slog.NewTextHandler(&logs, nil))}
		in := &config.Snapshot{Tenants: map[string]config.Tenant{"good": {ID: "good"}, "bad": {ID: "bad"}}, Routes: append(bad, good)}
		for range 3 {
			out := u.filter(in)
			if len(out.Routes) != 1 || !reflect.DeepEqual(out.Routes[0], good) || len(out.Tenants) != 1 {
				t.Fatalf("%s: got %+v", name, out)
			}
		}
		if n := strings.Count(logs.String(), "tenant dropped"); n != 1 || strings.Contains(logs.String(), "pw@") {
			t.Errorf("%s: logged %d times: %s", name, n, logs.String())
		}
	}
}
