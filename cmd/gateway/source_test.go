package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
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
	for name, env := range map[string]map[string]string{
		"database without Redis": {"DATABASE_URL": "postgres://x", "GATEWAY_LISTEN": "127.0.0.1:0"},
		"listen everywhere":      {"DATABASE_URL": "postgres://x", "REDIS_ADDR": "127.0.0.1:1", "GATEWAY_LISTEN": "0.0.0.0:8080"},
		"allow every address":    {"GATEWAY_ALLOW_PRIVATE": "0.0.0.0/0"},
		"missing CA file":        {"DATABASE_URL": "postgres://x", "REDIS_ADDR": "127.0.0.1:1", "GATEWAY_LISTEN": "127.0.0.1:0", "GATEWAY_EXTRA_CA_FILE": "/does/not/exist"},
	} {
		if _, err := openSource(t.Context(), "../../config/routes.yaml", func(k string) string { return env[k] }, log); err == nil {
			t.Errorf("%s: started", name)
		}
	}
}
