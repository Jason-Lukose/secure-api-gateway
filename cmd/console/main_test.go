package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace/noop"

	"github.com/Jason-Lukose/secure-api-gateway/internal/console"
)

// emptyStore panics on any query, which these tests never make.
type emptyStore struct {
	console.Store
	closed bool
}

func (s *emptyStore) Close() { s.closed = true }

func goodEnv() map[string]string {
	return map[string]string{
		"CONSOLE_DATABASE_URL": "postgres://x:db-password@db.test/x", "CONSOLE_URL": "http://localhost:8090", "CONSOLE_LISTEN": "127.0.0.1:0",
		"OIDC_ISSUER": "http://127.0.0.1:1/none", "OIDC_CLIENT_ID": "console-local", "OIDC_CLIENT_SECRET": "local-console-only",
	}
}

func startWith(ctx context.Context, env map[string]string, openErr error, ready func(net.Addr)) (*emptyStore, string, error) {
	var logs bytes.Buffer
	st := &emptyStore{}
	err := start(ctx, func(name string) string { return env[name] }, func(context.Context, string) (store, error) {
		if openErr != nil {
			return nil, openErr
		}
		return st, nil
	}, slog.New(slog.NewTextHandler(&logs, nil)), noop.NewTracerProvider(), ready)
	return st, logs.String(), err
}

func TestSettingsAreChecked(t *testing.T) {
	for _, tc := range []struct{ name, value, want string }{
		{"CONSOLE_DATABASE_URL", "", "CONSOLE_DATABASE_URL is required"},
		{"CONSOLE_URL", "", "CONSOLE_URL is required"},
		{"OIDC_ISSUER", "", "OIDC_ISSUER is required"},
		{"OIDC_CLIENT_ID", "", "OIDC_CLIENT_ID is required"},
		{"OIDC_CLIENT_SECRET", "", "OIDC_CLIENT_SECRET is required"},
		{"CONSOLE_LISTEN", "0.0.0.0:0", "CONSOLE_LISTEN: "},
		{"CONSOLE_LISTEN", ":0", "CONSOLE_LISTEN: "},
		{"CLOUD_RUN", "yes", "CLOUD_RUN must be"},
		{"CONSOLE_STATIC_DIR", "/does/not/exist", "CONSOLE_STATIC_DIR: "},
		{"CONSOLE_URL", "http://console.example.com", "must use https"},
		{"OIDC_ISSUER", "http://id.example.com", "must use https"},
	} {
		env := maps.Clone(goodEnv())
		env[tc.name] = tc.value
		_, _, err := startWith(t.Context(), env, nil, func(net.Addr) { t.Errorf("%s=%q: it started", tc.name, tc.value) })
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s=%q: %v", tc.name, tc.value, err)
		}
	}
	env := goodEnv()
	env["CLOUD_RUN"], env["CONSOLE_LISTEN"] = "true", ":8080"
	set, err := readSettings(func(name string) string { return env[name] })
	if err != nil || !set.cloudRun || set.listen != ":8080" {
		t.Errorf("Cloud Run: %+v, %v", set, err)
	}
	down := errors.New("database is down")
	if _, _, err := startWith(t.Context(), goodEnv(), down, func(net.Addr) {}); !errors.Is(err, down) {
		t.Errorf("open failure: %v", err)
	}
}

func TestServesAndStops(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("home"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := goodEnv() // the identity provider is not running, which must not matter
	env["CONSOLE_STATIC_DIR"] = dir
	ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
	defer stop()
	st, logs, err := startWith(ctx, env, nil, func(addr net.Addr) {
		go func() {
			defer stop()
			for path, host := range map[string]string{"/healthz": "", "/": "localhost:8090"} {
				req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+addr.String()+path, nil)
				req.Host, req.Close = host, true
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Errorf("%s: %v", path, err)
					continue
				}
				_ = res.Body.Close()
				if res.StatusCode != http.StatusOK || res.Header.Get("X-Request-Id") == "" {
					t.Errorf("%s: %d %v", path, res.StatusCode, res.Header)
				}
			}
		}()
	})
	if err != nil || !st.closed {
		t.Errorf("err = %v, closed = %v", err, st.closed)
	}
	if !strings.Contains(logs, "path=/healthz") {
		t.Errorf("no access log:\n%s", logs)
	}
	for _, secret := range []string{"db-password", "local-console-only"} {
		if strings.Contains(logs, secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
}
