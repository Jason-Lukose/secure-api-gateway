package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

var testKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

type emptyQueue struct{ closed bool }

func (*emptyQueue) Claim(context.Context, int, int, int, time.Duration) ([]webhook.Job, error) {
	return nil, nil
}

func (*emptyQueue) Finish(context.Context, webhook.Job, webhook.Result, int, time.Duration) error {
	return nil
}
func (*emptyQueue) Purge(context.Context, time.Duration) error { return nil }
func (q *emptyQueue) Close()                                   { q.closed = true }

func startWith(ctx context.Context, env map[string]string, openErr error) (*emptyQueue, string, error) {
	var logs bytes.Buffer
	q := &emptyQueue{}
	err := start(ctx, func(name string) string { return env[name] },
		func(context.Context, string) (queue, error) {
			if openErr != nil {
				return nil, openErr
			}
			return q, nil
		}, slog.New(slog.NewTextHandler(&logs, nil)))
	return q, logs.String(), err
}

func TestSettingsAreChecked(t *testing.T) {
	good := map[string]string{"WORKER_DATABASE_URL": "postgres://x", "WEBHOOK_SEALING_KEY": testKey}
	for _, tc := range []struct{ name, value, want string }{
		{"WORKER_DATABASE_URL", "", "WORKER_DATABASE_URL is required"},
		{"WEBHOOK_SEALING_KEY", "", "WEBHOOK_SEALING_KEY is required"},
		{"WEBHOOK_SEALING_KEY", "c2hvcnQ=", "WEBHOOK_SEALING_KEY: "},
		{"GATEWAY_ALLOW_PRIVATE", "nonsense", "GATEWAY_ALLOW_PRIVATE: "},
		{"WEBHOOK_ALLOW_HTTP", "yes", "WEBHOOK_ALLOW_HTTP must be"},
	} {
		env := map[string]string{}
		for k, v := range good {
			env[k] = v
		}
		env[tc.name] = tc.value
		_, _, err := startWith(t.Context(), env, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s=%q: %v", tc.name, tc.value, err)
		} else if strings.Contains(err.Error(), "c2hvcnQ") {
			t.Errorf("the error holds the key: %v", err)
		}
	}
	down := errors.New("database is down")
	if _, _, err := startWith(t.Context(), good, down); !errors.Is(err, down) {
		t.Errorf("open failure: %v", err)
	}
}

func TestLooseSettingsAreWarnedAbout(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // stop at once

	env := map[string]string{"WORKER_DATABASE_URL": "postgres://x", "WEBHOOK_SEALING_KEY": testKey}
	q, logs, err := startWith(ctx, env, nil)
	if err != nil || !q.closed {
		t.Fatalf("err = %v, closed = %v", err, q.closed)
	}
	if strings.Contains(logs, "level=WARN") {
		t.Errorf("warned with safe settings:\n%s", logs)
	}

	env["GATEWAY_ALLOW_PRIVATE"], env["WEBHOOK_ALLOW_HTTP"] = "127.0.0.1/32", "true"
	_, logs, err = startWith(ctx, env, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"private addresses", "plain http"} {
		if !strings.Contains(logs, want) {
			t.Errorf("no warning about %s:\n%s", want, logs)
		}
	}
}
