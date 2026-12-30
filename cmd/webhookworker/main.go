// Command webhookworker delivers the gateway's webhooks. It runs apart from the
// gateway, with its own database role.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/Jason-Lukose/secure-api-gateway/internal/netguard"
	"github.com/Jason-Lukose/secure-api-gateway/internal/secretsfile"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "webhookworker:", err)
		os.Exit(1)
	}
}

func run() error {
	if err := secretsfile.Load(); err != nil {
		return err
	}
	var level slog.Level
	if v := os.Getenv("LOG_LEVEL"); v != "" {
		if err := level.UnmarshalText([]byte(v)); err != nil {
			return fmt.Errorf("LOG_LEVEL: %w", err)
		}
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log) // libraries that use the standard logger also write JSON

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop) // a second signal kills the process at once

	return start(ctx, os.Getenv, openQueue, log)
}

type queue interface {
	webhook.Queue
	Close()
}

// start checks the settings, then delivers until ctx ends.
func start(ctx context.Context, getenv func(string) string,
	open func(context.Context, string) (queue, error), log *slog.Logger,
) error {
	dbURL := getenv("WORKER_DATABASE_URL")
	if dbURL == "" {
		return errors.New("WORKER_DATABASE_URL is required")
	}
	keys := getenv("WEBHOOK_SEALING_KEY")
	if keys == "" {
		return errors.New("WEBHOOK_SEALING_KEY is required: base64 of 32 random bytes (openssl rand -base64 32)")
	}
	sealer, err := webhook.ParseSealer(keys)
	if err != nil {
		return fmt.Errorf("WEBHOOK_SEALING_KEY: %w", err)
	}
	allowed, err := netguard.ParseAllowList(getenv("GATEWAY_ALLOW_PRIVATE"))
	if err != nil {
		return fmt.Errorf("GATEWAY_ALLOW_PRIVATE: %w", err)
	}
	var allowHTTP bool
	switch getenv("WEBHOOK_ALLOW_HTTP") {
	case "true":
		allowHTTP = true
	case "", "false":
	default:
		return errors.New(`WEBHOOK_ALLOW_HTTP must be "true" or "false"`)
	}
	if len(allowed) > 0 {
		log.Warn("webhooks may reach these private addresses", "ranges", allowed)
	}
	if allowHTTP {
		log.Warn("webhooks may use plain http and any port; for local use only")
	}

	q, err := open(ctx, dbURL)
	if err != nil {
		return err
	}
	defer q.Close()
	w := webhook.NewWorker(q, sealer, netguard.New(allowed).Dialer, log)
	w.AllowHTTP = allowHTTP
	log.Info("webhook worker started")
	w.Run(ctx)
	log.Info("webhook worker stopped")
	return nil
}
