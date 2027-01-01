// Command console serves the admin console: sign-in, the admin API, and the
// pages. It runs apart from the gateway, with its own database role.
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/console"
	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
	"github.com/Jason-Lukose/secure-api-gateway/internal/secretsfile"
	"github.com/Jason-Lukose/secure-api-gateway/internal/server"
)

const (
	defaultListen = "127.0.0.1:8090"
	writeTimeout  = time.Minute     // every answer is small
	shutdownGrace = 8 * time.Second // Cloud Run kills the program after 10
	flushGrace    = 1 * time.Second // to send the last traces
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "console:", err)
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

	tp, flush, err := observe.NewTracerProvider(ctx, os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	if err != nil {
		return err
	}
	err = start(ctx, os.Getenv, openStore, log, tp, func(net.Addr) {})
	done, cancel := context.WithTimeout(context.Background(), flushGrace)
	defer cancel()
	return errors.Join(err, flush(done))
}

type store interface {
	console.Store
	Close()
}

type settings struct {
	database, listen string
	cloudRun         bool
	console          console.Config
}

func readSettings(getenv func(string) string) (settings, error) {
	s := settings{
		database: getenv("CONSOLE_DATABASE_URL"), listen: getenv("CONSOLE_LISTEN"),
		console: console.Config{
			URL: getenv("CONSOLE_URL"), Issuer: getenv("OIDC_ISSUER"),
			ClientID: getenv("OIDC_CLIENT_ID"), ClientSecret: getenv("OIDC_CLIENT_SECRET"),
		},
	}
	for _, name := range []string{"CONSOLE_DATABASE_URL", "CONSOLE_URL", "OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET"} {
		if getenv(name) == "" {
			return s, fmt.Errorf("%s is required", name)
		}
	}
	if s.listen == "" {
		s.listen = defaultListen
	}
	switch getenv("CLOUD_RUN") {
	case "true": // Cloud Run adds TLS and is the only one that can reach the port
		s.cloudRun = true
		if err := config.CheckAnyListen(s.listen); err != nil {
			return s, fmt.Errorf("CONSOLE_LISTEN: %w", err)
		}
	case "", "false":
		if err := config.CheckListen(s.listen); err != nil {
			return s, fmt.Errorf("CONSOLE_LISTEN: %w", err)
		}
	default:
		return s, errors.New(`CLOUD_RUN must be "true" or "false"`)
	}
	if dir := getenv("CONSOLE_STATIC_DIR"); dir != "" {
		root := os.DirFS(dir)
		if _, err := fs.Stat(root, "."); err != nil {
			return s, fmt.Errorf("CONSOLE_STATIC_DIR: %w", err)
		}
		s.console.Static = root
	}
	return s, nil
}

// start serves until ctx ends, then lets open requests finish. It calls ready with
// the address once it accepts connections.
func start(ctx context.Context, getenv func(string) string, open func(context.Context, string) (store, error),
	log *slog.Logger, tp trace.TracerProvider, ready func(net.Addr),
) error {
	set, err := readSettings(getenv)
	if err != nil {
		return err
	}
	st, err := open(ctx, set.database)
	if err != nil {
		return err
	}
	defer st.Close()
	h, err := console.New(ctx, set.console, st, log)
	if err != nil {
		return err
	}
	limits := config.DefaultLimits()
	h = observe.Middleware(log, tp, h, nil)
	if set.cloudRun {
		h = server.BehindCloudRun(h) // first: the log and the sign-in limit need the caller's address
		limits.MaxPerAddress = 0     // every connection comes from Google's front end
	}
	srv := server.New(set.listen, limits, h)
	srv.WriteTimeout = writeTimeout
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", set.listen)
	if err != nil {
		return err
	}
	ln = server.LimitListener(ln, limits.MaxConnections, limits.MaxPerAddress, log)
	log.Info("console listening", "addr", ln.Addr().String(), "url", set.console.URL, "pages", set.console.Static != nil)
	ready(ln.Addr())

	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(ln) }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down; finishing open requests")
	grace, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownGrace)
	defer cancel()
	if err := srv.Shutdown(grace); err != nil {
		_ = srv.Close()
		return fmt.Errorf("some requests were cut off: %w", err)
	}
	if err := <-failed; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
