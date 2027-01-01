// Command gateway runs the API gateway.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/gateway"
	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
	"github.com/Jason-Lukose/secure-api-gateway/internal/secretsfile"
	"github.com/Jason-Lukose/secure-api-gateway/internal/server"
)

const (
	shutdownGrace = 15 * time.Second // for open requests to finish
	cutoffGrace   = 5 * time.Second  // for cut-off requests to log, and to send traces
)

// graces returns shutdownGrace and cutoffGrace, or less on Cloud Run, which kills
// the program after 10 seconds. The last traffic counts need some of those too.
func graces(cloudRun bool) (shutdown, cutoff time.Duration) {
	if cloudRun {
		return 5 * time.Second, time.Second
	}
	return shutdownGrace, cutoffGrace
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gateway:", err)
		os.Exit(1)
	}
}

func run() error {
	if err := secretsfile.Load(); err != nil {
		return err
	}
	path := flag.String("config", envOr("GATEWAY_CONFIG", "config/routes.yaml"), "route file, used when DATABASE_URL is not set")
	flag.Parse()

	var level slog.Level
	if err := level.UnmarshalText([]byte(envOr("LOG_LEVEL", "info"))); err != nil {
		return fmt.Errorf("LOG_LEVEL: %w", err)
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log) // libraries that use the standard logger also write JSON

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	src, err := openSource(ctx, *path, os.Getenv, log)
	if err != nil {
		return err
	}
	defer src.close()
	tp, flush, err := observe.NewTracerProvider(ctx, os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	if err != nil {
		return err
	}
	src.deps.Tracer = tp
	// Stopped after the last request and before the database is closed.
	rec, stopCounting := src.count(log)
	defer stopCounting()
	if rec != nil {
		src.deps.Done = func(d observe.Done) { rec.Record(d.Tenant, d.Route, d.Status, d.Limited, d.Duration) }
	}
	gw, err := gateway.New(src.snap, src.deps)
	if err != nil {
		return err
	}
	defer gw.Close()
	if src.load != nil {
		go reload(ctx, reloadEvery, src.snap, src.load, gw.Update, log)
	}

	srv := server.New(src.snap.Listen, src.snap.Limits, gw)
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", src.snap.Listen)
	if err != nil {
		return err
	}
	ln = server.LimitListener(ln, src.snap.Limits.MaxConnections, src.snap.Limits.MaxPerAddress, log)
	log.Info("gateway listening", "addr", ln.Addr().String(), "routes", len(src.snap.Routes), "database", src.load != nil)

	grace, cutoff := graces(src.deps.CloudRun)
	return errors.Join(serve(ctx, stop, srv, ln, grace, cutoff, log), flushTraces(flush, cutoff))
}

// serve runs until ctx ends, then gives open requests up to grace to finish.
// Requests still open after that are cut off, and get up to cutoff to be logged.
func serve(ctx context.Context, stop func(), srv *http.Server, ln net.Listener, grace, cutoff time.Duration, log *slog.Logger) error {
	var open sync.WaitGroup
	next := srv.Handler
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		open.Add(1)
		defer open.Done()
		next.ServeHTTP(w, r)
	})

	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(ln) }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	stop() // a second signal now kills the process at once

	log.Info("shutting down; finishing open requests")
	done, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace)
	defer cancel()
	err := srv.Shutdown(done)
	if err != nil {
		err = fmt.Errorf("some requests were cut off: %w", err)
		_ = srv.Close() // cancels their contexts, so the handlers return and log
		finished := make(chan struct{})
		go func() { open.Wait(); close(finished) }()
		select {
		case <-finished:
		case <-time.After(cutoff):
		}
	}
	if serveErr := <-failed; !errors.Is(serveErr, http.ErrServerClosed) {
		err = errors.Join(err, serveErr)
	}
	return err
}

func flushTraces(flush func(context.Context) error, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return flush(ctx)
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
