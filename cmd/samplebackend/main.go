// Command samplebackend is a small HTTP backend for tests, smoke checks and
// benchmarks. It can echo, wait, fail on purpose and stream large bodies.
//
// The gateway forwards the original path unchanged, so routes match on the last
// path segment: /orders/echo and /echo both echo.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9001", "listen address")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *addr)
	if err != nil {
		log.Error("listen", "addr", *addr, "error", err)
		os.Exit(1)
	}
	log.Info("listening", "addr", ln.Addr().String())
	if err := serve(ctx, newServer(newHandler()), ln); err != nil {
		log.Error("serve", "error", err)
		os.Exit(1)
	}
	log.Info("stopped")
}

// newServer sets timeouts and connection counting. There is no WriteTimeout
// because it would cut off long streams.
func newServer(h *handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
		ConnState:         h.connState,
	}
}

// serve runs srv until ctx is cancelled, then gives open requests a few seconds
// to finish before closing them.
func serve(ctx context.Context, srv *http.Server, ln net.Listener) error {
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return errors.Join(err, srv.Close())
	}
	return nil
}
