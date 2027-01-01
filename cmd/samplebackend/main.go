// Command samplebackend is a small HTTP backend for tests, smoke checks and
// benchmarks. It can echo, wait, fail on purpose and stream large bodies.
//
// The gateway forwards the original path unchanged, so routes match on the last
// path segment: /orders/echo and /echo both echo.
//
// With BACKEND_TLS_DIR set, a second listener accepts only callers with a client
// certificate from the authority in that directory (S-07).
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("stopped", "error", err)
		os.Exit(1)
	}
	log.Info("stopped")
}

func run(log *slog.Logger) error {
	addr := flag.String("addr", "127.0.0.1:9001", "listen address")
	tlsAddr := flag.String("tls-addr", envOr("BACKEND_TLS_ADDR", "127.0.0.1:9444"), "listen address for mutual TLS, used when BACKEND_TLS_DIR is set")
	reissue := flag.Bool("reissue", false, "replace the throwaway certificates in BACKEND_TLS_DIR, then exit; running programs pick them up")
	flag.Parse()
	dir := os.Getenv("BACKEND_TLS_DIR")
	if *reissue {
		if dir == "" {
			return errors.New("-reissue needs BACKEND_TLS_DIR")
		}
		return ensureCerts(dir, true)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *addr)
	if err != nil {
		return err
	}
	h := newHandler()
	h.slowFile = os.Getenv("BACKEND_SLOW_FILE")
	if dir == "" {
		log.Info("listening", "addr", ln.Addr().String())
		return serve(ctx, newServer(h), ln)
	}

	if loopback(*tlsAddr) { // elsewhere, certificates must come from the operator
		if err := ensureCerts(dir, false); err != nil {
			return err
		}
	}
	srv := newServer(h)
	if srv.TLSConfig, err = mutualTLS(dir, log); err != nil {
		return err
	}
	tlsLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *tlsAddr)
	if err != nil {
		return err
	}
	log.Info("listening", "addr", ln.Addr().String(), "tls_addr", tlsLn.Addr().String())
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 2)
	for srv, ln := range map[*http.Server]net.Listener{newServer(h): ln, srv: tlsLn} {
		go func() {
			defer cancel() // if one listener fails, stop the other
			done <- serve(ctx, srv, ln)
		}()
	}
	return errors.Join(<-done, <-done)
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	ip, parseErr := netip.ParseAddr(host)
	return err == nil && (host == "localhost" || parseErr == nil && ip.IsLoopback())
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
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

// serve runs srv, with TLS if it is configured, until ctx is cancelled, then gives open requests a few seconds
// to finish before closing them.
func serve(ctx context.Context, srv *http.Server, ln net.Listener) error {
	errc := make(chan error, 1)
	go func() {
		if srv.TLSConfig != nil {
			errc <- srv.ServeTLS(ln, "", "")
			return
		}
		errc <- srv.Serve(ln)
	}()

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
