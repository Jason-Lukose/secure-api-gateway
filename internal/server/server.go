// Package server holds the listener timeouts and request size limits (S-02).
package server

import (
	"net/http"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

// New returns a server with the listener limits from l.
//
// ReadTimeout and WriteTimeout are deliberately not set. Each is one fixed
// deadline for a whole request or response, so it would cut off legitimate long
// uploads and streamed responses. Stalled request bodies are bounded by
// LimitBody, and total request time is enforced by the proxy.
//
// MaxHeaderBytes is not the exact limit: net/http adds 4096 bytes of slack, so
// on a new connection the request line plus headers may be at most
// MaxHeaderBytes+4096 bytes, and one byte more gets 431. On a reused connection
// bytes that are already buffered can add a little more.
//
// MaxHeaderCount counts header lines, including Host. One line too many also
// gets 431.
func New(addr string, l config.Limits, h http.Handler) *http.Server {
	return &http.Server{
		Addr:                addr,
		Handler:             boundUnreadBody(l.BodyIdleTimeout, h),
		ReadHeaderTimeout:   l.ReadHeaderTimeout,
		IdleTimeout:         l.IdleTimeout,
		MaxHeaderBytes:      l.MaxHeaderBytes,
		MaxHeaderValueCount: l.MaxHeaderCount,
		// Otherwise net/http answers "OPTIONS *" itself, with no request ID, no
		// log line, and no deadline on the body.
		DisableGeneralOptionsHandler: true,
	}
}

// boundUnreadBody sets a first read deadline on every request with a body. A
// handler may answer without reading it (no route, forbidden, too large), and
// net/http then reads the rest itself to reuse the connection. Without a
// deadline, a client that never sends the body would hold the connection open
// forever. Handlers that do read the body go through LimitBody, which moves the
// deadline forward before each read.
func boundUnreadBody(idle time.Duration, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Never for a request without a body: net/http is already reading the
		// connection to notice a disconnect, and a deadline would cancel the
		// request context when it expired.
		if r.Body != http.NoBody && idle > 0 {
			// An error means the connection is already unusable, or w cannot
			// set deadlines, which LimitBody reports on the first body read.
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(idle))
		}
		next.ServeHTTP(w, r)
	})
}
