package server

import (
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
)

// LimitBody caps the request body at max bytes and fails a read that waits
// longer than idle for the client. It limits the gap between reads, not the
// whole upload.
//
// A declared Content-Length over max gets 413 before next runs. Otherwise the
// body returns *http.MaxBytesError past max, or an error matching
// os.ErrDeadlineExceeded after a stall, and next decides the response.
//
// Any ResponseWriter wrapper in front of this must have an Unwrap method, or
// deadlines cannot be set and every body read fails.
func LimitBody(max int64, idle time.Duration, next http.Handler) http.Handler {
	return LimitUpload(max, idle, 0, next)
}

// LimitUpload is LimitBody with a limit on the whole upload too, so that a client
// cannot hold a connection by sending one byte now and then. Zero means no limit.
func LimitUpload(max int64, idle, total time.Duration, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}
		if r.ContentLength > max {
			w.Header().Set("Connection", "close")
			apierr.Write(w, http.StatusRequestEntityTooLarge, apierr.CodeBodyTooLarge, "request body is too large")
			return
		}
		body := &idleBody{
			ReadCloser: http.MaxBytesReader(w, r.Body, max),
			conn:       http.NewResponseController(w),
			idle:       idle,
		}
		if total > 0 {
			body.end = time.Now().Add(total)
		}
		// A reader may outlive the handler (the proxy's transport reads in its
		// own goroutine). It must not touch the connection after that.
		defer body.stop()
		r.Body = body
		next.ServeHTTP(w, r)
	})
}

// idleBody moves the connection's read deadline forward before every read.
type idleBody struct {
	io.ReadCloser
	conn *http.ResponseController
	idle time.Duration
	end  time.Time // zero: no limit on the whole upload

	mu      sync.Mutex
	stopped bool // no more deadlines may be set
}

func (b *idleBody) Read(p []byte) (int, error) {
	if err := b.extend(); err != nil {
		return 0, fmt.Errorf("set body read deadline: %w", err)
	}
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		// This matters most for io.EOF. At the end of the body net/http clears
		// the deadline and starts reading the connection in the background to
		// notice a disconnect. If a later Read set a deadline again, that
		// background read would time out and cancel the request context while
		// a slow backend is still answering. The next request on a keep-alive
		// connection is safe: net/http sets its own deadline for it.
		b.stop()
	}
	return n, err // unwrapped: callers and io.Copy compare these errors
}

func (b *idleBody) extend() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopped {
		return nil
	}
	deadline := time.Now().Add(b.idle)
	if !b.end.IsZero() && b.end.Before(deadline) {
		deadline = b.end
	}
	return b.conn.SetReadDeadline(deadline)
}

func (b *idleBody) stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopped = true
}
