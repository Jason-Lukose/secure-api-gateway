package observe

import (
	"net/http"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
)

// responseWriter records the status and size for the log. Unwrap lets
// http.ResponseController reach the real writer for deadlines and the like.
type responseWriter struct {
	http.ResponseWriter
	id     string
	status int // 0 until the final header is written
	bytes  int64
}

func (w *responseWriter) WriteHeader(code int) {
	// Set again here: a proxied backend may have added its own ID, and the
	// proxy clears all headers after forwarding a 1xx response.
	w.Header().Set(apierr.RequestIDHeader, w.id)
	w.ResponseWriter.WriteHeader(code)
	// 1xx responses are followed by the real one; 101 is itself final.
	if w.status == 0 && (code >= http.StatusOK || code == http.StatusSwitchingProtocols) {
		w.status = code
	}
}

func (w *responseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

// FlushError is what http.ResponseController calls. It is defined here because
// flushing sends the headers, so it must go through WriteHeader first.
func (w *responseWriter) FlushError() error {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// Flush serves handlers that type-assert http.Flusher.
func (w *responseWriter) Flush() { _ = w.FlushError() }

func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
