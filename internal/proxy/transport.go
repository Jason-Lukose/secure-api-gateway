package proxy

import (
	"crypto/tls"
	"net/http"
	"sync"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

// transport sends requests over connections made with the backend's current
// certificate. When the certificate changes it starts a new connection pool.
// Requests in progress finish on the old connections, which are then closed.
type transport struct {
	route   config.Route
	opt     Options
	oneShot bool // use each connection once

	mu   sync.Mutex
	cert *tls.Config // what BackendTLS returned for cur; nil: no client certificate
	cur  *http.Transport
}

func newTransport(r config.Route, opt Options) *transport {
	return &transport{route: r, opt: opt}
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr, err := t.current()
	if err != nil {
		return nil, err
	}
	return tr.RoundTrip(req)
}

func (t *transport) current() (*http.Transport, error) {
	var cert *tls.Config
	if t.opt.TLS != nil && t.route.Backend.Scheme == "https" {
		var listed bool
		if cert, listed = t.opt.TLS.For(t.route.Tenant, t.route.Backend); listed && cert == nil {
			// Never fall back to a connection without the certificate (S-07).
			return nil, &unavailableError{reason: "the backend's certificate files cannot be used", wait: 5 * time.Second}
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cur != nil && t.cert == cert {
		return t.cur, nil
	}
	if t.cur != nil {
		t.cur.CloseIdleConnections()
	}
	use := &tls.Config{MinVersion: tls.VersionTLS12}
	if cert != nil {
		use = cert.Clone() // net/http adds its protocols to it
	}
	t.cert, t.cur = cert, newHTTPTransport(t.route.Timeouts, t.opt.Dialer, use)
	t.cur.DisableKeepAlives = t.oneShot
	return t.cur, nil
}

func (t *transport) closeIdle() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cur != nil {
		t.cur.CloseIdleConnections()
	}
}
