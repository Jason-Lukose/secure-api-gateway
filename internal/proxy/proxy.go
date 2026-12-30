// Package proxy forwards matched requests to backends. It reuses connections,
// streams bodies, controls headers, and retries within a budget.
package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/propagation"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
)

const (
	idleConnsPerBackend = 256
	backendIdleTimeout  = 60 * time.Second
	maxResponseHeaders  = 64 << 10
	copyBufferSize      = 32 << 10
	writeGrace          = 5 * time.Second // lets a 504 reach the client after Total expires

	// statusClientClosed is a log-only status: the client has already gone.
	statusClientClosed = 499
)

// Proxy holds one connection pool per route and one retry budget per backend.
type Proxy struct {
	handlers   map[string]http.Handler // by route ID
	budgets    map[string]*budget      // by route ID; routes with the same backend share one
	transports []*http.Transport
}

// Dialer opens connections to backends. The gateway passes one that refuses
// private addresses, because tenants choose the backend URLs (S-20).
type Dialer func(timeout time.Duration) *net.Dialer

// New prepares a handler for every route.
func New(routes []config.Route, dialer Dialer, log *slog.Logger) (*Proxy, error) {
	p := &Proxy{handlers: make(map[string]http.Handler, len(routes)), budgets: make(map[string]*budget, len(routes))}
	budgets := make(map[string]*budget)
	buffers := newBufferPool()
	for _, r := range routes {
		if r.Backend == nil {
			return nil, fmt.Errorf("route %q: no backend", r.ID)
		}
		if _, dup := p.handlers[r.ID]; dup {
			return nil, fmt.Errorf("route %q: duplicate id", r.ID)
		}
		key := backendKey(r.Backend)
		if budgets[key] == nil {
			budgets[key] = newBudget()
		}
		p.budgets[r.ID] = budgets[key]
		tr := newTransport(r.Timeouts, dialer)
		p.transports = append(p.transports, tr)
		p.handlers[r.ID] = newHandler(r, &retrier{next: tr, budget: budgets[key]}, buffers, log)
	}
	return p, nil
}

// Handler returns the handler for a route passed to New.
func (p *Proxy) Handler(route *config.Route) http.Handler {
	if h, ok := p.handlers[route.ID]; ok {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		apierr.Write(w, http.StatusInternalServerError, apierr.CodeInternal, "Internal error.")
	})
}

// Close drops idle backend connections.
func (p *Proxy) Close() {
	for _, t := range p.transports {
		t.CloseIdleConnections()
	}
}

// backendKey gives every spelling of one backend address the same budget.
func backendKey(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

func newTransport(t config.Timeouts, dialer Dialer) *http.Transport {
	return &http.Transport{
		// Proxy stays nil: an HTTP_PROXY variable must not redirect partner traffic.
		DialContext:            dialer(t.Connect).DialContext,
		TLSHandshakeTimeout:    t.Connect,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:      true,
		ResponseHeaderTimeout:  t.FirstByte,
		IdleConnTimeout:        backendIdleTimeout,
		MaxIdleConns:           0, // the per-host limit below is the real one
		MaxIdleConnsPerHost:    idleConnsPerBackend,
		MaxResponseHeaderBytes: maxResponseHeaders,
		DisableCompression:     true, // forward the backend's bytes unchanged
	}
}

// call is the state of one proxied request.
type call struct {
	cancel context.CancelCauseFunc
	body   *trackedBody // nil when the request has no body
}

type callKey struct{}

func newHandler(route config.Route, rt http.RoundTripper, buffers httputil.BufferPool, log *slog.Logger) http.Handler {
	rp := &httputil.ReverseProxy{
		Transport:  rt,
		BufferPool: buffers,
		ErrorLog:   slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = route.Backend.Scheme
			pr.Out.URL.Host = route.Backend.Host
			pr.Out.Host = "" // send the backend's own host; the original is in X-Forwarded-Host
			stripIdentityHeaders(pr.Out.Header)
			dropAPIKeys(pr.Out.Header)
			if c, ok := identity.FromContext(pr.In.Context()); ok {
				setClient(pr.Out.Header, c)
			}
			pr.SetXForwarded()
			// The caller's spelling may carry a fake port, so send the configured host.
			pr.Out.Header.Set("X-Forwarded-Host", route.Host)
			pr.Out.Header.Set(apierr.RequestIDHeader, observe.RequestID(pr.In.Context()))
			// Continue our own trace. Callers cannot attach a backend to theirs.
			propagation.TraceContext{}.Inject(pr.In.Context(), propagation.HeaderCarrier(pr.Out.Header))
		},
		ModifyResponse: func(res *http.Response) error {
			if res.StatusCode == http.StatusSwitchingProtocols {
				_ = res.Body.Close() // we never ask to upgrade, so this backend is misbehaving
				return errUnexpectedUpgrade
			}
			ctx := res.Request.Context()
			// The observe middleware owns this header on responses.
			res.Header.Del(apierr.RequestIDHeader)
			res.Trailer.Del(apierr.RequestIDHeader)
			if c, ok := ctx.Value(callKey{}).(*call); ok {
				res.Body = &idleBody{ReadCloser: res.Body, idle: route.Timeouts.ResponseIdle, cancel: c.cancel, res: res}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			writeError(w, r, err, log)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodConnect || r.Method == http.MethodTrace:
			apierr.Write(w, http.StatusMethodNotAllowed, apierr.CodeMethod, "Method not allowed.")
			return
		case wantsUpgrade(r.Header):
			apierr.Write(w, http.StatusNotImplemented, apierr.CodeUpgrade, "Protocol upgrades are not supported.")
			return
		}
		// ReverseProxy silently drops query parameters it cannot parse, which could
		// turn "delete these" into "delete everything". Refuse them instead.
		if _, err := url.ParseQuery(r.URL.RawQuery); err != nil {
			apierr.Write(w, http.StatusBadRequest, apierr.CodeBadQuery, "The query string is malformed.")
			return
		}

		ctx, stop := context.WithTimeout(r.Context(), route.Timeouts.Total)
		defer stop()
		ctx, cancel := context.WithCancelCause(ctx)
		defer cancel(nil)

		// Cancelling a context does not unblock a write to a client that has
		// stopped reading. Only a write deadline does.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(route.Timeouts.Total + writeGrace))

		c := &call{cancel: cancel}
		r = r.WithContext(context.WithValue(ctx, callKey{}, c))
		if r.Body != nil && r.Body != http.NoBody {
			c.body = &trackedBody{ReadCloser: r.Body}
			r.Body = c.body
		}

		rp.ServeHTTP(w, r)
	})
}

func wantsUpgrade(h http.Header) bool {
	if h.Get("Upgrade") != "" {
		return true
	}
	for _, v := range h.Values("Connection") {
		for token := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

// writeError turns a forwarding failure into a stable response. The real error
// goes only to the log.
func writeError(w http.ResponseWriter, r *http.Request, err error, log *slog.Logger) {
	ctx := r.Context()
	id := observe.RequestID(ctx)
	w.Header().Set(apierr.RequestIDHeader, id)

	// A failed read of the caller's body also surfaces as a backend error, so
	// check what the body reported first.
	if c, ok := ctx.Value(callKey{}).(*call); ok && c.body != nil {
		bodyErr := c.body.failure()
		var tooLarge *http.MaxBytesError
		switch {
		case errors.As(bodyErr, &tooLarge):
			w.Header().Set("Connection", "close")
			apierr.Write(w, http.StatusRequestEntityTooLarge, apierr.CodeBodyTooLarge, "Request body is too large.")
			return
		case errors.Is(bodyErr, os.ErrDeadlineExceeded):
			w.Header().Set("Connection", "close")
			apierr.Write(w, http.StatusRequestTimeout, apierr.CodeBodyTimeout, "Request body arrived too slowly.")
			return
		case bodyErr != nil && r.Context().Err() == nil:
			w.Header().Set("Connection", "close")
			apierr.Write(w, http.StatusBadRequest, apierr.CodeBadBody, "The request body is malformed.")
			return
		}
	}
	// Check err as well as the context. After a failed dial, net/http may cancel
	// the context while the client is still there and waiting for an answer.
	if errors.Is(ctx.Err(), context.Canceled) && errors.Is(err, context.Canceled) {
		w.WriteHeader(statusClientClosed)
		return
	}

	log.WarnContext(ctx, "backend request failed", "request_id", id, "error", err.Error())
	var ne net.Error
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		apierr.Write(w, http.StatusGatewayTimeout, apierr.CodeBackendTimeout, "The backend took too long to respond.")
		return
	}
	apierr.Write(w, http.StatusBadGateway, apierr.CodeBackendDown, "The backend is unavailable.")
}

// trackedBody remembers why reading the caller's body failed.
type trackedBody struct {
	io.ReadCloser
	mu  sync.Mutex
	err error
}

func (b *trackedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF && !errors.Is(err, http.ErrBodyReadAfterClose) {
		b.mu.Lock()
		b.err = err
		b.mu.Unlock()
	}
	return n, err
}

func (b *trackedBody) failure() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}

var (
	errResponseIdle      = errors.New("backend stopped sending the response")
	errUnexpectedUpgrade = errors.New("backend switched protocols without being asked")
)

// idleBody cancels the request when one read from the backend takes too long. It
// times only the read, so a slow client is not blamed on the backend.
type idleBody struct {
	io.ReadCloser
	idle   time.Duration
	cancel context.CancelCauseFunc
	res    *http.Response
}

func (b *idleBody) Read(p []byte) (int, error) {
	timer := time.AfterFunc(b.idle, func() { b.cancel(errResponseIdle) })
	defer timer.Stop()
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		// Trailers arrive with the end of the body. The request ID is ours alone.
		b.res.Trailer.Del(apierr.RequestIDHeader)
	}
	return n, err
}

type bufferPool struct{ pool sync.Pool }

func newBufferPool() *bufferPool {
	return &bufferPool{pool: sync.Pool{New: func() any { b := make([]byte, copyBufferSize); return &b }}}
}

func (p *bufferPool) Get() []byte  { return *p.pool.Get().(*[]byte) }
func (p *bufferPool) Put(b []byte) { p.pool.Put(&b) }
