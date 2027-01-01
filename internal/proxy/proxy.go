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
	"math"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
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

	// StatusClientClosed is a log-only status: the client has already gone.
	StatusClientClosed = 499
)

// Proxy holds one connection pool per route, and one retry budget and breaker for
// each backend of each tenant.
type Proxy struct {
	handlers   map[config.RouteKey]http.Handler
	budgets    map[target]*budget
	breakers   map[target]*breaker
	checks     map[target]*healthCheck
	transports []*transport
}

// target is a backend as one tenant uses it, so that no tenant's traffic can
// affect how another's is treated. path is empty except for a health check.
type target struct{ tenant, backend, path string }

// Options are the parts that all routes share.
type Options struct {
	Dialer Dialer
	TLS    BackendTLS // nil: no backend asks for a client certificate
	// HTTPS says that callers use https although this program does not see it.
	HTTPS bool
	Log   *slog.Logger
}

// Dialer opens connections to backends. The gateway passes one that refuses
// private addresses, because tenants choose the backend URLs (S-20).
type Dialer func(timeout time.Duration) *net.Dialer

// New prepares a handler for every route. What prev, which may be nil, knows about
// failing backends carries over. Call Start on the result, then Replace on prev.
func New(routes []config.Route, opt Options, prev *Proxy) (*Proxy, error) {
	p := &Proxy{
		handlers: make(map[config.RouteKey]http.Handler, len(routes)), budgets: make(map[target]*budget),
		breakers: make(map[target]*breaker), checks: make(map[target]*healthCheck),
	}
	if prev == nil {
		prev = &Proxy{}
	}
	buffers := newBufferPool()
	for _, r := range routes {
		if r.Backend == nil {
			return nil, fmt.Errorf("route %q: no backend", r.ID)
		}
		if _, dup := p.handlers[r.Key()]; dup {
			return nil, fmt.Errorf("route %q: duplicate id", r.ID)
		}
		at := target{tenant: r.Tenant, backend: backendKey(r.Backend)}
		if p.budgets[at] == nil {
			// Kept across reloads: a full budget after every route change would
			// let retries pile up on a failing backend.
			if p.budgets[at] = prev.budgets[at]; p.budgets[at] == nil {
				p.budgets[at] = newBudget()
			}
		}
		if p.breakers[at] == nil {
			if p.breakers[at] = prev.breakers[at]; p.breakers[at] == nil {
				p.breakers[at] = newBreaker(at, opt.Log)
			}
		}
		tr := newTransport(r, opt)
		p.transports = append(p.transports, tr)
		rt := &retrier{next: tr, budget: p.budgets[at], breaker: p.breakers[at]}
		if r.HealthPath != "" {
			at.path = r.HealthPath
			if p.checks[at] == nil {
				if p.checks[at] = prev.checks[at]; p.checks[at] == nil {
					p.checks[at] = newHealthCheck(at, r, opt)
				}
			}
			rt.health = p.checks[at]
		}
		p.handlers[r.Key()] = newHandler(r, rt, buffers, opt)
	}
	return p, nil
}

// Start begins the health checks that are not already running.
func (p *Proxy) Start() {
	for _, c := range p.checks {
		c.start()
	}
}

// Replace ends what next, which may be nil, does not continue. Requests in
// progress are not affected.
func (p *Proxy) Replace(next *Proxy) {
	for at, c := range p.checks {
		if next == nil || next.checks[at] != c {
			c.stop()
		}
	}
	for _, t := range p.transports {
		t.closeIdle()
	}
}

// Handler returns the handler for a route passed to New.
func (p *Proxy) Handler(route *config.Route) http.Handler {
	if h, ok := p.handlers[route.Key()]; ok {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		apierr.Write(w, http.StatusInternalServerError, apierr.CodeInternal, "Internal error.")
	})
}

// Close stops the health checks and drops idle backend connections.
func (p *Proxy) Close() { p.Replace(nil) }

// backendKey gives every spelling of one backend address the same budget.
func backendKey(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

func newHTTPTransport(t config.Timeouts, dialer Dialer, tlsConfig *tls.Config) *http.Transport {
	return &http.Transport{
		// Proxy stays nil: an HTTP_PROXY variable must not redirect partner traffic.
		DialContext:            dialer(t.Connect).DialContext,
		TLSHandshakeTimeout:    t.Connect,
		TLSClientConfig:        tlsConfig,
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

func newHandler(route config.Route, rt http.RoundTripper, buffers httputil.BufferPool, opt Options) http.Handler {
	log := opt.Log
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
			if opt.HTTPS {
				pr.Out.Header.Set("X-Forwarded-Proto", "https")
			}
			// The caller's spelling may carry a fake port, so send the configured host.
			pr.Out.Header.Set("X-Forwarded-Host", route.Host)
			pr.Out.Header.Set(hopHeader, "1")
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
		w.WriteHeader(StatusClientClosed)
		return
	}

	var ue *unavailableError
	if errors.As(err, &ue) {
		// The access log says why. The breaker and the health check log each change
		// once, so an outage does not add a line for every request.
		observe.SetReason(ctx, ue.reason)
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(ue.wait.Seconds())))))
		apierr.Write(w, http.StatusServiceUnavailable, apierr.CodeBackendDown, "The backend is unavailable. Wait for the time in Retry-After.")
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
