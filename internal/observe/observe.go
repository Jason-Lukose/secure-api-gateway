// Package observe gives every request an ID, one access log line and one trace
// span (S-29).
package observe

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
)

// Upper bounds on caller-controlled text, so one request cannot flood the logs.
const (
	maxClientID = 64
	maxMethod   = 32
	maxHost     = 255
	maxPath     = 1024
	maxPanic    = 1024
	maxStack    = 8192
	maxReason   = 200
)

type ctxKey struct{}

// state is what later handlers can add to the request's log line and span.
type state struct {
	id string // never changes after creation

	mu      sync.Mutex
	tenant  string
	route   string
	retries int
	client  string
	method  string
	keyID   string
	reason  string
	limited bool
}

// Done describes a finished request whose route matched, for counting (S-30).
type Done struct {
	Tenant, Route string
	Status        int
	Limited       bool // refused by the gateway's own rate limit
	Duration      time.Duration
}

func fromContext(ctx context.Context) *state {
	s, _ := ctx.Value(ctxKey{}).(*state)
	return s
}

// RequestID returns the gateway's ID for this request, or "" outside Middleware.
func RequestID(ctx context.Context) string {
	if s := fromContext(ctx); s != nil {
		return s.id
	}
	return ""
}

// SetRoute records which tenant and route matched.
func SetRoute(ctx context.Context, tenant, routeID string) {
	if s := fromContext(ctx); s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.tenant, s.route = tenant, routeID
	}
}

// SetClient records who called. keyID is the public part of an API key, or "".
func SetClient(ctx context.Context, clientID, method, keyID string) {
	if s := fromContext(ctx); s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.client, s.method, s.keyID = clientID, method, keyID
	}
}

// SetReason records why the gateway refused the request. The caller is not told.
func SetReason(ctx context.Context, reason string) {
	if s := fromContext(ctx); s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.reason = truncate(reason, maxReason)
	}
}

// SetLimited records that the gateway's own rate limit refused this request, so
// that it is not mistaken for a 429 from the backend.
func SetLimited(ctx context.Context) {
	if s := fromContext(ctx); s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.limited = true
	}
}

// AddRetry counts one extra attempt against the backend.
func AddRetry(ctx context.Context) {
	if s := fromContext(ctx); s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.retries++
	}
}

// Middleware must be the outermost handler, so that every response, including
// errors, carries the request ID and is logged. done, if not nil, is called once
// after each request whose route matched; it must not block.
func Middleware(log *slog.Logger, tp trace.TracerProvider, next http.Handler, done func(Done)) http.Handler {
	tracer := tp.Tracer("github.com/Jason-Lukose/secure-api-gateway/internal/observe")

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		st := &state{id: rand.Text()} // 128+ random bits, URL-safe

		// Read what the caller sent before overwriting it.
		clientID := cleanClientID(r.Header.Get(apierr.RequestIDHeader))
		r.Header.Set(apierr.RequestIDHeader, st.id)
		w.Header().Set(apierr.RequestIDHeader, st.id)

		method := truncate(r.Method, maxMethod)
		host := truncate(r.Host, maxHost)
		path := truncate(r.URL.EscapedPath(), maxPath)
		remoteIP, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			remoteIP = r.RemoteAddr
		}

		// Callers are untrusted, so their trace is linked, never joined.
		opts := []trace.SpanStartOption{trace.WithNewRoot(), trace.WithSpanKind(trace.SpanKindServer)}
		remote := trace.SpanContextFromContext(
			propagation.TraceContext{}.Extract(context.Background(), propagation.HeaderCarrier(r.Header)))
		if remote.IsValid() {
			opts = append(opts, trace.WithLinks(trace.Link{SpanContext: remote}))
		}
		ctx, span := tracer.Start(context.WithValue(r.Context(), ctxKey{}, st), spanName(method), opts...)
		r = r.WithContext(ctx)
		rw := &responseWriter{ResponseWriter: w, id: st.id}

		// Deferred so that a panicking request is still logged and traced.
		defer func() {
			var extra []slog.Attr
			level, abort := slog.LevelInfo, false

			if v := recover(); v != nil {
				level = slog.LevelError
				if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					abort = true
				} else {
					extra = append(extra,
						slog.String("panic", truncate(fmt.Sprint(v), maxPanic)),
						slog.String("stack", truncate(string(debug.Stack()), maxStack)))
					span.SetStatus(codes.Error, "panic")
					if rw.status == 0 {
						clear(rw.Header()) // drop whatever the handler had prepared
						rw.Header().Set(apierr.RequestIDHeader, st.id)
						apierr.Write(rw, http.StatusInternalServerError, apierr.CodeInternal, "internal error")
					} else {
						// Part of a response is already out. Returning normally
						// would present it to the client as complete.
						abort = true
					}
				}
			} else if rw.status == 0 {
				rw.WriteHeader(http.StatusOK) // the handler wrote nothing
			}

			st.mu.Lock()
			tenant, route, retries, limited := st.tenant, st.route, st.retries, st.limited
			for _, a := range [][2]string{
				{"client", st.client}, {"auth_method", st.method}, {"key_id", st.keyID}, {"reason", st.reason},
			} {
				if a[1] != "" {
					extra = append(extra, slog.String(a[0], a[1]))
				}
			}
			client := st.client
			st.mu.Unlock()

			span.SetAttributes(
				attribute.String("request_id", st.id),
				attribute.String("http.request.method", method),
				attribute.Int("http.response.status_code", rw.status),
				attribute.String("tenant", tenant),
				attribute.String("route", route),
				attribute.String("client", client),
			)
			if abort {
				span.SetStatus(codes.Error, "aborted")
				extra = append(extra, slog.Bool("aborted", true))
			} else if level != slog.LevelError && rw.status >= http.StatusInternalServerError {
				span.SetStatus(codes.Error, "")
			}
			span.End()
			took := time.Since(start)

			traceID := ""
			if sc := span.SpanContext(); sc.HasTraceID() {
				traceID = sc.TraceID().String()
			}
			log.LogAttrs(ctx, level, "request", append([]slog.Attr{
				slog.String("request_id", st.id),
				slog.String("trace_id", traceID),
				slog.String("method", method),
				slog.String("host", host),
				slog.String("path", path),
				slog.Int("status", rw.status),
				slog.Int64("bytes", rw.bytes),
				slog.Float64("duration_ms", float64(took.Microseconds())/1000),
				slog.String("tenant", tenant),
				slog.String("route", route),
				slog.Int("retries", retries),
				slog.String("remote_ip", remoteIP),
				slog.String("client_request_id", clientID),
			}, extra...)...)

			if done != nil && route != "" {
				done(Done{Tenant: tenant, Route: route, Status: rw.status, Limited: limited, Duration: took})
			}

			if abort {
				panic(http.ErrAbortHandler) // net/http drops the connection
			}
		}()

		next.ServeHTTP(rw, r)
	})
}

// spanName keeps span names to a small set; callers can invent any method.
func spanName(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return method
	}
	return "HTTP"
}

// cleanClientID keeps at most maxClientID characters from [A-Za-z0-9._-].
func cleanClientID(v string) string {
	var b strings.Builder
	for i := 0; i < len(v) && b.Len() < maxClientID; i++ {
		switch c := v[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
			b.WriteByte(c)
		}
	}
	return b.String()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
