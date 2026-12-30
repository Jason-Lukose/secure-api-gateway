# Package contracts for Milestone 1

These signatures are fixed so packages can be built in parallel. Shared types are
in `internal/config/types.go` and error codes in `internal/apierr`.

```go
// internal/config
func Load(path string) (*Snapshot, error)   // read, apply defaults, validate
func Parse(data []byte) (*Snapshot, error)

// internal/router
var ErrNoRoute, ErrAmbiguousPath error
func New(routes []config.Route) (*Router, error)
func (*Router) Match(r *http.Request) (*config.Route, error)

// internal/server
func New(addr string, l config.Limits, h http.Handler) *http.Server
func LimitBody(max int64, idle time.Duration, next http.Handler) http.Handler
// Declared Content-Length over max: 413 before next runs. Otherwise the body
// reader returns *http.MaxBytesError at the limit. A stalled body read fails with
// an error matching os.ErrDeadlineExceeded. The proxy maps both to 413 and 408.

// internal/observe
func Middleware(log *slog.Logger, tp trace.TracerProvider, next http.Handler) http.Handler
func RequestID(ctx context.Context) string
func SetRoute(ctx context.Context, tenant, routeID string) // adds to log and span
func AddRetry(ctx context.Context)                         // counts retries in the log

// internal/proxy
func New(routes []config.Route, log *slog.Logger) (*Proxy, error)
func (*Proxy) Handler(route *config.Route) http.Handler
func (*Proxy) Close()
```

Handler order: observe -> route match -> policy -> LimitBody -> proxy.

## Route file

```yaml
listen: 127.0.0.1:8080
limits:                      # optional; defaults shown
  read_header_timeout: 5s
  idle_timeout: 60s
  body_idle_timeout: 10s
  max_header_bytes: 16384
  max_header_count: 100
routes:
  - id: acme-orders
    tenant: acme
    host: api.acme.test
    path_prefix: /orders
    policy: public           # required, no default
    backend: http://127.0.0.1:9001
    max_body_bytes: 1048576  # optional; default shown
    timeouts:                # optional; defaults shown
      connect: 2s
      first_byte: 10s
      response_idle: 30s
      total: 60s
```

Notes learned while building:

- The defaults are checked together with explicit values, so `total: 5s` also needs a `first_byte` of 5s or less.
- `listen` is required and must be loopback. `id` and `tenant` are lower case: letters, digits, `-`, `_`.
- Every `ResponseWriter` wrapper needs an `Unwrap` method, or read deadlines cannot be set and body reads fail.
- `Match` returns a pointer to the router's own copy of a route. Treat it as read-only and look routes up by ID.
- `net/http` answers malformed requests and oversized headers (400, 431) before any handler runs. Those responses have no request ID.
