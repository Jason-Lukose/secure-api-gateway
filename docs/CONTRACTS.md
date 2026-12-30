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

# Package contracts for Milestone 2

Shared types: `internal/config/types.go`, `internal/identity`. Tests get containers from `internal/testenv` (`make up`). Tests in several packages share one database and one Redis, so each test uses its own random tenant or key names and never truncates or flushes.

```go
// internal/store (Postgres). Migrations are embedded SQL run by goose.
func Migrate(ctx context.Context, ownerURL string) error // idempotent; safe to run at the same time as another
func Open(ctx context.Context, appURL string) (*Store, error)              // role gateway_app
func (*Store) Snapshot(ctx context.Context) (*config.Snapshot, error)      // Tenants and Routes only
func (*Store) APIKey(ctx context.Context, tenant, keyID string) (identity.KeyRecord, error) // an identity.KeyLookup
func (*Store) Close()
func OpenAdmin(ctx context.Context, adminURL string) (*Admin, error)       // role gateway_admin
func (*Admin) Apply(ctx context.Context, snap *config.Snapshot) error      // replaces the routes and issuer of each listed tenant, in one transaction
func (*Admin) CreateClient(ctx context.Context, tenant, clientID string) error
func (*Admin) CreateKey(ctx context.Context, rec identity.KeyRecord) error // client must exist in that tenant
func (*Admin) RevokeKey(ctx context.Context, tenant, keyID string) error   // identity.ErrNotFound if absent
func (*Admin) ListKeys(ctx context.Context, tenant string) ([]identity.KeyRecord, error)
func (*Admin) Close()

// internal/netguard
var ErrBlocked error
func New(allowPrivate []netip.Prefix) *Guard
func ParseAllowList(s string) ([]netip.Prefix, error)                      // comma-separated CIDRs
func (*Guard) Dialer(timeout time.Duration) *net.Dialer                    // checks the resolved IP in ControlContext, at connect time
func (*Guard) HTTPClient(timeout time.Duration, maxBody int64, roots *x509.CertPool) *http.Client // no redirects, no proxy, body capped; nil roots: the system's

// internal/apikey. Format: gwk_<16 lower-case base32 chars>_<52 lower-case base32 chars, 256 random bits>
type New struct { ID, Plaintext string; Hash [32]byte }
func Generate() (New, error)
func NewVerifier(lookup identity.KeyLookup, cacheFor time.Duration) *Verifier
func (*Verifier) Verify(ctx context.Context, tenant, presented string) (identity.Client, string, error) // client, key ID safe to log, identity.ErrInvalid or ErrUnavailable

// internal/ratelimit
type Decision struct { Allowed bool; Remaining int; RetryAfter time.Duration }
type Key struct { Tenant, Route, Subject string }                         // Subject is a client ID or an address
func New(rdb redis.UniversalClient, timeout time.Duration) *Limiter       // rdb nil: always local
func (*Limiter) Allow(ctx context.Context, k Key, l config.RateLimit, down config.RedisDown, unsafeMethod bool) (Decision, error)
var ErrUnavailable error                                                   // Redis is down and the route is strict

// internal/token
func NewVerifier(client *http.Client, log *slog.Logger) *Verifier
func (*Verifier) Verify(ctx context.Context, tenant config.Tenant, raw string) (identity.Client, error)
func (*Verifier) Close()

// internal/server
func LimitListener(ln net.Listener, max int) net.Listener
```

Order for one request: route match (chooses the tenant) -> refuse an address with too many failed attempts -> authenticate -> rate limit -> scopes -> remove credentials and add `X-Gateway-*` -> body limit -> proxy.

A blocked address may still use credentials that are already cached. Public routes also drop API keys, but pass `Authorization` through: it belongs to the backend there. `Snapshot` returns stored rows as they are; `config.CheckTenant` applies the route file's rules to each tenant.

# Package contracts for Milestone 3

The wire contract is `docs/api/openapi.yaml`. Shared Go types and interfaces are in `internal/webhook/types.go`.

```go
// internal/webhook
func NewID(prefix string) string                               // "evt_" + 26 lower-case base32 characters
func NewSecret() (plaintext string, err error)                 // "whsec_" + base64 of 32 random bytes
func Sign(plaintext, eventID string, at time.Time, body []byte) (string, error) // "v1,<base64>"
func CheckURL(raw string, allowHTTP bool) error                // https on 443 or 8443; allowHTTP also permits http and any port, for local use
type Sealer struct{ ... }
func ParseSealer(keys string) (*Sealer, error)                 // comma-separated base64 32-byte keys: the first seals, all open
func (*Sealer) Seal(tenant, endpointID, secretID, plaintext string) ([]byte, error)
func (*Sealer) Open(tenant, endpointID, secretID string, sealed []byte) (string, error)
type Worker struct{ ... }
func NewWorker(q Queue, s *Sealer, dial func(time.Duration) *net.Dialer, log *slog.Logger) *Worker
// Worker.AllowHTTP: set from WEBHOOK_ALLOW_HTTP; the URL is checked again before each attempt
func (*Worker) Run(ctx context.Context)                        // returns after running attempts have finished

// internal/store
func (*Store) Webhooks() webhook.Store                         // role gateway_app
func OpenWorker(ctx context.Context, workerURL string) (*WorkerStore, error) // role gateway_worker; a webhook.Queue with Close

// internal/platform
func New(st webhook.Store, s *webhook.Sealer, allowHTTP bool, log *slog.Logger) http.Handler
// Serves /_gateway/v1. The gateway has already signed the caller in, applied the rate
// limit, and capped the body. The client is in identity.FromContext.
```

Environment: `WEBHOOK_SEALING_KEY` for the gateway and the worker. `WORKER_DATABASE_URL`, `GATEWAY_ALLOW_PRIVATE`, and `WEBHOOK_ALLOW_HTTP=true` (local only) for the worker; `WEBHOOK_ALLOW_HTTP` for the gateway too.

ID prefixes: `we_` endpoint, `ws_` secret, `evt_` event, `dlv_` delivery. Stopping the worker can take 20 seconds, so give it at least 30 before killing it.

Worker numbers: 10 s for one attempt, lease 60 s, 4 running attempts for each endpoint, 16 for each tenant, 64 in total. Waits between the 8 tries: 5 s, 30 s, 2 min, 10 min, 1 h, 4 h, 10 h, each spread by up to 20% either way. Events are kept for 30 days. An endpoint is turned off after at least 20 failures in a row over at least 24 hours, or at once after a 410.
