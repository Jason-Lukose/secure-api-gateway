// Package config loads the route file into an immutable Snapshot.
package config

import (
	"net/url"
	"time"
)

// Policy says who may call a route. The zero value is deliberately invalid, so
// a route that forgets its policy can never be served (S-11).
type Policy string

const (
	// PolicyPublic allows anonymous callers.
	PolicyPublic Policy = "public"
	// PolicyProtected requires an API key or token that holds the route's scopes.
	PolicyProtected Policy = "protected"
)

// RedisDown says what a route does when the shared rate limiter is unreachable.
type RedisDown string

const (
	// RedisDownAuto refuses methods that change data and limits others locally.
	RedisDownAuto RedisDown = "auto"
	// RedisDownStrict refuses every request.
	RedisDownStrict RedisDown = "strict"
	// RedisDownLocal uses a small limit in each gateway instance.
	RedisDownLocal RedisDown = "local"
)

// Snapshot is one validated configuration. Treat it as read-only after Load.
type Snapshot struct {
	Listen  string // host:port; loopback only, except on Cloud Run
	Limits  Limits
	Tenants map[string]Tenant // by ID; holds every tenant that owns a route
	Routes  []Route
}

// Tenant is a company that exposes APIs.
type Tenant struct {
	ID     string
	Issuer *Issuer // nil when the tenant accepts API keys only
}

// Issuer says which access tokens a tenant accepts (S-08).
type Issuer struct {
	URL               string // must equal the token's iss exactly
	JWKSURL           string // https key list, chosen by the tenant and so untrusted
	Audience          string // must be in the token's aud
	Algorithms        []string
	AllowPlainJWTType bool // accept typ "JWT" as well as "at+jwt"
}

// RateLimit is a token bucket: Burst requests at once, refilled at PerMinute.
type RateLimit struct {
	PerMinute int
	Burst     int
}

// Limits protect the listener and apply before a route is known (S-02).
type Limits struct {
	ReadHeaderTimeout time.Duration // time to receive all request headers
	IdleTimeout       time.Duration // time a keep-alive connection may sit unused
	BodyIdleTimeout   time.Duration // longest gap between request body reads
	MaxHeaderBytes    int
	MaxHeaderCount    int
	MaxConnections    int // open client connections per gateway instance
	MaxPerAddress     int // of those, how many one address may hold; 0 for no limit
}

// RouteKey names one route. Two tenants may use the same ID.
type RouteKey struct{ Tenant, ID string }

// Key returns the route's name among all routes.
func (r *Route) Key() RouteKey { return RouteKey{r.Tenant, r.ID} }

// Route sends requests for Host and PathPrefix to Backend.
type Route struct {
	ID           string
	Tenant       string // company that owns the route
	Host         string // lower case, no port
	PathPrefix   string // starts with "/"; no trailing slash unless it is "/"
	Policy       Policy
	Scopes       []string  // all required; at least one when Policy is protected
	RateLimit    RateLimit // per client on protected routes, per address on public ones
	RedisDown    RedisDown
	Backend      *url.URL
	HealthPath   string // optional: asked regularly; while it fails, the route answers 503 (S-06)
	MaxBodyBytes int64
	Timeouts     Timeouts
}

// Timeouts limit one request to a backend (S-02).
type Timeouts struct {
	Connect      time.Duration // TCP connect, and TLS handshake if used
	FirstByte    time.Duration // request sent until response headers arrive
	ResponseIdle time.Duration // longest gap between response body reads
	Total        time.Duration // whole request, including retries and streaming
}
