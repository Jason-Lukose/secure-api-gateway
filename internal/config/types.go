// Package config loads the route file into an immutable Snapshot.
package config

import (
	"net/url"
	"time"
)

// Policy says who may call a route. The zero value is deliberately invalid, so
// a route that forgets its policy can never be served (S-11).
type Policy string

// PolicyPublic allows anonymous callers. It is the only policy in Milestone 1.
const PolicyPublic Policy = "public"

// Snapshot is one validated configuration. Treat it as read-only after Load.
type Snapshot struct {
	Listen string // host:port; loopback only until callers can be authenticated
	Limits Limits
	Routes []Route
}

// Limits protect the listener and apply before a route is known (S-02).
type Limits struct {
	ReadHeaderTimeout time.Duration // time to receive all request headers
	IdleTimeout       time.Duration // time a keep-alive connection may sit unused
	BodyIdleTimeout   time.Duration // longest gap between request body reads
	MaxHeaderBytes    int
	MaxHeaderCount    int
}

// Route sends requests for Host and PathPrefix to Backend.
type Route struct {
	ID           string
	Tenant       string // company that owns the route
	Host         string // lower case, no port
	PathPrefix   string // starts with "/"; no trailing slash unless it is "/"
	Policy       Policy
	Backend      *url.URL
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
