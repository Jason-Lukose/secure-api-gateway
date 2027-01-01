// Package console serves the admin console: sign-in, the admin API, and the
// static pages. It runs as its own program (cmd/console), so that the public
// gateway never holds admin rights.
package console

import (
	"context"
	"errors"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

// Role says what a user may do (S-12). The zero value may do nothing.
type Role string

// The roles.
const (
	Viewer Role = "viewer" // reads everything of the tenant
	Admin  Role = "admin"  // also changes it
)

// Session lifetimes.
const (
	SessionIdle = 30 * time.Minute
	SessionMax  = 8 * time.Hour
)

// Errors that the API turns into responses.
var (
	ErrNotInvited = errors.New("console: this person was not invited")
	ErrNoSession  = errors.New("console: no such session, or it has ended")
	ErrNotFound   = errors.New("console: not found")
	ErrExists     = errors.New("console: already exists")
	ErrHost       = errors.New("console: the host is not assigned to this tenant")
	ErrClientOff  = errors.New("console: the client is turned off")
	ErrConflict   = errors.New("console: not possible in the current state")
)

// InvalidError says why a route was refused. Its text is safe to show.
type InvalidError struct{ Message string }

func (e *InvalidError) Error() string { return e.Message }

// Principal is a signed-in user. It always belongs to exactly one tenant.
type Principal struct {
	Tenant string
	UserID string // "usr_..."
	Email  string
	Role   Role
}

// Login is what the identity provider vouched for. Email is verified and lower case.
type Login struct{ Issuer, Subject, Email string }

// User is a person the operator invited.
type User struct {
	ID, Email string
	Role      Role
	SignedIn  bool // has signed in at least once, which fixes the provider's user ID
	CreatedAt time.Time
}

// Client is a partner application.
type Client struct {
	ID         string
	CreatedAt  time.Time
	DisabledAt time.Time // zero: on
}

// AuditEntry is one change. Details never holds a key, token, or secret.
type AuditEntry struct {
	ID        int64
	At        time.Time
	Actor     string // an email address, or "operator:<name>" for gatewayctl
	Action    string // "route.update", "key.create", ...
	Target    string // the ID of what changed
	Details   map[string]any
	RequestID string // empty for gatewayctl
}

// TrafficPoint counts the requests of one step in time.
type TrafficPoint struct {
	At       time.Time
	Requests int64
	Errors   int64 // 5xx
	Refused  int64 // 4xx, without Limited
	Limited  int64 // refused by our rate limit
	// P50 and P95 in milliseconds, estimated from buckets. Zero without requests.
	P50, P95 float64
}

// WebhookPoint counts the finished delivery attempts of one step in time.
type WebhookPoint struct {
	At                time.Time
	Succeeded, Failed int64
}

// Range is a time span cut into steps. From is a multiple of Step.
type Range struct {
	From, To time.Time
	Step     time.Duration
}

// Change says who makes a change. The store writes it to the audit log in the same
// transaction, so there is never a change without an entry (S-28).
type Change struct {
	By        Principal
	RequestID string
}

// Store is what the console needs. Everything except SignIn, Session, and SignOut
// is limited to one tenant: anything of another tenant is ErrNotFound. Methods that
// take a Change also refuse, in SQL, a user who is no longer an admin: ErrNotInvited.
type Store interface {
	// SignIn finds the invited user and opens a session. The first sign-in stores
	// the subject. After that, a different subject with the same email address is
	// ErrNotInvited. Only the hash of the session ID is ever given to the store.
	SignIn(ctx context.Context, l Login, session [32]byte) (Principal, error)
	// Session returns the user of a live session and notes that it was used. The role
	// is read each time, so a change counts at once.
	Session(ctx context.Context, session [32]byte) (Principal, error)
	SignOut(ctx context.Context, session [32]byte) error

	Users(ctx context.Context, tenant string) ([]User, error)

	Hosts(ctx context.Context, tenant string) ([]string, error) // assigned by the operator
	Routes(ctx context.Context, tenant string) ([]config.Route, error)
	// CreateRoute, and UpdateRoute, check the route with config.CheckTenant inside
	// the transaction, next to the tenant's other routes, and return its problems as an
	// *InvalidError.
	CreateRoute(ctx context.Context, c Change, r config.Route) error
	UpdateRoute(ctx context.Context, c Change, r config.Route) error
	DeleteRoute(ctx context.Context, c Change, id string) error

	Clients(ctx context.Context, tenant string) ([]Client, error)
	CreateClient(ctx context.Context, c Change, id string) error
	SetClientEnabled(ctx context.Context, c Change, id string, enabled bool) error

	Keys(ctx context.Context, tenant string) ([]identity.KeyRecord, error)
	CreateKey(ctx context.Context, c Change, k identity.KeyRecord) error // ErrNotFound: no such client; ErrClientOff
	RevokeKey(ctx context.Context, c Change, id string) error

	Endpoints(ctx context.Context, tenant string, p webhook.Page) ([]webhook.Endpoint, error)
	// SetEndpointEnabled turns an endpoint off with webhook.DisabledByCompany, which
	// the partner cannot undo, or on again. ErrClientOff if its client is off.
	SetEndpointEnabled(ctx context.Context, c Change, id string, enabled bool) (webhook.Endpoint, error)
	DeleteEndpoint(ctx context.Context, c Change, id string) error
	Deliveries(ctx context.Context, tenant string, f webhook.DeliveryFilter, p webhook.Page) ([]webhook.Delivery, error)
	Delivery(ctx context.Context, tenant, id string) (webhook.Delivery, []webhook.Attempt, error)
	Replay(ctx context.Context, c Change, id string) (webhook.Delivery, error) // ErrConflict: pending, or the endpoint is off

	// Audit returns entries older than the ID before, newest first; 0 starts at the top.
	Audit(ctx context.Context, tenant string, before int64, limit int) ([]AuditEntry, error)
	// Traffic and WebhookStats return one point for every step, also the empty ones.
	// An empty route means all.
	Traffic(ctx context.Context, tenant, route string, r Range) ([]TrafficPoint, error)
	WebhookStats(ctx context.Context, tenant string, r Range) ([]WebhookPoint, error)
}
