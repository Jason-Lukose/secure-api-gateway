// Package webhook signs events and delivers them to partners' endpoints (S-17 to
// S-21). The wire format is Standard Webhooks (https://www.standardwebhooks.com),
// so partners can verify deliveries with existing libraries too.
package webhook

import (
	"context"
	"errors"
	"time"
)

// Headers sent with every delivery.
const (
	HeaderID        = "webhook-id"        // the event ID; the same on every attempt and replay
	HeaderTimestamp = "webhook-timestamp" // Unix seconds when this attempt was signed
	HeaderSignature = "webhook-signature" // one "v1,<base64>" per active secret, separated by spaces
)

// Limits that the API documents.
const (
	MaxEventBytes         = 256 << 10
	MaxEndpointsPerClient = 10
	MaxActiveSecrets      = 2
	MaxTries              = 8 // attempts since publishing or the latest replay
)

// Errors that the API turns into responses.
var (
	ErrNotFound          = errors.New("webhook: not found")
	ErrNoClient          = errors.New("webhook: the receiving client does not exist")
	ErrTooManyEndpoints  = errors.New("webhook: endpoint limit reached")
	ErrTooManySecrets    = errors.New("webhook: two secrets are already active")
	ErrStillPending      = errors.New("webhook: delivery is still pending")
	ErrEndpointDisabled  = errors.New("webhook: endpoint is disabled")
	ErrIdempotencyReused = errors.New("webhook: idempotency key was used for a different request")
)

// DisabledReason says why an endpoint gets no events. Empty means it is enabled.
type DisabledReason string

// The reasons.
const (
	DisabledByOwner    DisabledReason = "by_owner"
	DisabledGone       DisabledReason = "gone"        // it answered 410
	DisabledFailing    DisabledReason = "failing"     // it failed for too long
	DisabledByOperator DisabledReason = "by_operator" // the client was turned off
	DisabledByCompany  DisabledReason = "by_company"  // an admin did it in the console; the partner cannot undo it
)

// State of a delivery.
type State string

// The states. A replay moves succeeded or failed back to pending.
const (
	Pending   State = "pending"
	Succeeded State = "succeeded"
	Failed    State = "failed"
)

// Outcome is a fixed code for why an attempt failed. It never holds text from the
// receiver or a resolved address, so partners cannot use us to look around a network.
type Outcome string

// The outcomes. Empty means success.
const (
	OutcomeStatus     Outcome = "bad_status"          // answered, but not with 2xx
	OutcomeRedirect   Outcome = "redirect_refused"    // 3xx: never followed (S-20)
	OutcomeTimeout    Outcome = "timeout"             // no answer in time
	OutcomeConnection Outcome = "connection_failed"   // DNS, TCP, or TLS
	OutcomeBlocked    Outcome = "address_not_allowed" // private or reserved address (S-20)
	OutcomeInternal   Outcome = "internal"            // our own problem, for example an unreadable secret
)

// Endpoint is a partner's receiving URL.
type Endpoint struct {
	Tenant, ID, ClientID string
	URL                  string
	EventTypes           []string // empty: all
	Disabled             DisabledReason
	FailingSince         time.Time // zero while healthy
	CreatedAt            time.Time
	Secrets              []Secret // active ones, newest first; Sealed is empty here
}

// Secret is one signing secret of an endpoint.
type Secret struct {
	ID        string
	Sealed    []byte
	CreatedAt time.Time
	ExpiresAt time.Time // zero for the newest one
}

// Event is something that happened, addressed to one client.
type Event struct {
	Tenant, ID, ClientID, PublisherID string
	Type                              string
	Body                              []byte // exact bytes to sign and send
	IdempotencyKey                    string
	RequestHash                       [32]byte // of the publisher's request, to spot a reused key
	CreatedAt                         time.Time
}

// Delivery is one event on its way to one endpoint.
type Delivery struct {
	Tenant, ID, ClientID, EventID, EventType, EndpointID string
	State                                                State
	Attempts                                             int
	NextAttemptAt                                        time.Time // zero unless pending
	CreatedAt                                            time.Time
}

// Attempt is one try. Finished is false if it is running or its worker died.
type Attempt struct {
	Number     int
	Replay     bool
	StartedAt  time.Time
	Finished   bool
	Duration   time.Duration
	StatusCode int // 0 without an answer
	Outcome    Outcome
}

// Page asks for items older than After, newest first. The zero After starts at the top.
type Page struct {
	Limit int
	After Position
}

// Position is a place in a list sorted by time and then ID.
type Position struct {
	CreatedAt time.Time
	ID        string
}

// DeliveryFilter narrows a list. Empty fields match everything.
type DeliveryFilter struct {
	EndpointID, EventID string
	State               State
}

// Store is what the API needs. Every method is limited to one tenant and, except
// Publish, to one client's own rows: anything else is ErrNotFound.
type Store interface {
	CreateEndpoint(ctx context.Context, e Endpoint, first Secret) (Endpoint, error)
	Endpoint(ctx context.Context, tenant, client, id string) (Endpoint, error)
	Endpoints(ctx context.Context, tenant, client string, p Page) ([]Endpoint, error)
	DeleteEndpoint(ctx context.Context, tenant, client, id string) error
	// SetEnabled turns an endpoint on, which clears its failures, or off, which
	// fails its pending deliveries.
	SetEnabled(ctx context.Context, tenant, client, id string, enabled bool) (Endpoint, error)
	// AddSecret makes s the newest secret. The previous one expires at oldExpires.
	AddSecret(ctx context.Context, tenant, client, id string, s Secret, oldExpires time.Time) (Endpoint, error)

	// Publish stores e and one delivery for each matching enabled endpoint of
	// e.ClientID. If this publisher already used the key for the same request, it
	// returns the first event and true.
	Publish(ctx context.Context, e Event) (stored Event, deliveries int, repeated bool, err error)

	Delivery(ctx context.Context, tenant, client, id string) (Delivery, []Attempt, error)
	Deliveries(ctx context.Context, tenant, client string, f DeliveryFilter, p Page) ([]Delivery, error)
	Replay(ctx context.Context, tenant, client, id string) (Delivery, error)
}

// Job is one claimed attempt. Its row in the attempt log already exists.
type Job struct {
	Tenant, DeliveryID, EndpointID, EventID string
	URL                                     string
	Body                                    []byte
	Sealed                                  []Secret // active secrets, newest first
	Attempt                                 int      // number of this attempt
	Try                                     int      // 1 for the first since creation or the latest replay
}

// Result of an attempt.
type Result struct {
	Outcome    Outcome // empty: success
	StatusCode int
	Duration   time.Duration
	Retry      time.Duration // wait before the next try; 0 means there is none
	Disable    DisabledReason
}

// Queue is what the worker needs.
type Queue interface {
	// Claim takes up to limit due deliveries, at most perEndpoint for one endpoint
	// and perTenant for one tenant, counting attempts already running anywhere. It
	// spreads them over tenants, so one busy tenant cannot hold up the others.
	Claim(ctx context.Context, limit, perEndpoint, perTenant int, lease time.Duration) ([]Job, error)
	// Finish records the result. If the lease ran out and the delivery was claimed
	// again, it still completes the log entry but changes nothing else. disableAfter:
	// an endpoint with at least minFailures failures in a row over this time is disabled.
	// OutcomeInternal is our fault and does not count.
	Finish(ctx context.Context, j Job, r Result, minFailures int, disableAfter time.Duration) error
	// Purge deletes events older than keep, with their deliveries, and secrets that
	// expired more than a day ago.
	Purge(ctx context.Context, keep time.Duration) error
}
