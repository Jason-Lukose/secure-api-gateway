// Package identity holds the types that say who is calling. API keys and tokens
// both produce a Client, so later steps do not care which one was used.
package identity

import (
	"context"
	"errors"
	"slices"
	"time"
)

// Method is how a client proved who it is.
type Method string

// The supported methods.
const (
	MethodAPIKey Method = "api_key"
	MethodToken  Method = "token"
)

// Client is an authenticated caller. It always belongs to exactly one tenant.
type Client struct {
	Tenant string
	ID     string
	Scopes []string
	Method Method
}

// HasScopes reports whether the client holds every wanted scope.
func (c Client) HasScopes(want []string) bool {
	for _, s := range want {
		if !slices.Contains(c.Scopes, s) {
			return false
		}
	}
	return true
}

var (
	// ErrInvalid means the credential is not acceptable. Callers get the same 401
	// whatever the reason; wrap this error with the reason for the log.
	ErrInvalid = errors.New("invalid credential")
	// ErrUnavailable means the credential could not be checked, for example
	// because Postgres or the key server is down. Callers get a 503.
	ErrUnavailable = errors.New("credential check unavailable")
	// ErrNotCached means the check needs a lookup, which WithCacheOnly forbids.
	ErrNotCached = errors.New("credential is not cached")
	// ErrNotFound is returned by a KeyLookup when the tenant has no such key.
	ErrNotFound = errors.New("key not found")
)

// KeyRecord is a stored API key. It never holds the key itself.
type KeyRecord struct {
	ID        string // public part of the key; safe to log
	Tenant    string
	ClientID  string
	Hash      [32]byte // SHA-256 of the secret part
	Scopes    []string
	ExpiresAt time.Time // zero means it does not expire
	RevokedAt time.Time // zero means it is active
	CreatedAt time.Time
}

// KeyLookup finds one key that belongs to tenant.
type KeyLookup func(ctx context.Context, tenant, keyID string) (KeyRecord, error)
