package apikey

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
)

const (
	// maxFound and maxMissing limit the two caches separately, so a flood of
	// made-up IDs can only push out other made-up IDs, never a real key.
	maxFound   = 10_000
	maxMissing = 10_000
	// lookupTimeout bounds a shared lookup, which no single caller can cancel.
	lookupTimeout = 2 * time.Second
	stallPause    = time.Second
)

type cacheKey struct{ tenant, id string }

type entry struct {
	rec     identity.KeyRecord
	found   bool
	started time.Time // when the lookup began: the record is at least this old
}

// Verifier checks presented keys, caching records for a short time. A change
// such as a revocation takes effect within that time. It is safe for concurrent
// use.
type Verifier struct {
	lookup   identity.KeyLookup
	cacheFor time.Duration
	flights  singleflight.Group

	mu           sync.Mutex
	stalledUntil time.Time // after a timeout, refuse at once instead of waiting too
	found        map[cacheKey]entry
	missing      map[cacheKey]entry
}

// NewVerifier returns a Verifier that trusts a looked-up record for cacheFor.
func NewVerifier(lookup identity.KeyLookup, cacheFor time.Duration) *Verifier {
	return &Verifier{
		lookup:   lookup,
		cacheFor: cacheFor,
		found:    make(map[cacheKey]entry),
		missing:  make(map[cacheKey]entry),
	}
}

// Verify checks a key presented to tenant. It returns the client and the key ID,
// which is safe to log and is empty if the key is malformed. Errors wrap
// identity.ErrInvalid or identity.ErrUnavailable and are safe to log.
func (v *Verifier) Verify(ctx context.Context, tenant, presented string) (identity.Client, string, error) {
	id, secret, ok := parse(presented)
	if !ok {
		return identity.Client{}, "", invalid("malformed key")
	}
	e, err := v.record(ctx, cacheKey{tenant, id})
	if err != nil {
		return identity.Client{}, id, fmt.Errorf("%w: %w", identity.ErrUnavailable, err)
	}

	// Hash and compare even when there is no record (its hash is then all
	// zeros), so an unknown ID costs the same as a wrong secret.
	got := hashSecret(secret)
	match := subtle.ConstantTimeCompare(got[:], e.rec.Hash[:]) == 1

	now := time.Now()
	switch {
	case !e.found:
		err = invalid("unknown key")
	case !match:
		err = invalid("wrong secret")
	case e.rec.Tenant != tenant:
		// The lookup is scoped by tenant already. Check again so that one bad
		// query cannot let a key work for another tenant.
		err = invalid("key belongs to another tenant")
	case !e.rec.RevokedAt.IsZero():
		err = invalid("key revoked")
	case !e.rec.ExpiresAt.IsZero() && !now.Before(e.rec.ExpiresAt):
		err = invalid("key expired")
	}
	if err != nil {
		return identity.Client{}, id, err
	}
	return identity.Client{
		Tenant: tenant,
		ID:     e.rec.ClientID,
		Scopes: slices.Clone(e.rec.Scopes), // the caller must not change the cache
		Method: identity.MethodAPIKey,
	}, id, nil
}

func invalid(reason string) error {
	return fmt.Errorf("%w: %s", identity.ErrInvalid, reason)
}

// record returns the cached entry for k, or looks it up. Concurrent misses for
// the same key share one lookup.
func (v *Verifier) record(ctx context.Context, k cacheKey) (entry, error) {
	if e, ok := v.cached(k); ok {
		return e, nil
	}
	if identity.CacheOnly(ctx) {
		return entry{}, identity.ErrNotCached
	}
	if v.stalled() {
		return entry{}, errors.New("the last lookup timed out")
	}
	// The lookup keeps the first caller's context values but not its
	// cancellation: other callers are waiting for the same answer.
	shared := context.WithoutCancel(ctx)
	// Neither part can contain a NUL: the ID is parsed and tenants are
	// validated by config.
	result := v.flights.DoChan(k.tenant+"\x00"+k.id, func() (any, error) {
		return v.fetch(shared, k)
	})
	select {
	case <-ctx.Done():
		return entry{}, ctx.Err()
	case r := <-result:
		if r.Err != nil {
			return entry{}, r.Err
		}
		return r.Val.(entry), nil
	}
}

func (v *Verifier) fetch(ctx context.Context, k cacheKey) (entry, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()

	// Take the time before the lookup. A key revoked while the query is running
	// may still be read as active, so the age must count from here.
	started := time.Now()
	rec, err := v.lookup(ctx, k.tenant, k.id)
	if err != nil && !errors.Is(err, identity.ErrNotFound) {
		if errors.Is(err, context.DeadlineExceeded) {
			v.mu.Lock()
			v.stalledUntil = time.Now().Add(stallPause)
			v.mu.Unlock()
		}
		return entry{}, fmt.Errorf("look up key: %w", err) // failures are not cached
	}
	e := entry{found: err == nil, started: started}
	if e.found {
		e.rec = rec
		e.rec.Scopes = slices.Clone(rec.Scopes)
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if e.found {
		delete(v.missing, k)
		put(v.found, k, e, maxFound)
	} else {
		delete(v.found, k)
		put(v.missing, k, e, maxMissing)
	}
	return e, nil
}

func (v *Verifier) stalled() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return time.Now().Before(v.stalledUntil)
}

// cached returns a record that is still fresh. Reading never extends its life.
func (v *Verifier) cached(k cacheKey) (entry, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	e, ok := v.found[k]
	if !ok {
		e, ok = v.missing[k]
	}
	return e, ok && time.Since(e.started) < v.cacheFor
}

// put adds an entry to a map holding at most limit. When full it drops any one
// entry: map iteration order is effectively random.
func put(m map[cacheKey]entry, k cacheKey, e entry, limit int) {
	if _, ok := m[k]; !ok && len(m) >= limit {
		for old := range m {
			delete(m, old)
			break
		}
	}
	m[k] = e
}
