package apikey

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
)

const cacheFor = 10 * time.Second

// fakeDB stands in for Postgres.
type fakeDB struct {
	mu    sync.Mutex
	recs  map[cacheKey]identity.KeyRecord
	err   error         // returned by every lookup while set
	delay time.Duration // how long a lookup takes, after it has read the record
	calls int
}

func (db *fakeDB) lookup(ctx context.Context, tenant, id string) (identity.KeyRecord, error) {
	db.mu.Lock()
	db.calls++
	rec, ok := db.recs[cacheKey{tenant, id}]
	err, delay := db.err, db.delay
	db.mu.Unlock()

	select {
	case <-time.After(delay):
	case <-ctx.Done():
		return identity.KeyRecord{}, ctx.Err()
	}
	switch {
	case err != nil:
		return identity.KeyRecord{}, err
	case !ok:
		return identity.KeyRecord{}, identity.ErrNotFound
	}
	return rec, nil
}

func (db *fakeDB) change(f func()) {
	db.mu.Lock()
	defer db.mu.Unlock()
	f()
}

func (db *fakeDB) count() int {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.calls
}

// add stores a new key for tenant and returns it.
func (db *fakeDB) add(t *testing.T, tenant string, edit ...func(*identity.KeyRecord)) New {
	t.Helper()
	k := mustGenerate(t)
	rec := identity.KeyRecord{ID: k.ID, Tenant: tenant, ClientID: "partner", Hash: k.Hash, Scopes: []string{"read"}}
	for _, f := range edit {
		f(&rec)
	}
	db.change(func() { db.recs[cacheKey{tenant, k.ID}] = rec })
	return k
}

func (db *fakeDB) revoke(tenant string, k New) {
	db.change(func() {
		rec := db.recs[cacheKey{tenant, k.ID}]
		rec.RevokedAt = time.Now()
		db.recs[cacheKey{tenant, k.ID}] = rec
	})
}

func setup() (*fakeDB, *Verifier) {
	db := &fakeDB{recs: map[cacheKey]identity.KeyRecord{}}
	return db, NewVerifier(db.lookup, cacheFor)
}

func verify(v *Verifier, tenant, key string) error {
	_, _, err := v.Verify(context.Background(), tenant, key)
	return err
}

func wantErr(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got error %v, want %v", got, want)
	}
}

func TestS10_ValidKey(t *testing.T) {
	db, v := setup()
	k := db.add(t, "acme")
	c, id, err := v.Verify(context.Background(), "acme", k.Plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if id != k.ID || c.Tenant != "acme" || c.ID != "partner" || c.Method != identity.MethodAPIKey || !c.HasScopes([]string{"read"}) {
		t.Fatalf("got client %+v, id %q", c, id)
	}
}

func TestS10_FailuresLookTheSame(t *testing.T) {
	db, v := setup()
	good := db.add(t, "acme")
	other := mustGenerate(t)
	_, otherSecret, _ := parse(other.Plaintext)
	expired := db.add(t, "acme", func(r *identity.KeyRecord) { r.ExpiresAt = time.Now().Add(-time.Second) })
	revoked := db.add(t, "acme", func(r *identity.KeyRecord) { r.RevokedAt = time.Now() })
	// A broken lookup that returns another tenant's record (T-40).
	leaked := db.add(t, "acme", func(r *identity.KeyRecord) { r.Tenant = "globex" })

	for name, c := range map[string]struct{ tenant, key, reason string }{
		"malformed":           {"acme", good.Plaintext + "x", "malformed key"},
		"unknown ID":          {"acme", other.Plaintext, "unknown key"},
		"wrong secret":        {"acme", "gwk_" + good.ID + "_" + otherSecret, "wrong secret"},
		"other tenant's host": {"globex", good.Plaintext, "unknown key"},
		"other tenant's row":  {"acme", leaked.Plaintext, "another tenant"},
		"expired":             {"acme", expired.Plaintext, "expired"},
		"revoked":             {"acme", revoked.Plaintext, "revoked"},
	} {
		client, _, err := v.Verify(context.Background(), c.tenant, c.key)
		if !errors.Is(err, identity.ErrInvalid) || errors.Is(err, identity.ErrUnavailable) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
			continue
		}
		if client.ID != "" || client.Tenant != "" {
			t.Errorf("%s: returned a client", name)
		}
		if !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s: reason %q does not mention %q", name, err, c.reason)
		}
		if parts := strings.Split(c.key, "_"); strings.Contains(err.Error(), parts[2][:8]) {
			t.Errorf("%s: error text contains the secret", name)
		}
	}
}

func TestS10_JunkNeverReachesTheDatabase(t *testing.T) {
	db, v := setup()
	for _, s := range []string{"", "gwk_", "' OR 1=1 --", strings.Repeat("a", 1<<20)} {
		_, id, err := v.Verify(context.Background(), "acme", s)
		wantErr(t, err, identity.ErrInvalid)
		if id != "" {
			t.Fatal("returned an ID for junk")
		}
	}
	if db.count() != 0 {
		t.Fatalf("%d lookups for junk", db.count())
	}
}

func TestS10_RevokedKeyStopsWithinCacheLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db, v := setup()
		k := db.add(t, "acme")
		wantErr(t, verify(v, "acme", k.Plaintext), nil)
		db.revoke("acme", k)

		// Use it every second. Use must not extend the cached entry.
		for range 9 {
			time.Sleep(time.Second)
			wantErr(t, verify(v, "acme", k.Plaintext), nil)
		}
		time.Sleep(time.Second)
		wantErr(t, verify(v, "acme", k.Plaintext), identity.ErrInvalid)
		if db.count() != 2 {
			t.Fatalf("got %d lookups, want 2", db.count())
		}
	})
}

// The key is revoked while a slow lookup is still running, so the lookup returns
// the old record. Its age must count from the start of the lookup.
func TestS10_CacheAgeCountsFromLookupStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db, v := setup()
		k := db.add(t, "acme")
		db.delay = 1500 * time.Millisecond
		start := time.Now()
		done := make(chan error)
		go func() { done <- verify(v, "acme", k.Plaintext) }()
		synctest.Wait()
		db.revoke("acme", k)
		wantErr(t, <-done, nil)

		time.Sleep(time.Until(start.Add(cacheFor)))
		wantErr(t, verify(v, "acme", k.Plaintext), identity.ErrInvalid)
	})
}

func TestS10_ExpiryWhileCached(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db, v := setup()
		k := db.add(t, "acme", func(r *identity.KeyRecord) { r.ExpiresAt = time.Now().Add(3 * time.Second) })
		wantErr(t, verify(v, "acme", k.Plaintext), nil)
		time.Sleep(3 * time.Second)
		wantErr(t, verify(v, "acme", k.Plaintext), identity.ErrInvalid)
		if db.count() != 1 {
			t.Fatalf("got %d lookups, want the cached record to be used", db.count())
		}
	})
}

func TestS10_DatabaseOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db, v := setup()
		cached, uncached := db.add(t, "acme"), db.add(t, "acme")
		wantErr(t, verify(v, "acme", cached.Plaintext), nil)

		down := errors.New("connection refused")
		db.change(func() { db.err = down })
		wantErr(t, verify(v, "acme", cached.Plaintext), nil)
		err := verify(v, "acme", uncached.Plaintext)
		wantErr(t, err, identity.ErrUnavailable)
		wantErr(t, err, down)
		if errors.Is(err, identity.ErrInvalid) {
			t.Fatal("outage reported as a bad key")
		}

		time.Sleep(cacheFor)
		wantErr(t, verify(v, "acme", cached.Plaintext), identity.ErrUnavailable)

		// Failures are not cached: recovery is immediate.
		db.change(func() { db.err = nil })
		wantErr(t, verify(v, "acme", uncached.Plaintext), nil)
	})
}

func TestS10_HungDatabaseTimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db, v := setup()
		k := db.add(t, "acme")
		db.delay = time.Hour
		start := time.Now()
		wantErr(t, verify(v, "acme", k.Plaintext), identity.ErrUnavailable)
		if d := time.Since(start); d != lookupTimeout {
			t.Fatalf("waited %v", d)
		}
	})
}

func TestS10_ConcurrentMissesShareOneLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db, v := setup()
		k := db.add(t, "acme")
		db.delay = time.Second

		ctx, cancel := context.WithCancel(context.Background())
		first := make(chan error)
		go func() {
			_, _, err := v.Verify(ctx, "acme", k.Plaintext)
			first <- err
		}()
		synctest.Wait() // the first caller now owns the lookup

		others := make(chan error, 50)
		for range cap(others) {
			go func() { others <- verify(v, "acme", k.Plaintext) }()
		}
		synctest.Wait()
		cancel()
		err := <-first
		wantErr(t, err, identity.ErrUnavailable)
		wantErr(t, err, context.Canceled)
		for range cap(others) {
			wantErr(t, <-others, nil)
		}
		if db.count() != 1 {
			t.Fatalf("got %d lookups, want 1", db.count())
		}
	})
}

// Exercises the locking under the race detector, with a tiny cache lifetime so
// that reads and writes overlap.
func TestS10_ParallelUse(t *testing.T) {
	db, _ := setup()
	keys := []New{db.add(t, "acme"), db.add(t, "acme"), mustGenerate(t)}
	v := NewVerifier(db.lookup, time.Microsecond)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			for j := range 100 {
				n := (i + j) % len(keys)
				c, _, err := v.Verify(context.Background(), "acme", keys[n].Plaintext)
				if (err == nil) != (n < 2) {
					t.Errorf("key %d: %v", n, err)
				}
				if err == nil {
					c.Scopes[0] = "changed"
				}
			}
		})
	}
	wg.Wait()
}

func TestS10_CacheIsBounded(t *testing.T) {
	db, v := setup()
	v.cacheFor = time.Hour
	k := db.add(t, "acme")
	wantErr(t, verify(v, "acme", k.Plaintext), nil)

	for range maxMissing + 2000 {
		wantErr(t, verify(v, "acme", mustGenerate(t).Plaintext), identity.ErrInvalid)
	}
	if len(v.missing) != maxMissing || len(v.found) != 1 {
		t.Fatalf("cache holds %d missing and %d found", len(v.missing), len(v.found))
	}
	before := db.count()
	wantErr(t, verify(v, "acme", k.Plaintext), nil)
	if db.count() != before {
		t.Fatal("the flood pushed the real key out of the cache")
	}
}

func TestS10_FoundCacheIsBounded(t *testing.T) {
	m := map[cacheKey]entry{}
	for _, id := range []string{"a", "b", "c", "c"} {
		put(m, cacheKey{"acme", id}, entry{}, 2)
	}
	if _, ok := m[cacheKey{"acme", "c"}]; !ok || len(m) != 2 {
		t.Fatalf("got %v", m)
	}
}

func TestS10_UnknownKeyIsCachedBriefly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db, v := setup()
		k := mustGenerate(t)
		wantErr(t, verify(v, "acme", k.Plaintext), identity.ErrInvalid)
		wantErr(t, verify(v, "acme", k.Plaintext), identity.ErrInvalid)
		if db.count() != 1 {
			t.Fatalf("got %d lookups, want 1", db.count())
		}
		db.change(func() {
			db.recs[cacheKey{"acme", k.ID}] = identity.KeyRecord{ID: k.ID, Tenant: "acme", Hash: k.Hash}
		})
		time.Sleep(cacheFor)
		wantErr(t, verify(v, "acme", k.Plaintext), nil)
	})
}

func TestS10_ReturnedScopesAreACopy(t *testing.T) {
	db, v := setup()
	scopes := []string{"read"}
	k := db.add(t, "acme", func(r *identity.KeyRecord) { r.Scopes = scopes })
	for range 2 { // once from the lookup, once from the cache
		c, _, err := v.Verify(context.Background(), "acme", k.Plaintext)
		if err != nil || c.Scopes[0] != "read" {
			t.Fatalf("got %v, %v", c.Scopes, err)
		}
		c.Scopes[0] = "admin"
		scopes[0] = "read"
	}
	scopes[0] = "admin" // the lookup's own slice must not be the cached one
	c, _, _ := v.Verify(context.Background(), "acme", k.Plaintext)
	if c.Scopes[0] != "read" {
		t.Fatal("cache shares the lookup's slice")
	}
}

// While Postgres hangs, only the first caller waits for it.
func TestS16_StalledLookupDoesNotHoldEveryCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stalled := true
		v := NewVerifier(func(ctx context.Context, _, _ string) (identity.KeyRecord, error) {
			if stalled {
				<-ctx.Done()
				return identity.KeyRecord{}, ctx.Err()
			}
			return identity.KeyRecord{}, identity.ErrNotFound
		}, time.Second)
		try := func() (time.Duration, error) {
			k := mustGenerate(t)
			start := time.Now()
			_, _, err := v.Verify(t.Context(), "acme", k.Plaintext)
			return time.Since(start), err
		}
		if took, err := try(); took != lookupTimeout || !errors.Is(err, identity.ErrUnavailable) {
			t.Fatalf("first: %v after %v", err, took)
		}
		for range 100 {
			if took, err := try(); took != 0 || !errors.Is(err, identity.ErrUnavailable) {
				t.Fatalf("later: %v after %v", err, took)
			}
		}
		stalled = false
		time.Sleep(stallPause)
		if _, err := try(); !errors.Is(err, identity.ErrInvalid) {
			t.Errorf("after recovery: %v", err)
		}
	})
}
