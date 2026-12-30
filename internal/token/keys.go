package token

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/MicahParks/jwkset"

	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
)

const (
	refreshAfter = 5 * time.Minute  // fetch again in the background
	mustRefresh  = 6 * time.Minute  // wait for that fetch: a withdrawn key stops here
	retryPause   = time.Minute      // after a failed fetch, do not make callers wait again
	maxKeyAge    = time.Hour        // with the key server down, old keys last this long
	fetchPause   = 10 * time.Second // shortest time between fetches for one tenant
	maxKeys      = 50
	minRSABits   = 2048
	maxRSABits   = 8192 // larger keys make every check slow
)

// publicKey is one usable signing key.
type publicKey struct {
	key any
	alg string // empty when the issuer did not restrict it
}

// keyCache holds one tenant's signing keys (S-09).
//
// Anyone can send a token with a made-up key ID, so an unknown ID may cause a
// fetch only when fetchPause has passed since the last one, and callers that
// arrive during a fetch wait for that same fetch.
type keyCache struct {
	tenant string // for the log
	url    string
	client *http.Client
	log    *slog.Logger

	mu       sync.Mutex
	keys     map[string]publicKey
	loadedAt time.Time // start of the last successful fetch
	triedAt  time.Time // start of the last fetch
	lastErr  error     // result of the last fetch
	inflight chan struct{}
}

// find returns the key with the given ID.
func (c *keyCache) find(ctx context.Context, kid string) (publicKey, error) {
	c.mu.Lock()
	key, known, age := c.lookup(kid)
	if known && age < refreshAfter {
		c.mu.Unlock()
		return key, nil
	}
	if !known && identity.CacheOnly(ctx) {
		c.mu.Unlock()
		return publicKey{}, identity.ErrNotCached
	}
	failedLately := c.lastErr != nil && time.Since(c.triedAt) < retryPause
	wait := c.refresh()
	c.mu.Unlock()
	if known && (age < mustRefresh || failedLately || identity.CacheOnly(ctx)) {
		return key, nil // the refresh runs in the background
	}
	if wait != nil {
		select {
		case <-wait:
		case <-ctx.Done():
			return publicKey{}, fmt.Errorf("%w: %w", identity.ErrUnavailable, ctx.Err())
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if key, known, _ = c.lookup(kid); known {
		return key, nil
	}
	if c.lastErr != nil {
		// The key may exist, but we cannot find out.
		return publicKey{}, fmt.Errorf("%w: no signing keys from the issuer", identity.ErrUnavailable)
	}
	if wait == nil {
		// It may be a new key that we may not look for yet. Do not call it invalid.
		return publicKey{}, fmt.Errorf("%w: unknown key ID, and keys were fetched moments ago", identity.ErrUnavailable)
	}
	return publicKey{}, fmt.Errorf("%w: unknown key ID", identity.ErrInvalid)
}

func (c *keyCache) lookup(kid string) (publicKey, bool, time.Duration) {
	age := time.Since(c.loadedAt)
	if c.loadedAt.IsZero() || age >= maxKeyAge {
		return publicKey{}, false, age
	}
	key, ok := c.keys[kid]
	return key, ok, age
}

// refresh starts a fetch unless one is running or was started too recently. It
// returns a channel that closes when the running fetch ends, or nil.
func (c *keyCache) refresh() <-chan struct{} {
	if c.inflight != nil {
		return c.inflight
	}
	if !c.triedAt.IsZero() && time.Since(c.triedAt) < fetchPause {
		return nil
	}
	done := make(chan struct{})
	c.inflight = done
	started := time.Now()
	c.triedAt = started
	go func() {
		// Not tied to one caller's context: others may be waiting for the result.
		// The client's own timeout ends it.
		keys, err := c.fetch(context.Background())
		c.mu.Lock()
		defer c.mu.Unlock()
		if err == nil {
			c.keys, c.loadedAt = keys, started
		} else {
			// Once per fetch, so junk tokens cannot flood the log.
			c.log.Warn("cannot fetch signing keys", "tenant", c.tenant, "error", err.Error())
		}
		c.lastErr = err
		c.inflight = nil
		close(done)
	}()
	return done
}

func (c *keyCache) fetch(ctx context.Context) (map[string]publicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	res, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch signing keys: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch signing keys: status %d", res.StatusCode)
	}
	body, err := io.ReadAll(res.Body) // the client caps the size
	if err != nil {
		return nil, fmt.Errorf("read signing keys: %w", err)
	}
	return parseKeys(body)
}

// jwk lists the only fields we read. In particular x5u is left out: the library
// can follow that URL, which would let a key list choose an address for us to
// visit. Private and shared-secret fields are left out too.
type jwk struct {
	KTY string `json:"kty"`
	KID string `json:"kid"`
	Use string `json:"use"`
	ALG string `json:"alg"`
	CRV string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func parseKeys(body []byte) (map[string]publicKey, error) {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, errors.New("signing keys are not valid JSON")
	}
	if len(set.Keys) > maxKeys {
		return nil, fmt.Errorf("key server lists more than %d keys", maxKeys)
	}
	keys := make(map[string]publicKey)
	for _, j := range set.Keys {
		// Skip keys we cannot use, such as encryption keys or new types, so that
		// adding one does not break the others.
		if j.KID == "" || (j.Use != "" && j.Use != "sig") {
			continue
		}
		parsed, err := jwkset.NewJWKFromMarshal(jwkset.JWKMarshal{
			KTY: jwkset.KTY(j.KTY), CRV: jwkset.CRV(j.CRV), X: j.X, Y: j.Y, N: j.N, E: j.E,
		}, jwkset.JWKMarshalOptions{}, jwkset.JWKValidateOptions{})
		if err != nil || !acceptable(parsed.Key()) {
			continue
		}
		if _, dup := keys[j.KID]; dup {
			return nil, errors.New("key server lists the same key ID twice")
		}
		keys[j.KID] = publicKey{key: parsed.Key(), alg: j.ALG}
	}
	if len(keys) == 0 {
		return nil, errors.New("key server lists no usable keys")
	}
	return keys, nil
}

func acceptable(key any) bool {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen() >= minRSABits && k.N.BitLen() <= maxRSABits && k.E >= 3
	case *ecdsa.PublicKey, ed25519.PublicKey:
		return true
	}
	return false
}
