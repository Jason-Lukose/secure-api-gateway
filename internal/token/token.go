// Package token checks OAuth 2.0 access tokens in JWT form (S-08).
package token

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
)

const (
	maxTokenBytes   = 8 << 10
	maxClientID     = 128
	clockDifference = 30 * time.Second
)

// Verifier checks tokens and caches each tenant's signing keys.
type Verifier struct {
	client *http.Client
	log    *slog.Logger

	mu     sync.Mutex
	caches map[string]*keyCache // by tenant ID, so tenants never share keys (T-37)
}

// NewVerifier returns a Verifier that fetches keys with client. The URLs come
// from tenants, so client must refuse private addresses and redirects.
func NewVerifier(client *http.Client, log *slog.Logger) *Verifier {
	return &Verifier{client: client, log: log, caches: make(map[string]*keyCache)}
}

// Close drops idle connections to key servers.
func (v *Verifier) Close() { v.client.CloseIdleConnections() }

// Verify checks raw against the rules of tenant. The tenant comes from the
// request's host. Nothing in the token can change which keys or rules apply.
func (v *Verifier) Verify(ctx context.Context, tenant config.Tenant, raw string) (identity.Client, error) {
	iss := tenant.Issuer
	if iss == nil {
		return identity.Client{}, invalid("tenant does not accept tokens")
	}
	if len(raw) > maxTokenBytes {
		return identity.Client{}, invalid("token is too long")
	}

	// A map, not a struct: Go fills struct fields from names in any letter case,
	// so a claim called "Scope" would replace the real "scope".
	c := jwt.MapClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods(iss.Algorithms), // checked before any key is looked up
		jwt.WithIssuer(iss.URL),
		jwt.WithAudience(iss.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(clockDifference),
		jwt.WithStrictDecoding(),
	)
	_, err := parser.ParseWithClaims(raw, c, func(t *jwt.Token) (any, error) {
		if err := checkHeader(t.Header, iss.AllowPlainJWTType); err != nil {
			return nil, err
		}
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, invalid("token has no key ID")
		}
		key, err := v.cache(tenant.ID, iss.JWKSURL).find(ctx, kid)
		if err != nil {
			return nil, err
		}
		if !fits(key, t.Method.Alg()) {
			return nil, invalid("algorithm does not match the key")
		}
		return key.key, nil
	})
	if errors.Is(err, identity.ErrUnavailable) {
		return identity.Client{}, err
	}
	if errors.Is(err, identity.ErrNotCached) {
		return identity.Client{}, identity.ErrNotCached
	}
	if err != nil {
		return identity.Client{}, fmt.Errorf("%w: %w", identity.ErrInvalid, err)
	}

	id, _ := c["client_id"].(string)
	if id == "" && iss.AllowPlainJWTType {
		id, _ = c["azp"].(string) // where providers that predate RFC 9068 put it
	}
	// The ID and scopes are sent to the backend in headers, so allow only
	// characters that are safe there.
	if !printable(id) {
		return identity.Client{}, invalid("missing or unusable client_id")
	}
	scope, _ := c["scope"].(string)
	scopes := strings.Fields(scope)
	if !slices.ContainsFunc(scopes, func(s string) bool { return !config.ValidScope(s) }) {
		return identity.Client{Tenant: tenant.ID, ID: id, Scopes: scopes, Method: identity.MethodToken}, nil
	}
	return identity.Client{}, invalid("unusable scope")
}

func invalid(reason string) error { return fmt.Errorf("%w: %s", identity.ErrInvalid, reason) }

// cache returns the tenant's key cache, starting a new one if its URL changed.
func (v *Verifier) cache(tenant, url string) *keyCache {
	v.mu.Lock()
	defer v.mu.Unlock()
	c := v.caches[tenant]
	if c == nil || c.url != url {
		c = &keyCache{tenant: tenant, url: url, client: v.client, log: v.log}
		v.caches[tenant] = c
	}
	return c
}

// checkHeader requires an access token, so that an ID token cannot stand in for
// one (RFC 9068). It never reads jku, x5u, or jwk: the token does not get to
// choose its key.
func checkHeader(h map[string]any, allowPlain bool) error {
	if _, ok := h["crit"]; ok {
		return invalid("token needs an extension we do not support")
	}
	typ, _ := h["typ"].(string)
	typ = strings.TrimPrefix(strings.ToLower(typ), "application/")
	if typ == "at+jwt" || (allowPlain && (typ == "jwt" || typ == "")) {
		return nil
	}
	return invalid("not an access token (typ)")
}

// fits reports whether alg may be used with key. The library checks the key's
// type; this adds the issuer's own restriction and the curve size.
func fits(k publicKey, alg string) bool {
	if k.alg != "" && k.alg != alg {
		return false
	}
	if ec, ok := k.key.(*ecdsa.PublicKey); ok {
		want := map[string]int{"ES256": 256, "ES384": 384, "ES512": 521}
		return want[alg] == ec.Curve.Params().BitSize
	}
	return true
}

func printable(s string) bool {
	return s != "" && len(s) <= maxClientID &&
		!strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' })
}
