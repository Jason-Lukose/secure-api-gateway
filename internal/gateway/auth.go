package gateway

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
	"github.com/Jason-Lukose/secure-api-gateway/internal/proxy"
	"github.com/Jason-Lukose/secure-api-gateway/internal/ratelimit"
)

// KeyChecker checks an API key. It also returns the key's public ID for the log.
type KeyChecker interface {
	Verify(ctx context.Context, tenant, presented string) (identity.Client, string, error)
}

// TokenChecker checks an access token against one tenant's rules.
type TokenChecker interface {
	Verify(ctx context.Context, tenant config.Tenant, raw string) (identity.Client, error)
}

// Limiter takes one request from a caller's allowance.
type Limiter interface {
	Allow(ctx context.Context, k ratelimit.Key, l config.RateLimit, down config.RedisDown, unsafeMethod bool) (ratelimit.Decision, error)
}

// failureLimit is how many bad credentials one address may send (T-08). Keys are
// far too long to guess; the point is to protect Postgres from the attempts.
var failureLimit = config.RateLimit{PerMinute: 60, Burst: 20}

// uncheckedLimit is how many requests one address may send to one tenant while
// their credentials cannot be checked, for example with its key server down.
var uncheckedLimit = config.RateLimit{PerMinute: 600, Burst: 100}

const maxBlocked = 10_000

type authenticator struct {
	keys    KeyChecker
	tokens  TokenChecker
	limiter Limiter

	mu      sync.Mutex
	blocked map[string]time.Time // address to when it may try again
}

func newAuthenticator(d Deps) *authenticator {
	return &authenticator{keys: d.Keys, tokens: d.Tokens, limiter: d.Limiter, blocked: make(map[string]time.Time)}
}

// authenticate finds out who is calling. When ok is false the response has
// already been written. Every kind of bad credential gets the same answer; only
// the log says why.
func (a *authenticator) authenticate(w http.ResponseWriter, r *http.Request, tenant config.Tenant) (c identity.Client, ok bool) {
	key, token, count := credentials(r.Header)
	if count > 1 {
		// Two credentials could make us and the backend disagree about the caller.
		apierr.Write(w, http.StatusBadRequest, apierr.CodeManyCredential, "Send exactly one credential.")
		return c, false
	}
	if key == "" && token == "" {
		challenge(w, r, "")
		apierr.Write(w, http.StatusUnauthorized, apierr.CodeNoCredential, "This route needs an API key or an access token.")
		return c, false
	}
	addr := address(r)
	ctx := r.Context()
	blocked := a.blockedFor(addr)
	if blocked > 0 {
		// Others may share this address, so credentials we already know still work.
		ctx = identity.WithCacheOnly(ctx)
	}

	var keyID string
	var err error
	method := identity.MethodToken
	if key != "" {
		method = identity.MethodAPIKey
		c, keyID, err = a.keys.Verify(ctx, tenant.ID, key)
	} else {
		c, err = a.tokens.Verify(ctx, tenant, token)
	}
	// Record the key ID on failures too: it shows which key someone is misusing.
	observe.SetClient(r.Context(), c.ID, string(method), keyID)
	switch {
	case err == nil && c.Tenant == tenant.ID && c.ID != "":
		return c, true
	case blocked > 0:
		observe.SetReason(r.Context(), "too many failed attempts")
		tooMany(w, blocked)
		return identity.Client{}, false
	case errors.Is(err, identity.ErrUnavailable):
		observe.SetReason(r.Context(), err.Error())
		k := ratelimit.Key{Tenant: tenant.ID, Route: "unchecked", Subject: addr}
		if d, limitErr := a.limiter.Allow(r.Context(), k, uncheckedLimit, config.RedisDownLocal, false); limitErr == nil && !d.Allowed {
			tooMany(w, d.RetryAfter)
		} else {
			unavailable(w)
		}
		return identity.Client{}, false
	case err == nil:
		err = errors.New("credential belongs to another tenant") // both checkers rule this out already
	}

	observe.SetReason(r.Context(), err.Error())
	d, limitErr := a.limiter.Allow(r.Context(), ratelimit.Key{Route: "failed-attempts", Subject: addr}, failureLimit, config.RedisDownLocal, false)
	if limitErr == nil && !d.Allowed {
		a.block(addr, d.RetryAfter)
	}
	challenge(w, r, "invalid_token")
	apierr.Write(w, http.StatusUnauthorized, apierr.CodeBadCredential, "The credential is not valid.")
	return identity.Client{}, false
}

// withinLimit applies the route's rate limit (S-14).
func (a *authenticator) withinLimit(w http.ResponseWriter, r *http.Request, route *config.Route, subject string) bool {
	readOnly := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
	d, err := a.limiter.Allow(r.Context(), ratelimit.Key{Tenant: route.Tenant, Route: route.ID, Subject: subject}, route.RateLimit, route.RedisDown, !readOnly)
	switch {
	case err != nil:
		observe.SetReason(r.Context(), err.Error())
		unavailable(w)
		return false
	case !d.Allowed:
		observe.SetReason(r.Context(), "rate limit")
		tooMany(w, d.RetryAfter)
		return false
	}
	return true
}

// credentials returns the API key from X-API-Key, or the token from
// Authorization: Bearer, and how many credentials were sent in total. Other
// spellings, such as X_API_Key, count too, because a backend might read them.
func credentials(h http.Header) (key, token string, count int) {
	for name, values := range h {
		if proxy.IsCredentialHeader(name) {
			count += len(values)
		}
	}
	key = h.Get("X-API-Key")
	if scheme, rest, found := strings.Cut(h.Get("Authorization"), " "); found && strings.EqualFold(scheme, "Bearer") {
		token = strings.TrimSpace(rest)
	}
	return key, token, count
}

func (a *authenticator) blockedFor(addr string) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return time.Until(a.blocked[addr])
}

func (a *authenticator) block(addr string, wait time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.blocked) >= maxBlocked {
		now := time.Now()
		for k, until := range a.blocked {
			if now.After(until) {
				delete(a.blocked, k)
			}
		}
		if len(a.blocked) >= maxBlocked {
			return // memory stays bounded; the shared counter still applies
		}
	}
	a.blocked[addr] = time.Now().Add(wait)
}

// address returns the caller's network address for limits. One IPv6 user usually
// controls a whole /64, so those count as one.
func address(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		if p, err := ip.Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip.String()
}

// challenge sets WWW-Authenticate, which a 401 must have (RFC 9110). The error
// attribute is only for callers that sent a token (RFC 6750).
func challenge(w http.ResponseWriter, r *http.Request, code string) {
	v := "Bearer"
	if code != "" && r.Header.Get("Authorization") != "" {
		v += ` error="` + code + `"`
	}
	w.Header().Set("WWW-Authenticate", v)
}

func tooMany(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", ratelimit.RetryAfterHeader(wait))
	apierr.Write(w, http.StatusTooManyRequests, apierr.CodeRateLimited, "Too many requests. Wait for the time in Retry-After.")
}

func unavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	apierr.Write(w, http.StatusServiceUnavailable, apierr.CodeUnavailable, "The gateway cannot check this request right now.")
}
