package proxy

import (
	"net/http"
	"strings"

	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
)

// Backends commonly trust these headers to say who the caller is or what they
// asked for. Only the gateway may set them, so copies from callers are dropped
// (S-04). This is a deny list: a backend that trusts another header needs it
// added here. Names are compared in the form that plainName returns.
var (
	identityHeaders = map[string]bool{
		"forwarded": true, "via": true, "proxy": true, // "Proxy" becomes HTTP_PROXY in CGI programs
		"traceparent": true, "tracestate": true, "baggage": true,
		"client-ip": true, "true-client-ip": true, "cf-connecting-ip": true, "fastly-client-ip": true,
		"x-real-ip": true, "x-client-ip": true, "x-cluster-client-ip": true,
		"x-request-id": true, "x-rewrite-url": true,
		"remote-user": true, "x-remote-user": true, "x-authenticated-user": true,
		"x-http-method": true, "x-http-method-override": true, "x-method-override": true,
	}
	identityPrefixes = []string{"x-forwarded", "x-original-", "x-auth-request-", "x-envoy-", "x-gateway-"}
)

// hopHeader marks every request that the gateway sends to a backend.
const hopHeader = "X-Gateway-Hop"

// Looped reports whether r already passed through a gateway. A company can point a
// route at the gateway's own address, and then one request would call it again and
// again until no connection is left for anyone (T-85). A caller who fakes the
// header only gets their own request refused.
func Looped(r *http.Request) bool { return len(r.Header.Values(hopHeader)) > 0 }

// IsCredentialHeader reports whether name, in any spelling, is where a caller
// puts an API key or a token.
func IsCredentialHeader(name string) bool {
	n := plainName(name)
	return n == "authorization" || n == "x-api-key"
}

// dropAPIKeys removes API keys on every route. Some partners send their key with
// each call, public or not. Authorization stays on public routes, because the
// backend may do its own sign-in there.
func dropAPIKeys(h http.Header) {
	for name := range h {
		if plainName(name) == "x-api-key" {
			delete(h, name)
		}
	}
}

// setClient replaces the caller's credential with who the gateway found them to
// be, so a backend cannot reuse the credential elsewhere (S-04).
func setClient(h http.Header, c identity.Client) {
	for name := range h {
		if IsCredentialHeader(name) {
			delete(h, name)
		}
	}
	h.Set("X-Gateway-Auth-Method", string(c.Method))
	h.Set("X-Gateway-Tenant", c.Tenant)
	h.Set("X-Gateway-Client", c.ID)
	h.Set("X-Gateway-Scopes", strings.Join(c.Scopes, " "))
}

func stripIdentityHeaders(h http.Header) {
	for name := range h {
		if isIdentityHeader(plainName(name)) {
			delete(h, name)
		}
	}
}

func isIdentityHeader(name string) bool {
	if identityHeaders[name] {
		return true
	}
	for _, p := range identityPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// plainName lower-cases a header name and turns every symbol into "-". CGI and
// WSGI programs do something similar, so X_Forwarded.For could otherwise pass for
// X-Forwarded-For.
func plainName(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		}
		return '-'
	}, name)
}
