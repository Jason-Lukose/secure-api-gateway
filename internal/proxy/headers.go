package proxy

import (
	"net/http"
	"strings"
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
