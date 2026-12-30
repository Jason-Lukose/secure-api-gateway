package proxy

import (
	"net/http"
	"strings"
)

// identityHeaders are headers that backends commonly trust to say who the
// caller is or what they asked for. Only the gateway may set them, so any copy
// from a caller is dropped (S-04). Every X-Forwarded-* and X-Gateway-* header is
// dropped too.
var identityHeaders = map[string]bool{
	"Forwarded":              true,
	"X-Real-Ip":              true,
	"X-Client-Ip":            true,
	"X-Cluster-Client-Ip":    true,
	"X-Original-Host":        true,
	"X-Original-Url":         true,
	"X-Rewrite-Url":          true,
	"X-Http-Method":          true,
	"Traceparent":            true,
	"Tracestate":             true,
	"Baggage":                true,
	"X-Request-Id":           true,
	"X-Remote-User":          true,
	"X-Authenticated-User":   true,
	"Remote-User":            true,
	"True-Client-Ip":         true,
	"Cf-Connecting-Ip":       true,
	"Fastly-Client-Ip":       true,
	"X-Http-Method-Override": true,
	"X-Method-Override":      true,
}

// stripIdentityHeaders removes caller-supplied identity headers. Some backends
// (CGI, WSGI) treat "_" and "-" as the same character, so X_Forwarded_For is
// removed as well.
func stripIdentityHeaders(h http.Header) {
	for name := range h {
		n := http.CanonicalHeaderKey(strings.ReplaceAll(name, "_", "-"))
		if identityHeaders[n] ||
			strings.HasPrefix(n, "X-Forwarded-") ||
			strings.HasPrefix(n, "X-Gateway-") {
			delete(h, name)
		}
	}
}
