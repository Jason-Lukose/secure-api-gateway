package config

import (
	"slices"
	"strings"
	"testing"
)

const protectedFile = `
listen: 127.0.0.1:0
tenants:
  - id: acme
    issuer:
      url: https://issuer.acme.test/
      jwks_url: https://issuer.acme.test/keys
      audience: orders-api
routes:
  - id: orders
    tenant: acme
    host: api.acme.test
    path_prefix: /orders
    policy: protected
    scopes: [orders:read]
    rate_limit: {per_minute: 120, burst: 5}
    redis_down: strict
    backend: https://backend.acme.test
`

func TestConfig_ProtectedRoute(t *testing.T) {
	snap, err := Parse([]byte(protectedFile))
	if err != nil {
		t.Fatal(err)
	}
	r, iss := snap.Routes[0], snap.Tenants["acme"].Issuer
	if r.Policy != PolicyProtected || !slices.Equal(r.Scopes, []string{"orders:read"}) ||
		r.RateLimit != (RateLimit{PerMinute: 120, Burst: 5}) || r.RedisDown != RedisDownStrict {
		t.Errorf("route = %+v", r)
	}
	if iss == nil || iss.Audience != "orders-api" || !slices.Equal(iss.Algorithms, defaultAlgorithms) || iss.AllowPlainJWTType {
		t.Errorf("issuer = %+v", iss)
	}
}

func TestS11_ProtectedRouteRules(t *testing.T) {
	tests := []struct{ name, old, new, want string }{
		{"no scopes", "    scopes: [orders:read]\n", "", "at least one scope"},
		{"public with scopes", "policy: protected", "policy: public", "public route cannot require scopes"},
		{"bad scope", "[orders:read]", `["a b"]`, "not a valid scope"},
		{"repeated scope", "[orders:read]", "[a, a]", "listed twice"},
		{"shared-secret algorithm", "audience: orders-api", "audience: x\n      algorithms: [HS256]", "not allowed"},
		{"none algorithm", "audience: orders-api", "audience: x\n      algorithms: [none]", "not allowed"},
		{"no audience", "      audience: orders-api\n", "", "audience: required"},
		{"plain http key server", "https://issuer.acme.test/keys", "http://issuer.acme.test/keys", "https"},
		{"unlisted tenant", "tenant: acme", "tenant: other", "not in the tenants list"},
		{"redis_down", "redis_down: strict", "redis_down: open", "must be auto, strict, or local"},
		{"zero limit", "per_minute: 120", "per_minute: 0", "per_minute"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(protectedFile, tc.old) {
				t.Fatal("test edits nothing")
			}
			_, err := Parse([]byte(strings.Replace(protectedFile, tc.old, tc.new, 1)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}
