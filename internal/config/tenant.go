package config

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// allowedAlgorithms are asymmetric only. A shared-secret algorithm such as HS256
// would let anyone who knows a public key sign tokens with it (T-03).
var allowedAlgorithms = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}

var defaultAlgorithms = []string{"RS256", "ES256"}

// scopePattern is the scope-token rule from RFC 6749, without quotes or spaces.
var scopePattern = regexp.MustCompile(`^[!#-\[\]-~]{1,128}$`)

func (p *problems) tenants(list []fileTenant) map[string]Tenant {
	out := make(map[string]Tenant, len(list))
	for _, ft := range list {
		name := "tenant " + ft.ID + ": "
		p.checkName(name+"id", ft.ID)
		if _, dup := out[ft.ID]; dup {
			p.add("%sid: used by more than one tenant", name)
		}
		out[ft.ID] = Tenant{ID: ft.ID, Issuer: p.issuer(name+"issuer.", ft.Issuer)}
	}
	return out
}

func (p *problems) issuer(name string, f *fileIssuer) *Issuer {
	if f == nil {
		return nil
	}
	p.checkHTTPS(name+"url", f.URL)
	p.checkHTTPS(name+"jwks_url", f.JWKSURL)
	if f.Audience == "" {
		p.add("%saudience: required", name)
	}
	algs := f.Algorithms
	if len(algs) == 0 {
		algs = defaultAlgorithms
	}
	for _, a := range algs {
		if !slices.Contains(allowedAlgorithms, a) {
			p.add("%salgorithms: %q is not allowed; use one of %s", name, a, strings.Join(allowedAlgorithms, ", "))
		}
	}
	return &Issuer{
		URL: f.URL, JWKSURL: f.JWKSURL, Audience: f.Audience,
		Algorithms: slices.Clone(algs), AllowPlainJWTType: f.AllowPlainJWTType,
	}
}

func (p *problems) checkHTTPS(field, raw string) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		p.add("%s: must be an absolute https URL without a user name or fragment", field)
	}
}

func (p *problems) checkScopes(field string, scopes []string) {
	seen := map[string]bool{}
	for _, s := range scopes {
		if !scopePattern.MatchString(s) || strings.Contains(s, ",") {
			p.add("%s: %q is not a valid scope", field, s)
		}
		if seen[s] {
			p.add("%s: %q is listed twice", field, s)
		}
		seen[s] = true
	}
}

// ValidScope reports whether s may be used as a scope name.
func ValidScope(s string) bool {
	var p problems
	p.checkScopes("scope", []string{s})
	return len(p) == 0
}

// ValidName reports whether s may be used as a tenant, route, or client ID.
func ValidName(s string) bool { return namePattern.MatchString(s) }
