package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	// namePattern keeps ids and tenants unambiguous in logs and comparisons.
	namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	// hostPattern is dot-separated DNS labels, ASCII only. It is checked before
	// lower-casing, because some non-ASCII letters lower-case to ASCII ones.
	hostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
)

const (
	maxHostLength       = 253
	defaultMaxBodyBytes = 1 << 20
	// maxTimeout bounds how long one request can hold a connection that all tenants
	// share. Company admins choose the timeouts of their own routes (T-85).
	maxTimeout = 5 * time.Minute
)

// build applies defaults and checks every rule, recording problems in p.
func (p *problems) build(file fileConfig) *Snapshot {
	p.checkListen(file.Listen)
	snap := &Snapshot{Listen: file.Listen, Limits: p.limits(file.Limits), Tenants: p.tenants(file.Tenants)}

	if len(file.Routes) == 0 {
		p.add("routes: at least one route is required")
	}

	ids := map[RouteKey]bool{}
	hostTenant := map[string]string{} // a host identifies exactly one tenant
	matches := map[string]string{}    // host+path_prefix -> route name
	for i, fr := range file.Routes {
		name := routeName(fr.ID, i)
		route := p.route(name, fr)
		snap.Routes = append(snap.Routes, route)

		if ids[route.Key()] && route.ID != "" {
			p.add("%sid: used by more than one route of this tenant", name)
		}
		ids[route.Key()] = true

		if _, ok := snap.Tenants[route.Tenant]; !ok && route.Tenant != "" {
			if len(file.Tenants) > 0 {
				p.add("%stenant: %q is not in the tenants list", name, route.Tenant)
			}
			snap.Tenants[route.Tenant] = Tenant{ID: route.Tenant}
		}

		// Invalid hosts and paths come back empty and were already reported.
		if route.Host == "" {
			continue
		}
		if owner, ok := hostTenant[route.Host]; !ok {
			hostTenant[route.Host] = route.Tenant
		} else if owner != route.Tenant {
			p.add("%shost: %q already belongs to tenant %q, so tenant %q cannot use it", name, route.Host, owner, route.Tenant)
		}
		if route.PathPrefix == "" {
			continue
		}
		key := route.Host + route.PathPrefix
		if other, ok := matches[key]; ok {
			p.add("%shost and path_prefix: %q is already claimed by %s", name, key, strings.TrimSuffix(other, ": "))
		}
		matches[key] = name
	}
	return snap
}

func (p *problems) limits(l fileLimits) Limits {
	return Limits{
		ReadHeaderTimeout: p.duration("limits.read_header_timeout", l.ReadHeaderTimeout, 5*time.Second),
		IdleTimeout:       p.duration("limits.idle_timeout", l.IdleTimeout, 60*time.Second),
		BodyIdleTimeout:   p.duration("limits.body_idle_timeout", l.BodyIdleTimeout, 10*time.Second),
		MaxHeaderBytes:    int(p.number("limits.max_header_bytes", l.MaxHeaderBytes, 16384, strconv.IntSize)),
		MaxHeaderCount:    int(p.number("limits.max_header_count", l.MaxHeaderCount, 100, strconv.IntSize)),
		MaxConnections:    int(p.number("limits.max_connections", l.MaxConnections, 10000, 31)),
		MaxPerAddress:     int(p.number("limits.max_connections_per_address", l.MaxPerAddress, 256, 31)),
	}
}

// maxRateLimit keeps the rate limiter's arithmetic exact inside Redis.
const maxRateLimit = 100_000_000

func (p *problems) limit(field string, value *string, def int64) int {
	n := p.number(field, value, def, 31)
	if n > maxRateLimit {
		p.add("%s: must be at most %d", field, maxRateLimit)
	}
	return int(n)
}

// DefaultLimits returns the listener limits used when none are configured.
func DefaultLimits() Limits {
	var p problems
	return p.limits(fileLimits{})
}

// CheckListen rejects an address that other machines could reach.
func CheckListen(addr string) error {
	var p problems
	p.checkListen(addr)
	return errors.Join(p...)
}

// CheckAnyListen accepts any host:port. It is for a gateway behind Cloud Run,
// which adds TLS and is the only one that can reach the port.
func CheckAnyListen(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%q must be host:port, such as \":8080\"", addr)
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return fmt.Errorf("%q has an invalid port", addr)
	}
	return nil
}

func (p *problems) route(name string, fr fileRoute) Route {
	p.checkName(name+"id", fr.ID)
	p.checkName(name+"tenant", fr.Tenant)

	// Deny by default (S-11): only a policy we know, spelled exactly, passes.
	switch Policy(fr.Policy) {
	case PolicyPublic:
		if len(fr.Scopes) > 0 {
			p.add("%sscopes: a public route cannot require scopes", name)
		}
	case PolicyProtected:
		if len(fr.Scopes) == 0 {
			p.add("%sscopes: a protected route must list at least one scope", name)
		}
	case "":
		p.add("%spolicy: missing; every route must declare who may call it (deny by default, S-11). Use %q or %q", name, PolicyProtected, PolicyPublic)
	default:
		p.add("%spolicy: unknown policy %q (deny by default, S-11). Use %q or %q", name, fr.Policy, PolicyProtected, PolicyPublic)
	}

	p.checkScopes(name+"scopes", fr.Scopes)
	redisDown := RedisDown(fr.RedisDown)
	switch redisDown {
	case "":
		redisDown = RedisDownAuto
	case RedisDownAuto, RedisDownStrict, RedisDownLocal:
	default:
		p.add("%sredis_down: %q must be auto, strict, or local", name, fr.RedisDown)
	}

	t := fr.Timeouts
	timeouts := Timeouts{
		Connect:      p.duration(name+"timeouts.connect", t.Connect, 2*time.Second),
		FirstByte:    p.duration(name+"timeouts.first_byte", t.FirstByte, 10*time.Second),
		ResponseIdle: p.duration(name+"timeouts.response_idle", t.ResponseIdle, 30*time.Second),
		Total:        p.duration(name+"timeouts.total", t.Total, 60*time.Second),
	}
	for field, d := range map[string]time.Duration{
		"connect": timeouts.Connect, "first_byte": timeouts.FirstByte, "response_idle": timeouts.ResponseIdle, "total": timeouts.Total,
	} {
		if d > maxTimeout {
			p.add("%stimeouts.%s: must be at most %s", name, field, maxTimeout)
		}
	}
	if timeouts.Connect > timeouts.Total {
		p.add("%stimeouts.connect: %s is larger than timeouts.total %s", name, timeouts.Connect, timeouts.Total)
	}
	if timeouts.FirstByte > timeouts.Total {
		p.add("%stimeouts.first_byte: %s is larger than timeouts.total %s", name, timeouts.FirstByte, timeouts.Total)
	}

	return Route{
		ID:         fr.ID,
		Tenant:     fr.Tenant,
		Host:       p.host(name+"host", fr.Host),
		PathPrefix: p.pathPrefix(name+"path_prefix", fr.PathPrefix),
		Policy:     Policy(fr.Policy),
		Scopes:     fr.Scopes,
		RateLimit: RateLimit{
			PerMinute: p.limit(name+"rate_limit.per_minute", fr.RateLimit.PerMinute, 600),
			Burst:     p.limit(name+"rate_limit.burst", fr.RateLimit.Burst, 60),
		},
		RedisDown:    redisDown,
		Backend:      p.backend(name+"backend", fr.Backend),
		HealthPath:   p.healthPath(name+"health_path", fr.HealthPath),
		MaxBodyBytes: p.number(name+"max_body_bytes", fr.MaxBodyBytes, defaultMaxBodyBytes, 64),
		Timeouts:     timeouts,
	}
}

func (p *problems) checkName(field, value string) {
	switch {
	case value == "":
		p.add("%s: required", field)
	case !namePattern.MatchString(value):
		p.add("%s: %q may only contain a-z, 0-9, \"-\" and \"_\", and must start with a letter or digit", field, value)
	}
}

func validHost(host string) bool {
	return len(host) <= maxHostLength && hostPattern.MatchString(host)
}

// host returns the lower-cased host, or "" after recording why it is invalid.
func (p *problems) host(field, host string) string {
	switch {
	case host == "":
		p.add("%s: required", field)
	case strings.Contains(host, ":"):
		p.add("%s: %q must not include a port", field, host)
	case strings.Contains(host, "*"):
		p.add("%s: %q: wildcards are not supported", field, host)
	case !validHost(host):
		p.add("%s: %q is not a valid host name", field, host)
	default:
		return strings.ToLower(host)
	}
	return ""
}

// pathPrefix returns the prefix without a trailing slash (except "/"), or ""
// after recording why it is invalid. Anything that a backend might read
// differently from the router is rejected rather than cleaned up.
func (p *problems) pathPrefix(field, prefix string) string {
	reject := func(reason string) string {
		p.add("%s: %q %s", field, prefix, reason)
		return ""
	}
	switch reason := unclearPath(prefix); {
	case reason != "":
		return reject(reason)
	case Reserved(prefix):
		return reject("is reserved for the gateway")
	case prefix == "/":
		return prefix
	}
	return strings.TrimSuffix(prefix, "/")
}

// unclearPath says why programs could read path differently, or returns "".
func unclearPath(path string) string {
	switch {
	case !strings.HasPrefix(path, "/"):
		return `must start with "/"`
	case strings.ContainsFunc(path, func(r rune) bool { return r <= ' ' || r > '~' }):
		return "must contain only printable ASCII without spaces"
	case strings.ContainsAny(path, `%\?#`):
		return "must not contain percent-encoding, backslash, query or fragment"
	case strings.Contains(path, "//"):
		return `must not contain "//"`
	case strings.Contains(path, ".."), strings.Contains(path+"/", "/./"):
		return `must not contain ".." or a "." segment`
	}
	return ""
}

const maxHealthPath = 200

func (p *problems) healthPath(field, path string) string {
	if path == "" {
		return ""
	}
	reason := unclearPath(path)
	if len(path) > maxHealthPath {
		reason = fmt.Sprintf("must be at most %d characters", maxHealthPath)
	}
	if reason != "" {
		p.add("%s: %q %s", field, path, reason)
		return ""
	}
	return path
}

// backend parses the backend URL. Its messages never quote the value or the
// parser's error, because either could contain a password.
func (p *problems) backend(field, raw string) *url.URL {
	if raw == "" {
		p.add("%s: required", field)
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		p.add("%s: not a valid URL", field)
		return nil
	}
	reason := ""
	switch {
	case (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.Host == "":
		reason = "must be an absolute http or https URL"
	case u.User != nil:
		reason = "must not contain a user name or password"
	case u.RawQuery != "" || u.ForceQuery:
		reason = "must not contain a query"
	case strings.Contains(raw, "#"):
		reason = "must not contain a fragment"
	case u.Path != "" && u.Path != "/":
		reason = "must not contain a path; the request path is forwarded unchanged"
	case !validBackendAddress(u):
		reason = "has an invalid host or port"
	}
	if reason != "" {
		p.add("%s: %s", field, reason)
		return nil
	}
	return u
}

func validBackendAddress(u *url.URL) bool {
	host := u.Hostname()
	if _, err := netip.ParseAddr(host); err != nil && !validHost(host) {
		return false
	}
	if strings.HasSuffix(u.Host, ":") {
		return false
	}
	if u.Port() == "" {
		return true
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && port > 0
}

// checkListen allows loopback only, until callers can be authenticated.
func (p *problems) checkListen(listen string) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		p.add("listen: %q must be host:port, such as \"127.0.0.1:8080\"", listen)
		return
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		p.add("listen: %q has an invalid port", listen)
	}
	if host == "localhost" {
		return
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsLoopback() || addr.Is4In6() || addr.Zone() != "" {
		p.add("listen: %q is not a loopback address; use 127.0.0.1, ::1 or localhost", listen)
	}
}
