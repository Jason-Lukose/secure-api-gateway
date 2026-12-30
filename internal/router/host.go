package router

import (
	"net/netip"
	"strings"
)

// requestHost turns a Host header into the form used for lookup: lower case,
// no port, no brackets and no trailing dot. ok is false if it is malformed.
func requestHost(hostport string) (host string, ok bool) {
	if rest, found := strings.CutPrefix(hostport, "["); found { // [IPv6]:port
		literal, after, closed := strings.Cut(rest, "]")
		if !closed || !validPortSuffix(after) {
			return "", false
		}
		return ipv6(literal)
	}

	name, port := hostport, ""
	if i := strings.IndexByte(hostport, ':'); i >= 0 {
		name, port = hostport[:i], hostport[i:]
	}
	if !validPortSuffix(port) { // also rejects IPv6 without brackets
		return "", false
	}
	name = strings.TrimSuffix(name, ".")
	if name == "" || strings.HasSuffix(name, ".") {
		return "", false
	}
	// Check the characters before lower-casing: some non-ASCII letters, such as
	// the Kelvin sign, lower-case to ASCII ones.
	for _, c := range []byte(name) {
		if !isHostByte(c) {
			return "", false
		}
	}
	return strings.ToLower(name), true
}

// routeHost is requestHost for configured hosts, where an IPv6 address may also
// be written without brackets.
func routeHost(host string) (string, bool) {
	if h, ok := ipv6(host); ok {
		return h, true
	}
	return requestHost(host)
}

// ipv6 returns the standard spelling of an IPv6 address. Zones are rejected.
func ipv6(s string) (string, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is6() || addr.Zone() != "" {
		return "", false
	}
	return addr.String(), true
}

// validPortSuffix accepts "" or ":" followed by digits.
func validPortSuffix(s string) bool {
	if s == "" {
		return true
	}
	digits, found := strings.CutPrefix(s, ":")
	return found && strings.Trim(digits, "0123456789") == ""
}

func isHostByte(c byte) bool {
	return c == '-' || c == '.' || c == '_' ||
		('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}
