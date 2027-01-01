// Package netguard stops tenant-supplied URLs from reaching our own network
// (server-side request forgery, S-20).
//
// The check runs on the IP address that is about to be connected to, after DNS
// resolution. There is no second lookup between the check and the connection, so
// DNS rebinding cannot swap the address.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ErrBlocked means a connection was refused because of its destination. The
// message holds no address or URL, so it is safe to log.
var ErrBlocked = errors.New("netguard: destination address is not allowed")

// The lists below follow the IANA IPv4 and IPv6 special-purpose address
// registries, checked on 2026-12-29:
// https://www.iana.org/assignments/iana-ipv4-special-registry/
// https://www.iana.org/assignments/iana-ipv6-special-registry/

// blockedIPv4 is every IPv4 range that is not ordinary public unicast.
var blockedIPv4 = prefixes(
	"0.0.0.0/8",       // "this network"
	"10.0.0.0/8",      // private
	"100.64.0.0/10",   // carrier-grade NAT
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local, including cloud metadata 169.254.169.254
	"172.16.0.0/12",   // private
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation
	"192.88.99.0/24",  // deprecated 6to4 relay
	"192.168.0.0/16",  // private
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved, including broadcast 255.255.255.255
)

// For IPv6 the rule is the other way round: only the global unicast block is
// allowed. That alone refuses ::, ::1, fc00::/7, fe80::/10, fec0::/10, ff00::/8,
// 100::/64, 5f00::/16, and the forms that carry an IPv4 address inside them
// (IPv4-compatible ::/96 and NAT64 64:ff9b::/96 and 64:ff9b:1::/48).
var globalIPv6 = netip.MustParsePrefix("2000::/3")

// blockedIPv6 is the special-purpose ranges inside globalIPv6.
var blockedIPv6 = prefixes(
	"2001::/23",     // IETF protocol assignments, including Teredo and benchmarking
	"2001:db8::/32", // documentation
	"2002::/16",     // 6to4, which carries an IPv4 address inside it
	"3fff::/20",     // documentation
)

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Guard decides which addresses may be connected to.
type Guard struct {
	allow []Allowed
}

// Allowed exempts addresses from the block lists. Naming the port keeps a tenant
// away from our own database on a machine that also runs backends (T-76).
type Allowed struct {
	Prefix netip.Prefix
	Port   uint16 // 0 means every port
}

// String returns the form that ParseAllowList reads.
func (a Allowed) String() string {
	switch {
	case a.Port == 0:
		return a.Prefix.String()
	case a.Prefix.Addr().Is6():
		return fmt.Sprintf("[%s]/%d:%d", a.Prefix.Addr(), a.Prefix.Bits(), a.Port)
	}
	return fmt.Sprintf("%s:%d", a.Prefix, a.Port)
}

// MarshalText makes logs show the readable form.
func (a Allowed) MarshalText() ([]byte, error) { return []byte(a.String()), nil }

// New returns a Guard. allow is set by the operator, never by a tenant.
func New(allow []Allowed) *Guard {
	return &Guard{allow: slices.Clone(allow)}
}

// ParseAllowList reads comma-separated entries: a CIDR, or a CIDR and a port,
// such as "127.0.0.1/32", "10.8.0.2/32:9444", "::1/128", or "[::1]/128:9444".
// An empty string allows nothing.
func ParseAllowList(s string) ([]Allowed, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []Allowed
	for _, item := range strings.Split(s, ",") {
		p, port, err := parseAllowed(strings.TrimSpace(item))
		if err != nil {
			return nil, fmt.Errorf("netguard: allow list: %w", err)
		}
		switch {
		case p.Bits() == 0:
			return nil, fmt.Errorf("netguard: allow list: %s would allow every address", p)
		case p != p.Masked():
			return nil, fmt.Errorf("netguard: allow list: %s has host bits set; did you mean %s?", p, p.Masked())
		case p.Addr().Is4In6():
			return nil, fmt.Errorf("netguard: allow list: %s must be written as IPv4", p)
		}
		out = append(out, Allowed{Prefix: p, Port: port})
	}
	return out, nil
}

func parseAllowed(item string) (netip.Prefix, uint16, error) {
	addr, rest, _ := strings.Cut(item, "/")
	bits, portText, hasPort := strings.Cut(rest, ":")
	if inner, ok := strings.CutPrefix(addr, "["); ok {
		if inner, ok = strings.CutSuffix(inner, "]"); !ok || !strings.Contains(inner, ":") {
			return netip.Prefix{}, 0, fmt.Errorf("%q: brackets are for a whole IPv6 address", item)
		}
		addr = inner
	}
	p, err := netip.ParsePrefix(addr + "/" + bits)
	if err != nil || !hasPort {
		return p, 0, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return p, 0, fmt.Errorf("%q: the port must be from 1 to 65535", item)
	}
	return p, uint16(port), nil
}

// permitted reports whether a connection to addr and port may be made.
func (g *Guard) permitted(addr netip.Addr, port uint16) bool {
	// ::ffff:a.b.c.d connects to the IPv4 address a.b.c.d, so judge it as that.
	addr = addr.Unmap()
	// Contains is false for a zoned address (fe80::1%en0) and for the zero
	// value, so both fail the globalIPv6 test below and are refused.
	contains := func(p netip.Prefix) bool { return p.Contains(addr) }
	if slices.ContainsFunc(g.allow, func(a Allowed) bool { return contains(a.Prefix) && (a.Port == 0 || a.Port == port) }) {
		return true
	}
	if addr.Is4() {
		return !slices.ContainsFunc(blockedIPv4, contains)
	}
	return globalIPv6.Contains(addr) && !slices.ContainsFunc(blockedIPv6, contains)
}

// control runs after the socket is created and before it connects. address is
// the resolved IP and port.
func (g *Guard) control(_ context.Context, network, address string, _ syscall.RawConn) error {
	if network != "tcp4" && network != "tcp6" {
		return ErrBlocked
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !g.permitted(ap.Addr(), ap.Port()) {
		return ErrBlocked
	}
	return nil
}

// Dialer returns a dialer that only connects to permitted addresses over TCP.
func (g *Guard) Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, ControlContext: g.control}
}
