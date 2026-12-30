package server

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// BehindCloudRun replaces each request's RemoteAddr with the caller's address,
// which Cloud Run appends to X-Forwarded-For. Everything that asks who is calling
// reads RemoteAddr: the log, limits by address, and the header sent to backends.
// Use it only where nothing but Cloud Run can reach the port (T-49).
func BehindCloudRun(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ip, ok := lastForwarded(r.Header.Values("X-Forwarded-For")); ok {
			r.RemoteAddr = net.JoinHostPort(ip.String(), "0")
		}
		next.ServeHTTP(w, r)
	})
}

// lastForwarded returns the last entry of the list that all lines form together.
// The caller can write everything before it, so no other entry is ever used, not
// even when the last one is unreadable.
func lastForwarded(lines []string) (netip.Addr, bool) {
	if len(lines) == 0 {
		return netip.Addr{}, false
	}
	last := lines[len(lines)-1]
	ip, err := netip.ParseAddr(strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:]))
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// CallerGroup names who shares a limit by address. One IPv6 user usually controls
// a whole /64, so those count as one.
func CallerGroup(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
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
