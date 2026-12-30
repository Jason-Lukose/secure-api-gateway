package webhook

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const maxURLBytes = 2048

// CheckURL reports whether raw may be an endpoint. It checks the form only:
// netguard decides which addresses may be reached, when connecting (S-20).
// allowHTTP also permits http and any port, for local use. The errors never hold
// the URL, so they are safe to return and to log.
func CheckURL(raw string, allowHTTP bool) error {
	if len(raw) > maxURLBytes {
		return errors.New("the URL is longer than 2048 characters")
	}
	for i := range len(raw) {
		if raw[i] <= ' ' || raw[i] > '~' {
			return errors.New("the URL may hold only printable ASCII, without spaces")
		}
	}
	// url.Parse forgets an empty fragment.
	if strings.Contains(raw, "#") {
		return errors.New("the URL must not have a fragment")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return errors.New("the URL is not valid")
	}
	if u.Scheme != "https" && (!allowHTTP || u.Scheme != "http") {
		return errors.New("the URL must use https")
	}
	if u.User != nil {
		return errors.New("the URL must not hold a user name or password")
	}
	if !validHost(u) {
		return errors.New("the URL needs a host name or a standard IP address")
	}
	switch port := u.Port(); {
	case port == "":
		if strings.HasSuffix(u.Host, ":") {
			return errors.New("the URL has an empty port")
		}
	case allowHTTP:
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return errors.New("the URL has an impossible port")
		}
	case port != "443" && port != "8443":
		return errors.New("the port must be 443 or 8443")
	}
	return nil
}

func validHost(u *url.URL) bool {
	host := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Is6() && ip.Zone() == ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Is4()
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	labels := strings.Split(strings.ToLower(host), ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return false
		}
	}
	// Some resolvers read 2130706433, 127.1, or 0x7f.0.0.1 as an address. No
	// real domain ends in a number.
	last := labels[len(labels)-1]
	return strings.Trim(last, "0123456789") != "" && !strings.HasPrefix(last, "0x")
}
