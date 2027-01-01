package netguard

import (
	"net/netip"
	"testing"
)

func TestS20_BlockedRanges(t *testing.T) {
	// The addresses are written out by hand so that they do not depend on the
	// lists under test. before and after are the neighbours just outside the
	// range; "" means there is none, or it is blocked for another reason.
	const ones = ":ffff:ffff:ffff:ffff:ffff:ffff"
	tests := []struct{ name, first, last, before, after string }{
		{"this network", "0.0.0.0", "0.255.255.255", "", "1.0.0.0"},
		{"private 10", "10.0.0.0", "10.255.255.255", "9.255.255.255", "11.0.0.0"},
		{"carrier NAT", "100.64.0.0", "100.127.255.255", "100.63.255.255", "100.128.0.0"},
		{"loopback", "127.0.0.0", "127.255.255.255", "126.255.255.255", "128.0.0.0"},
		{"link-local", "169.254.0.0", "169.254.255.255", "169.253.255.255", "169.255.0.0"},
		{"private 172", "172.16.0.0", "172.31.255.255", "172.15.255.255", "172.32.0.0"},
		{"IETF protocol", "192.0.0.0", "192.0.0.255", "191.255.255.255", "192.0.1.0"},
		{"documentation 1", "192.0.2.0", "192.0.2.255", "192.0.1.255", "192.0.3.0"},
		{"6to4 relay", "192.88.99.0", "192.88.99.255", "192.88.98.255", "192.88.100.0"},
		{"private 192", "192.168.0.0", "192.168.255.255", "192.167.255.255", "192.169.0.0"},
		{"benchmarking", "198.18.0.0", "198.19.255.255", "198.17.255.255", "198.20.0.0"},
		{"documentation 2", "198.51.100.0", "198.51.100.255", "198.51.99.255", "198.51.101.0"},
		{"documentation 3", "203.0.113.0", "203.0.113.255", "203.0.112.255", "203.0.114.0"},
		{"multicast", "224.0.0.0", "239.255.255.255", "223.255.255.255", ""},
		{"reserved and broadcast", "240.0.0.0", "255.255.255.255", "", ""},

		{"unspecified, loopback, v4-compatible", "::", "::ffff:ffff", "", ""},
		{"NAT64", "64:ff9b::", "64:ff9b::ffff:ffff", "", ""},
		{"NAT64 local", "64:ff9b:1::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff", "", ""},
		{"discard", "100::", "100::ffff:ffff:ffff:ffff", "", ""},
		{"IETF protocol v6", "2001::", "2001:1ff" + ones, "2000:ffff:ffff" + ":ffff:ffff:ffff:ffff:ffff", "2001:200::"},
		{"documentation v6", "2001:db8::", "2001:db8" + ones, "2001:db7" + ones, "2001:db9::"},
		{"6to4", "2002::", "2002:ffff" + ":ffff:ffff:ffff:ffff:ffff:ffff", "2001:ffff" + ones, "2003::"},
		{"documentation 3fff", "3fff::", "3fff:fff" + ones, "3ffe:ffff" + ones, "3fff:1000::"},
		{"segment routing", "5f00::", "5f00:ffff" + ones, "", ""},
		{"unique local", "fc00::", "fdff:ffff" + ones, "", ""},
		{"link-local v6", "fe80::", "febf:ffff" + ones, "", ""},
		{"site-local", "fec0::", "feff:ffff" + ones, "", ""},
		{"multicast v6", "ff00::", "ffff:ffff" + ones, "", ""},
		{"below global unicast", "1000::", "1fff:ffff" + ones, "", "2000::"},
		{"above global unicast", "4000::", "7fff:ffff" + ones, "3ffe:ffff" + ones, ""},
	}

	g := New(nil)
	check := func(name, s string, want bool) {
		if s != "" && g.permitted(netip.MustParseAddr(s), 443) != want {
			t.Errorf("%s: permitted(%s) = %v, want %v", name, s, !want, want)
		}
	}
	for _, tc := range tests {
		check(tc.name, tc.first, false)
		check(tc.name, tc.last, false)
		check(tc.name, tc.before, true)
		check(tc.name, tc.after, true)
	}
}

func TestS20_EmbeddedAndZonedForms(t *testing.T) {
	g := New(nil)
	for _, s := range []string{
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", // v4-mapped
		"::127.0.0.1", "::a00:1", // v4-compatible
		"64:ff9b::a9fe:a9fe", "64:ff9b:1::7f00:1", // NAT64
		"2002:7f00:1::", "2002:a9fe:a9fe::1", // 6to4
		"2001:0:4136:e378:8000:63bf:80ff:fffe", // Teredo
		"fe80::1%en0", "2606:4700::1111%en0",   // zones, even on a public address
		"fd00:ec2::254",
	} {
		if g.permitted(netip.MustParseAddr(s), 443) {
			t.Errorf("%s is permitted", s)
		}
	}
	if g.permitted(netip.Addr{}, 443) {
		t.Error("the zero address is permitted")
	}
	for _, s := range []string{"1.1.1.1", "::ffff:8.8.8.8", "2606:4700::1111"} {
		if !g.permitted(netip.MustParseAddr(s), 443) {
			t.Errorf("public address %s is blocked", s)
		}
	}
}
