package netguard

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// internalServer is a server on our own network. conns counts TCP connections
// accepted, so a test can prove that nothing even connected.
type internalServer struct {
	*httptest.Server
	conns atomic.Int32
}

func newInternalServer(t *testing.T, h http.HandlerFunc) *internalServer {
	t.Helper()
	if h == nil {
		h = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("secret")) }
	}
	s := &internalServer{Server: httptest.NewUnstartedServer(h)}
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			s.conns.Add(1)
		}
	}
	s.Start()
	t.Cleanup(s.Close)
	return s
}

func (s *internalServer) port() string {
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	return port
}

func get(t *testing.T, c *http.Client, url string) error {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	return err
}

// fakeDNS returns a resolver backed by a local server. answer is called for each
// IPv4 (A) question; other question types get an empty answer.
func fakeDNS(t *testing.T, answer func() []string) *net.Resolver {
	t.Helper()
	pc, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			// Header is 12 bytes, then the name, then type and class.
			end := 12
			for end < n && buf[end] != 0 {
				end += int(buf[end]) + 1
			}
			end += 5
			if end > n {
				continue
			}
			var ips []string
			if binary.BigEndian.Uint16(buf[end-4:]) == 1 {
				ips = answer()
			}
			msg := append([]byte{}, buf[:2]...) // same ID
			msg = append(msg, 0x81, 0x80, 0, 1, 0, byte(len(ips)), 0, 0, 0, 0)
			msg = append(msg, buf[12:end]...)
			for _, ip := range ips {
				// name pointer, type A, class IN, TTL 0, length 4
				msg = append(msg, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4)
				a := netip.MustParseAddr(ip).As4()
				msg = append(msg, a[:]...)
			}
			_, _ = pc.WriteTo(msg, from)
		}
	}()
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
		},
	}
}

// useResolver replaces the process resolver, which HTTPClient uses.
func useResolver(t *testing.T, r *net.Resolver) {
	t.Helper()
	old := net.DefaultResolver
	net.DefaultResolver = r
	t.Cleanup(func() { net.DefaultResolver = old })
}

func TestS20_BackendCannotReachPrivateAddresses(t *testing.T) {
	srv := newInternalServer(t, nil)
	d := New(nil).Dialer(time.Second)

	for _, address := range []string{
		srv.Listener.Addr().String(),
		"[::ffff:127.0.0.1]:" + srv.port(),
		"0.0.0.0:" + srv.port(),
		"[::]:" + srv.port(),
		"[::1]:" + srv.port(),
		"10.0.0.1:80",
		"169.254.169.254:80",
		"[fd00:ec2::254]:80",
	} {
		conn, err := d.DialContext(t.Context(), "tcp", address)
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, ErrBlocked) {
			t.Errorf("dial %s: got %v, want ErrBlocked", address, err)
		}
	}
	if n := srv.conns.Load(); n != 0 {
		t.Errorf("internal server accepted %d connections", n)
	}
}

func TestS20_DialerRefusesOtherNetworks(t *testing.T) {
	// Even with everything allowed, only TCP may be used.
	g := New([]Allowed{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}})
	for _, network := range []string{"udp", "udp4", "unix"} {
		conn, err := g.Dialer(time.Second).DialContext(t.Context(), network, "127.0.0.1:9")
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: got %v, want ErrBlocked", network, err)
		}
	}
	for _, address := range []string{"localhost:80", "", "127.0.0.1"} {
		if err := g.control(t.Context(), "tcp4", address, nil); !errors.Is(err, ErrBlocked) {
			t.Errorf("control(%q): got %v, want ErrBlocked", address, err)
		}
	}
}

func TestS20_DNSRebindingBlocked(t *testing.T) {
	srv := newInternalServer(t, nil)
	g := New(nil)

	t.Run("answer changes after a check", func(t *testing.T) {
		var lookups atomic.Int32
		r := fakeDNS(t, func() []string {
			if lookups.Add(1) == 1 {
				return []string{"93.184.215.14"}
			}
			return []string{"127.0.0.1"}
		})

		// A check made ahead of time, as when a URL is saved, sees a public address.
		first, err := r.LookupNetIP(t.Context(), "ip4", "rebind.test.")
		if err != nil || len(first) != 1 || !g.permitted(first[0], 443) {
			t.Fatalf("first lookup: %v, %v; want one permitted address", first, err)
		}

		d := g.Dialer(time.Second)
		d.Resolver = r
		conn, err := d.DialContext(t.Context(), "tcp4", "rebind.test.:"+srv.port())
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, ErrBlocked) {
			t.Errorf("got %v, want ErrBlocked", err)
		}
	})

	t.Run("public and private answers together", func(t *testing.T) {
		d := g.Dialer(time.Second)
		d.Resolver = fakeDNS(t, func() []string { return []string{"93.184.215.14", "127.0.0.1"} })

		// Stop permitted addresses just before connect, so no packet leaves.
		stop := errors.New("test: stopped before connect")
		verdict := map[string]error{}
		guard := d.ControlContext
		d.ControlContext = func(ctx context.Context, network, address string, c syscall.RawConn) error {
			err := guard(ctx, network, address, c)
			host, _, _ := net.SplitHostPort(address)
			verdict[host] = err
			if err == nil {
				return stop
			}
			return err
		}
		conn, err := d.DialContext(t.Context(), "tcp4", "mixed.test.:"+srv.port())
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil {
			t.Fatal("dial succeeded")
		}
		if got, ok := verdict["127.0.0.1"]; !ok || !errors.Is(got, ErrBlocked) {
			t.Errorf("loopback answer: tried=%v err=%v, want ErrBlocked", ok, got)
		}
		if got, ok := verdict["93.184.215.14"]; !ok || got != nil {
			t.Errorf("public answer: tried=%v err=%v, want permitted", ok, got)
		}
	})

	if n := srv.conns.Load(); n != 0 {
		t.Errorf("internal server accepted %d connections", n)
	}
}

func TestS20_KeyServerCannotReachPrivateAddresses(t *testing.T) {
	srv := newInternalServer(t, nil)
	useResolver(t, fakeDNS(t, func() []string { return []string{"127.0.0.1"} }))
	client := New(nil).HTTPClient(2*time.Second, 1<<10, nil)

	for _, url := range []string{
		srv.URL,
		"https://127.0.0.1:" + srv.port() + "/jwks.json",
		"http://[::ffff:127.0.0.1]:" + srv.port() + "/",
		"http://[::1]:" + srv.port() + "/",
		"http://keys.tenant.test.:" + srv.port() + "/",
		"http://169.254.169.254/latest/meta-data/",
		"http://[fd00:ec2::254]/",
		"http://[fe80::1%25lo0]/",
	} {
		if err := get(t, client, url); !errors.Is(err, ErrBlocked) {
			t.Errorf("GET %s: got %v, want ErrBlocked", url, err)
		}
	}

	// Numbers that some resolvers read as 127.0.0.1. Depending on the resolver
	// the name fails to resolve or resolves and is blocked; neither connects.
	for _, host := range []string{"2130706433", "0x7f.1", "0x7f000001", "017700000001", "127.1"} {
		if err := get(t, client, "http://"+host+":"+srv.port()+"/"); err == nil {
			t.Errorf("GET %s succeeded", host)
		}
	}

	if n := srv.conns.Load(); n != 0 {
		t.Errorf("internal server accepted %d connections", n)
	}
}

func TestS20_AllowListReachesOnlyListedPrefixes(t *testing.T) {
	srv := newInternalServer(t, nil)
	allow, err := ParseAllowList("127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	g := New(allow)
	client := g.HTTPClient(2*time.Second, 1<<10, nil)

	if err := get(t, client, srv.URL); err != nil {
		t.Fatalf("allowed address: %v", err)
	}
	if err := get(t, client, "http://[::ffff:127.0.0.1]:"+srv.port()+"/"); err != nil {
		t.Errorf("mapped form of allowed address: %v", err)
	}
	for _, s := range []string{"127.0.0.0", "127.0.0.2", "10.0.0.1", "::1", "169.254.169.254"} {
		if g.permitted(netip.MustParseAddr(s), 443) {
			t.Errorf("%s is permitted but was not listed", s)
		}
	}

	// The caller changing its slice afterwards must not widen the Guard.
	allow[0].Prefix = netip.MustParsePrefix("10.0.0.0/8")
	if g.permitted(netip.MustParseAddr("10.0.0.1"), 443) {
		t.Error("guard shares the caller's slice")
	}
}

func TestS20_ParseAllowList(t *testing.T) {
	for _, s := range []string{"", "  "} {
		if got, err := ParseAllowList(s); err != nil || len(got) != 0 {
			t.Errorf("%q: got %v, %v; want nothing", s, got, err)
		}
	}
	got, err := ParseAllowList("127.0.0.0/8, fd00::/8")
	if err != nil || len(got) != 2 || got[0].String() != "127.0.0.0/8" || got[1].String() != "fd00::/8" {
		t.Errorf("got %v, %v", got, err)
	}
	for _, s := range []string{
		"0.0.0.0/0", "::/0", "10.0.0.0/8,0.0.0.0/0", "127.0.0.1", "localhost/8",
		"10.0.0.0/33", "10.1.2.3/8", "::ffff:10.0.0.0/104", "10.0.0.0/8,", ",", "fe80::%en0/10",
	} {
		if got, err := ParseAllowList(s); err == nil {
			t.Errorf("%q: got %v, want an error", s, got)
		}
	}
}
