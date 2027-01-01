package server

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestS04_LastForwardedEntry(t *testing.T) {
	const peer = "169.254.1.1:999"
	for name, tc := range map[string]struct {
		lines []string
		want  string
	}{
		"one entry":              {[]string{"203.0.113.7"}, "203.0.113.7:0"},
		"fake entries first":     {[]string{"10.0.0.1, 198.51.100.1, 203.0.113.7"}, "203.0.113.7:0"},
		"fake line first":        {[]string{"10.0.0.1", "203.0.113.7"}, "203.0.113.7:0"},
		"list on the last line":  {[]string{"1.1.1.1", "2.2.2.2,203.0.113.7 "}, "203.0.113.7:0"},
		"IPv6":                   {[]string{"1.1.1.1, 2001:db8::7"}, "[2001:db8::7]:0"},
		"IPv4 inside IPv6":       {[]string{"::ffff:203.0.113.7"}, "203.0.113.7:0"},
		"missing":                {nil, peer},
		"empty":                  {[]string{""}, peer},
		"last entry is empty":    {[]string{"1.1.1.1,"}, peer},
		"last line is empty":     {[]string{"1.1.1.1", ""}, peer},
		"last entry is a name":   {[]string{"1.1.1.1, unknown"}, peer},
		"last entry with a zone": {[]string{"fe80::1%x"}, peer},
	} {
		got := ""
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = peer
		r.Header["X-Forwarded-For"] = tc.lines
		BehindCloudRun(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.RemoteAddr })).ServeHTTP(httptest.NewRecorder(), r)
		if got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

// addrListener gives each connection the next remote address from a list.
type addrListener struct {
	net.Listener
	next func() string
}

type addrConn struct {
	net.Conn
	addr string
}

func (l addrListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return addrConn{c, l.next()}, nil
}

func (c addrConn) RemoteAddr() net.Addr {
	a, _ := net.ResolveTCPAddr("tcp", c.addr)
	return a
}

func TestS02_ConnectionCapPerAddress(t *testing.T) {
	t.Parallel()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Two addresses in one IPv6 /64 are one caller; the last address is another.
	addrs := []string{"[2001:db8::1]:1", "[2001:db8::2]:2", "[2001:db8::3]:3", "192.0.2.1:4", "[2001:db8::4]:5"}
	ln := LimitListener(addrListener{tcp, func() string { a := addrs[0]; addrs = addrs[1:]; return a }}, 10, 2, slog.New(slog.DiscardHandler))
	defer ln.Close()
	open := func() net.Conn { return dial(t, tcp.Addr().String()) }

	open()
	first := wait(t, acceptAsync(ln))
	open()
	second := wait(t, acceptAsync(ln))
	third := open() // over the cap: closed at once, while others are still served
	open()
	if a := wait(t, acceptAsync(ln)); a.conn.RemoteAddr().String() != "192.0.2.1:4" {
		t.Fatalf("accepted %s after two connections of one caller", a.conn.RemoteAddr())
	}
	_ = third.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := third.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Errorf("the third connection was left open: %v", err)
	}
	if used := len(ln.(*limitListener).slots); used != 3 {
		t.Errorf("%d slots in use, want 3", used)
	}

	// Closing twice gives back one place, not two.
	_ = first.conn.Close()
	_ = first.conn.Close()
	open()
	last := wait(t, acceptAsync(ln))
	if n := ln.(*limitListener).open["2001:db8::/64"]; n != 2 {
		t.Errorf("counted %d connections, want 2", n)
	}
	_, _ = second.conn.Close(), last.conn.Close()
	if n, ok := ln.(*limitListener).open["2001:db8::/64"]; ok {
		t.Errorf("an address without connections is still remembered: %d", n)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
