package netguard

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestS20_AllowedAddressNeedsItsPort(t *testing.T) {
	backend, database := newInternalServer(t, nil), newInternalServer(t, nil)
	allow, err := ParseAllowList("127.0.0.1/32:" + backend.port())
	if err != nil {
		t.Fatal(err)
	}
	g := New(allow)
	client := g.HTTPClient(2*time.Second, 1<<10, nil)
	if err := get(t, client, backend.URL); err != nil {
		t.Errorf("listed port: %v", err)
	}
	if err := get(t, client, "http://[::ffff:127.0.0.1]:"+database.port()); !errors.Is(err, ErrBlocked) {
		t.Errorf("mapped address, other port: %v, want ErrBlocked", err)
	}
	if err := get(t, client, database.URL); !errors.Is(err, ErrBlocked) {
		t.Errorf("other port: %v, want ErrBlocked", err)
	}
	if n := database.conns.Load(); n != 0 {
		t.Errorf("%d connections reached the other port", n)
	}

	// A port on a list with an entry without one does not narrow the other.
	both, err := ParseAllowList("127.0.0.1/32, 127.0.0.1/32:" + backend.port())
	if err != nil {
		t.Fatal(err)
	}
	if err := get(t, New(both).HTTPClient(2*time.Second, 1<<10, nil), database.URL); err != nil {
		t.Errorf("entry without a port: %v", err)
	}
}

func TestS20_ParseAllowedPorts(t *testing.T) {
	for in, want := range map[string]string{
		"10.8.0.2/32:9444": "10.8.0.2/32:9444", "[::1]/128:9444": "[::1]/128:9444", "::1/128:9444": "[::1]/128:9444",
		"[fd00::]/8": "fd00::/8", "::1/128": "::1/128",
	} {
		got, err := ParseAllowList(in)
		if err != nil || len(got) != 1 || got[0].String() != want {
			t.Errorf("%s: %v, %v; want %s", in, got, err, want)
			continue
		}
		if b, err := json.Marshal(got); err != nil || string(b) != `["`+want+`"]` {
			t.Errorf("%s is logged as %s, %v", in, b, err)
		}
	}
	for _, in := range []string{
		"10.8.0.2:9444", "10.8.0.2/32:", "10.8.0.2/32:0", "10.8.0.2/32:65536", "10.8.0.2/32:-1", "10.8.0.2/32:80:80", "10.8.0.2:80/32",
		"[10.8.0.2]/32:80", "[::1/128:80", "::1]/128:80", "0.0.0.0/0:80", "10.8.0.2/24:80", "[[::1]]/128",
	} {
		if got, err := ParseAllowList(in); err == nil {
			t.Errorf("%s was accepted as %v", in, got)
		}
	}
}
