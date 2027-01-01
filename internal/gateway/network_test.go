package gateway

import (
	"context"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
	"github.com/Jason-Lukose/secure-api-gateway/internal/proxy"
)

const open = "http://api.acme.test/open"

// Every use of the caller's address: the log, the limit on public routes, the
// block after failed sign-ins, and what the backend is told.
func TestS04_AddressBehindCloudRun(t *testing.T) {
	f := newFixture(t, func(_ *fixture, d *Deps) { d.CloudRun = true })
	via := func(entries string) []string {
		return []string{"X-Forwarded-For", entries, "X-Forwarded-Proto", "http"}
	}

	wantStatus(t, f.do("GET", open, via("10.9.9.9, 198.51.100.1")...), 200, "")
	h := <-f.received
	if got := h.Values("X-Forwarded-For"); !slices.Equal(got, []string{"198.51.100.1"}) {
		t.Errorf("the backend was told the caller is %q", got)
	}
	if got := h.Values("X-Forwarded-Proto"); !slices.Equal(got, []string{"https"}) {
		t.Errorf("X-Forwarded-Proto = %q, want https", got)
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"remote_ip":"198.51.100.1"`) || strings.Contains(logs, "10.9.9.9") {
		t.Errorf("log: %s", logs)
	}

	// New fake entries do not give the same caller a new allowance (burst 3) ...
	for i := range 2 {
		wantStatus(t, f.do("GET", open, via(fmt.Sprintf("10.0.0.%d, 198.51.100.1", i))...), 200, "")
	}
	wantStatus(t, f.do("GET", open, via("10.0.0.9, 198.51.100.1")...), 429, "")
	// ... and naming that caller does not use up theirs or anyone else's.
	wantStatus(t, f.do("GET", open, via("198.51.100.1, 198.51.100.2")...), 200, "")

	// Failed sign-ins block the address that made them, and only that one.
	for i := range failureLimit.Burst + 1 {
		f.do("GET", orders, append(via(fmt.Sprintf("10.0.1.%d, 198.51.100.3", i)), "Authorization", "Bearer wrong")...)
	}
	wantStatus(t, f.do("GET", orders, append(via("10.0.2.1, 198.51.100.3"), "Authorization", "Bearer wrong")...), 429, "")
	wantStatus(t, f.do("GET", orders, append(via("198.51.100.3, 198.51.100.4"), "Authorization", "Bearer wrong")...), 401, "")
}

func TestS04_ForwardedAddressIgnoredByDefault(t *testing.T) {
	f := newFixture(t, nil)
	for i := range 3 {
		wantStatus(t, f.do("GET", open, "X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i)), 200, "")
		h := <-f.received
		if got := h.Values("X-Forwarded-For"); !slices.Equal(got, []string{"203.0.113.9"}) || h.Get("X-Forwarded-Proto") != "http" {
			t.Errorf("the backend was told %q, %q", got, h.Get("X-Forwarded-Proto"))
		}
	}
	wantStatus(t, f.do("GET", open, "X-Forwarded-For", "198.51.100.99"), 429, "")
	if logs := f.logs.String(); strings.Contains(logs, "198.51.100") || !strings.Contains(logs, `"remote_ip":"203.0.113.9"`) {
		t.Errorf("log: %s", logs)
	}
}

func TestS30_OnlyConfiguredRoutesAreCounted(t *testing.T) {
	var mu sync.Mutex
	var got []observe.Done
	f := newFixture(t, func(_ *fixture, d *Deps) {
		d.Done = func(done observe.Done) { mu.Lock(); defer mu.Unlock(); got = append(got, done) }
	})
	for i := range 50 { // invented hosts and paths
		f.do("GET", fmt.Sprintf("http://api.acme.test/made-up-%d", i))
		f.do("GET", fmt.Sprintf("http://made-up-%d.test/orders", i))
	}
	if len(got) != 0 {
		t.Fatalf("counted %d requests without a route", len(got))
	}
	f.do("GET", orders)
	for range 4 {
		f.do("GET", open)
	}
	want := []observe.Done{
		{Tenant: "acme", Route: "orders", Status: 401}, {Tenant: "acme", Route: "open", Status: 200}, {Tenant: "acme", Route: "open", Status: 200},
		{Tenant: "acme", Route: "open", Status: 200}, {Tenant: "acme", Route: "open", Status: 429, Limited: true},
	}
	for i := range got {
		if got[i].Duration <= 0 || got[i].Duration > time.Minute {
			t.Errorf("duration %v", got[i].Duration)
		}
		got[i].Duration = 0
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

// A caller who leaves early must not look like an error of the gateway.
func TestS30_CallerWhoLeftIsNotAnError(t *testing.T) {
	status := 0
	f := newFixture(t, func(_ *fixture, d *Deps) { d.Done = func(done observe.Done) { status = done.Status } })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f.gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", open, nil).WithContext(ctx))
	if status != proxy.StatusClientClosed {
		t.Errorf("counted as %d, want %d", status, proxy.StatusClientClosed)
	}
}

func TestGateway_NoUpdateAfterClose(t *testing.T) {
	f := newFixture(t, nil)
	f.gw.Close()
	if err := f.gw.Update(f.snap); err == nil {
		t.Error("a closed gateway accepted routes, which could start health checks that nothing stops")
	}
}
