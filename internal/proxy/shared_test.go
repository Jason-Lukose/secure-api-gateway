package proxy

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/netguard"
)

// A company chooses the health check's address, and the check runs by itself.
func TestS20_HealthCheckUsesTheAddressGuard(t *testing.T) {
	var asked atomic.Int32
	backend := startBackend(t, func(http.ResponseWriter, *http.Request) { asked.Add(1) })
	r := testRoute(t, backend.URL)
	r.HealthPath = "/latest/meta-data"
	p, err := New([]config.Route{r}, Options{Dialer: netguard.New(nil).Dialer, Log: slog.New(slog.DiscardHandler)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, c := range p.checks {
		if err := c.ask(t.Context()); !errors.Is(err, netguard.ErrBlocked) {
			t.Errorf("ask: %v, want ErrBlocked", err)
		}
	}
	if len(p.checks) != 1 || asked.Load() != 0 {
		t.Errorf("%d checks, %d requests reached a private address", len(p.checks), asked.Load())
	}
}

func TestS05_BudgetIsPerTenantAndSurvivesAReload(t *testing.T) {
	var calls atomic.Int32
	backend := startBackend(t, func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(502) })
	mine, other := testRoute(t, backend.URL), testRoute(t, backend.URL)
	other.Tenant = "globex"
	opt := Options{Dialer: plainDialer, Log: slog.New(slog.DiscardHandler)}
	p, err := New([]config.Route{mine, other}, opt, nil)
	if err != nil {
		t.Fatal(err)
	}
	attempts := func(p *Proxy, r config.Route) int32 {
		calls.Store(0)
		p.Handler(&r).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
		return calls.Load()
	}
	for at, b := range p.breakers {
		b.minRequests = 1 << 30 // look at the budget alone
		if at.tenant == mine.Tenant {
			p.budgets[at].tokens = 0
		}
	}
	if n := attempts(p, mine); n != 1 {
		t.Errorf("an empty budget allowed %d attempts", n)
	}
	if n := attempts(p, other); n != 2 {
		t.Errorf("another tenant's empty budget left %d attempts, want 2", n)
	}
	mine.Timeouts.Total-- // any change
	next, err := New([]config.Route{mine, other}, opt, p)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	p.Replace(next)
	if n := attempts(next, mine); n != 1 {
		t.Errorf("a reload refilled the budget: %d attempts", n)
	}
}
