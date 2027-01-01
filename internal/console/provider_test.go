package console

import (
	"crypto/rand"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// What the provider says about itself is checked before it is used.
func TestS12_DiscoveryIsChecked(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(map[string]any)
		reason string
	}{
		"sign-in page without TLS":   {func(d map[string]any) { d["authorization_endpoint"] = "http://id.example.com/auth" }, "https"},
		"token endpoint without TLS": {func(d map[string]any) { d["token_endpoint"] = "http://id.example.com/token" }, "https"},
		"keys without TLS":           {func(d map[string]any) { d["jwks_uri"] = "http://id.example.com/keys" }, "https"},
		"endless answer":             {func(d map[string]any) { d["x"] = strings.Repeat("x", 2*maxProviderBody) }, "too large"},
	} {
		f := newFixture(t)
		f.idp.found = tc.change
		res := f.send(f.browser(), "GET", "/auth/login", "")
		if res.Header.Get("Location") != "/signin?error=failed" || !strings.Contains(f.logs.String(), tc.reason) {
			t.Errorf("%s: %q\n%s", name, res.Header.Get("Location"), f.logs)
		}
	}
}

// One visitor with invented sign-ins must not keep every slot busy.
func TestT87_SignInsAreLimitedByAddress(t *testing.T) {
	f := newFixture(t)
	var asked atomic.Int32
	f.idp.token = func(w http.ResponseWriter, _ *http.Request) bool {
		asked.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		return true
	}
	b := f.browser()
	for range 2 * maxCallbacks {
		state := rand.Text()
		res := f.send(b, "GET", "/auth/callback?code=x&state="+state, "", "Cookie", flowCookie+"="+state+".n.v")
		if res.Header.Get("Location") != "/signin?error=failed" {
			t.Fatalf("answer: %d %v", res.StatusCode, res.Header)
		}
	}
	// A few more than the burst may pass while the test runs.
	if n := int(asked.Load()); n < callbackLimit.Burst || n > callbackLimit.Burst+3 {
		t.Errorf("%d of %d reached the provider, want about %d", n, 2*maxCallbacks, callbackLimit.Burst)
	}
	if !strings.Contains(f.logs.String(), "too many sign-ins from this address") {
		t.Error("the log does not say why")
	}
}
