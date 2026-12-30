package console

import (
	"html"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

const dexIssuer = "http://127.0.0.1:5556/dex" // as in deploy/local/dex.yaml

var formAction = regexp.MustCompile(`<form[^>]*action="([^"]+)"`)

// dexSignIn signs in at the real Dex container, as a browser would.
func (f *fixture) dexSignIn(b *http.Client, email, password string) response {
	f.t.Helper()
	res := f.send(b, "GET", "/auth/login", "")
	for range 10 {
		to := res.Header.Get("Location")
		if m := formAction.FindStringSubmatch(res.body); to == "" && m != nil {
			next, err := res.Request.URL.Parse(html.UnescapeString(m[1]))
			if err != nil {
				f.t.Fatal(err)
			}
			if password == "" {
				return res
			}
			form := url.Values{"login": {email}, "password": {password}}
			password = "" // a second form means that Dex refused it
			res = f.send(b, "POST", next.String(), form.Encode(), "Content-Type", "application/x-www-form-urlencoded")
			continue
		}
		next, err := res.Request.URL.Parse(to)
		if to == "" || err != nil {
			f.t.Fatalf("stuck at %s: %d %s", res.Request.URL, res.StatusCode, res.body)
		}
		res = f.send(b, "GET", next.String(), "")
		if next.Host == "localhost:8090" {
			return res
		}
	}
	f.t.Fatal("too many steps")
	return res
}

func TestS12_SignInWithDex(t *testing.T) {
	c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(t.Context(), "tcp", "127.0.0.1:5556")
	if err != nil {
		t.Fatalf("Dex is not reachable; run \"make up\" first: %v", err)
	}
	_ = c.Close()
	f := newFixture(t)
	f.serve(Config{URL: consoleURL, Issuer: dexIssuer, ClientID: "console-local", ClientSecret: "local-console-only"})
	const password = "local-only-password"
	for email, want := range map[string]Principal{"admin@acme.test": acmeAdmin, "viewer@acme.test": acmeViewer, "admin@globex.test": globex} {
		b := f.browser()
		if res := f.dexSignIn(b, email, password); res.Header.Get("Location") != "/" {
			t.Errorf("%s: %d %v\n%s", email, res.StatusCode, res.Header, f.logs)
			continue
		}
		me := f.send(b, "GET", "/api/v1/me", "").object()
		if me["tenant"] != want.Tenant || me["role"] != string(want.Role) {
			t.Errorf("%s is %v", email, me)
		}
	}
	if res := f.dexSignIn(f.browser(), "stranger@acme.test", password); res.Header.Get("Location") != "/signin?error=not_invited" {
		t.Errorf("stranger: %d %v", res.StatusCode, res.Header)
	}
	if res := f.dexSignIn(f.browser(), "admin@acme.test", "wrong"); !strings.Contains(res.body, "<form") {
		t.Errorf("wrong password: %d %v", res.StatusCode, res.Header)
	}
}
