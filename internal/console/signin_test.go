package console

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// begin goes to the provider and back, and returns the callback URL without opening it.
func (f *fixture) begin(b *http.Client) *url.URL {
	f.t.Helper()
	res := f.send(b, "GET", "/auth/login", "")
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), f.idp.URL+"/auth?") {
		f.t.Fatalf("login: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	res = f.send(b, "GET", res.Header.Get("Location"), "")
	u, err := url.Parse(res.Header.Get("Location"))
	if err != nil || res.StatusCode != http.StatusFound {
		f.t.Fatalf("provider: %d %s", res.StatusCode, res.body)
	}
	return u
}

func setQuery(u *url.URL, name, value string) {
	q := u.Query()
	q.Set(name, value)
	u.RawQuery = q.Encode()
}

func cookieNamed(res response, name string) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestS12_BadSignInRefused(t *testing.T) {
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	claim := func(name string, v any) func(*fixture) {
		return func(f *fixture) {
			f.idp.claims = func(c jwt.MapClaims) {
				if v == nil {
					delete(c, name)
				} else {
					c[name] = v
				}
			}
		}
	}
	sign := func(m jwt.SigningMethod, key any) func(*fixture) {
		return func(f *fixture) { f.idp.sign = signWith(m, key) }
	}
	publicKey := x509.MarshalPKCS1PublicKey(&idpKey().PublicKey)
	for _, tc := range []struct {
		name    string
		prepare func(*fixture)
		// change may replace the browser and the callback URL.
		change func(*fixture, *http.Client, *url.URL) *http.Client
		reason string // in the log
	}{
		{name: "wrong state", reason: "wrong state", change: func(_ *fixture, b *http.Client, u *url.URL) *http.Client {
			setQuery(u, "state", rand.Text())
			return b
		}},
		{name: "no state", reason: "wrong state", change: func(_ *fixture, b *http.Client, u *url.URL) *http.Client {
			setQuery(u, "state", "")
			return b
		}},
		{name: "missing cookie", reason: "no sign-in was started", change: func(f *fixture, _ *http.Client, _ *url.URL) *http.Client {
			return f.browser()
		}},
		{name: "code of another sign-in", reason: "invalid_grant", change: func(f *fixture, b *http.Client, u *url.URL) *http.Client {
			setQuery(u, "code", f.begin(f.browser()).Query().Get("code"))
			return b
		}},
		{name: "reused code", reason: "invalid_grant", change: func(f *fixture, b *http.Client, u *url.URL) *http.Client {
			home, _ := url.Parse(consoleURL)
			copied := b.Jar.Cookies(home)
			if res := f.send(b, "GET", u.String(), ""); res.Header.Get("Location") != "/" {
				f.t.Fatalf("first use: %v", res.Header)
			}
			f.store.logins = nil
			thief := f.browser()
			thief.Jar.SetCookies(home, copied)
			return thief
		}},
		{name: "provider error", reason: `the provider answered`, change: func(_ *fixture, b *http.Client, u *url.URL) *http.Client {
			setQuery(u, "error", "access_denied")
			return b
		}},
		{name: "wrong nonce", prepare: claim("nonce", "other"), reason: "wrong nonce"},
		{name: "no nonce", prepare: claim("nonce", nil), reason: "wrong nonce"},
		{name: "wrong audience", prepare: claim("aud", "other-client"), reason: "expected audience"},
		{name: "made for another client", prepare: claim("aud", []string{"other-client", testClient}), reason: "made for another client"},
		{name: "wrong issuer", prepare: claim("iss", "https://evil.example"), reason: "different provider"},
		{name: "expired", prepare: claim("exp", time.Now().Add(-time.Minute).Unix()), reason: "expired"},
		{name: "bad signature", prepare: sign(jwt.SigningMethodRS256, other), reason: "verify"},
		{name: "alg none", prepare: sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType), reason: "malformed jwt"},
		{name: "public key as shared secret", prepare: sign(jwt.SigningMethodHS256, publicKey), reason: "malformed jwt"},
		{name: "unverified email", prepare: claim("email_verified", false), reason: "not verified"},
		{name: "email not said to be verified", prepare: claim("email_verified", nil), reason: "not verified"},
		{name: "no email", prepare: claim("email", nil), reason: "no usable email"},
		{name: "look-alike email", prepare: claim("email", "admin@acme.test\u212a"), reason: "no usable email"},
		{name: "no subject", prepare: claim("sub", ""), reason: "no usable subject"},
		{name: "no ID token", reason: "no ID token", prepare: func(f *fixture) {
			f.idp.token = func(w http.ResponseWriter, _ *http.Request) bool {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"a","token_type":"Bearer"}`))
				return true
			}
		}},
		{name: "token endpoint redirects", reason: "sent a redirect", prepare: func(f *fixture) {
			f.idp.token = func(w http.ResponseWriter, r *http.Request) bool {
				http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
				return true
			}
		}},
		{name: "too many at once", reason: "too many sign-ins", prepare: func(f *fixture) {
			for range maxCallbacks {
				f.app.provider.slots <- struct{}{}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			if tc.prepare != nil {
				tc.prepare(f)
			}
			b := f.browser()
			u := f.begin(b)
			if tc.change != nil {
				b = tc.change(f, b, u)
			}
			res := f.send(b, "GET", u.String(), "")
			if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/signin?error=failed" {
				t.Errorf("answer: %d %q", res.StatusCode, res.Header.Get("Location"))
			}
			if c := cookieNamed(res, sessionCookie); c != nil {
				t.Error("a session cookie was set")
			}
			if len(f.store.logins) != 0 {
				t.Errorf("the store was asked to sign in %+v", f.store.logins)
			}
			logs := f.logs.String()
			if !strings.Contains(logs, tc.reason) {
				t.Errorf("the log does not say %q:\n%s", tc.reason, logs)
			}
			for _, secret := range append(f.idp.issued, testPassword, "opaque-access") {
				if strings.Contains(logs, secret) {
					t.Errorf("the log holds %q", secret)
				}
			}
		})
	}
}

func TestS12_OnlyInvitedPeople(t *testing.T) {
	f := newFixture(t)
	f.idp.email = "stranger@acme.test"
	b := f.browser()
	res := f.send(b, "GET", f.begin(b).String(), "")
	if res.Header.Get("Location") != "/signin?error=not_invited" || cookieNamed(res, sessionCookie) != nil || len(f.store.sessions) != 0 {
		t.Fatalf("a stranger got %q, cookies %v", res.Header.Get("Location"), res.Cookies())
	}
}

// The whole flow: sign in, use the API, sign out.
func TestS12_SignInAndOut(t *testing.T) {
	f := newFixture(t)
	f.idp.email = "Admin@ACME.test"
	b := f.browser()
	if res := f.send(b, "GET", "/api/v1/me", ""); res.StatusCode != http.StatusUnauthorized || res.code() != "not_signed_in" {
		t.Fatalf("before: %d %s", res.StatusCode, res.body)
	}
	res := f.send(b, "GET", f.begin(b).String(), "")
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("callback: %d %v\n%s", res.StatusCode, res.Header, f.logs)
	}
	if got, want := f.store.logins[0], (Login{f.idp.URL, "sub-Admin@ACME.test", "admin@acme.test"}); got != want {
		t.Errorf("login %+v, want %+v", got, want)
	}
	res = f.send(b, "GET", "/api/v1/me", "")
	if res.StatusCode != http.StatusOK || res.object()["tenant"] != "acme" || res.object()["role"] != "admin" {
		t.Errorf("me: %d %s", res.StatusCode, res.body)
	}
	home, _ := url.Parse(consoleURL)
	stolen := b.Jar.Cookies(home)
	if len(stolen) != 1 {
		t.Fatalf("cookies after sign-in: %v", stolen)
	}

	if res = f.send(b, "GET", "/auth/logout", ""); res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET sign-out: %d", res.StatusCode)
	}
	f.store.down = errors.New("database is down")
	if res = f.send(b, "POST", "/auth/logout", ""); res.StatusCode != http.StatusServiceUnavailable || len(b.Jar.Cookies(home)) != 1 {
		t.Errorf("failed sign-out: %d, cookies %v", res.StatusCode, b.Jar.Cookies(home))
	}
	f.store.down = nil
	if res = f.send(b, "POST", "/auth/logout", ""); res.StatusCode != http.StatusNoContent || len(b.Jar.Cookies(home)) != 0 {
		t.Errorf("sign-out: %d, cookies %v", res.StatusCode, b.Jar.Cookies(home))
	}
	b.Jar.SetCookies(home, stolen)
	if res = f.send(b, "GET", "/api/v1/me", ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a copied cookie still works after sign-out: %d", res.StatusCode)
	}
}

func TestS12_SessionCookieIsNewAndOnlyItsHashIsStored(t *testing.T) {
	f := newFixture(t)
	b := f.browser()
	home, _ := url.Parse(consoleURL)
	planted, plantedHash := newSession()
	b.Jar.SetCookies(home, []*http.Cookie{{Name: sessionCookie, Value: planted, Path: "/", Secure: true}})
	f.store.sessions[plantedHash] = acmeViewer

	login := f.send(b, "GET", "/auth/login", "")
	flow := cookieNamed(login, flowCookie)
	res := f.send(b, "GET", f.begin(b).String(), "")
	c := cookieNamed(res, sessionCookie)
	if flow == nil || c == nil {
		t.Fatalf("cookies: %v, %v", login.Cookies(), res.Cookies())
	}
	for _, c := range []*http.Cookie{flow, c} {
		if !strings.HasPrefix(c.Name, "__Host-") || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
			t.Errorf("weak cookie: %s", c.Raw)
		}
	}
	if flow.MaxAge != 600 || c.MaxAge != int(SessionMax.Seconds()) {
		t.Errorf("lifetimes: %d and %d", flow.MaxAge, c.MaxAge)
	}
	if gone := cookieNamed(res, flowCookie); gone == nil || gone.MaxAge >= 0 {
		t.Errorf("the sign-in cookie was kept: %v", gone)
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) != 32 || c.Value == planted {
		t.Fatalf("session value: %d bytes, planted: %v", len(raw), c.Value == planted)
	}
	if _, ok := f.store.sessions[sha256.Sum256(raw)]; !ok || len(f.store.sessions) != 1 {
		t.Errorf("want exactly the hash of the new session, and the old one ended: %d stored", len(f.store.sessions))
	}
	if strings.Contains(f.logs.String(), c.Value) {
		t.Error("the log holds the session")
	}
	second := f.browser()
	if again := cookieNamed(f.send(second, "GET", f.begin(second).String(), ""), sessionCookie); again.Value == c.Value {
		t.Error("two sign-ins got the same session")
	}
}

func TestS12_SessionCookieMustBeWellFormed(t *testing.T) {
	f := newFixture(t)
	good := f.session(acmeAdmin)
	for name, cookie := range map[string]string{
		"twice": good + "; " + f.session(globex), "cut": good[:len(good)-2], "unknown": sessionCookie + "=" + strings.Repeat("A", 43),
		"wrong name": strings.TrimPrefix(good, "__Host-"), "empty": sessionCookie + "=",
	} {
		if res := f.send(f.browser(), "GET", "/api/v1/me", "", "Cookie", cookie); res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	if res := f.send(f.browser(), "GET", "/api/v1/me", "", "Cookie", good); res.StatusCode != http.StatusOK {
		t.Errorf("good cookie: %d", res.StatusCode)
	}
	// A bug in the store must not become a query without a tenant.
	if res := f.api(Principal{UserID: "usr_9", Role: Admin}, "GET", "/routes", ""); res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("no tenant: %d", res.StatusCode)
	}
}

func TestS12_ProviderMayBeDownAtStart(t *testing.T) {
	f := newFixture(t)
	f.idp.down = true
	b := f.browser()
	if res := f.send(b, "GET", "/auth/login", ""); res.Header.Get("Location") != "/signin?error=failed" {
		t.Fatalf("while down: %d %v", res.StatusCode, res.Header)
	}
	f.idp.down = false
	if res := f.send(b, "GET", f.begin(b).String(), ""); res.Header.Get("Location") != "/" {
		t.Errorf("after it came back: %v", res.Header)
	}
}

func TestS12_SettingsAreChecked(t *testing.T) {
	good := Config{URL: consoleURL, Issuer: "https://id.example.com", ClientID: "c", ClientSecret: "s"}
	for name, change := range map[string]func(*Config){
		"plain http URL":    func(c *Config) { c.URL = "http://console.example.com" },
		"URL with a path":   func(c *Config) { c.URL += "/admin" },
		"no URL":            func(c *Config) { c.URL = "" },
		"plain http issuer": func(c *Config) { c.Issuer = "http://id.example.com" },
		"look-alike issuer": func(c *Config) { c.Issuer = "http://127.0.0.1.example.com" },
		"issuer with user":  func(c *Config) { c.Issuer = "https://a:b@id.example.com" },
		"no client ID":      func(c *Config) { c.ClientID = "" },
		"no client secret":  func(c *Config) { c.ClientSecret = "" },
	} {
		c := good
		change(&c)
		if _, err := New(t.Context(), c, newFakeStore(), nil); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := New(t.Context(), good, newFakeStore(), nil); err != nil {
		t.Errorf("good settings: %v", err)
	}
}
