package console

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func testPages() fstest.MapFS {
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	return fstest.MapFS{
		"index.html":               file(`<html><script src="/_next/static/a.js" async=""></script><script>one()</script><SCRIPT id="x">two()` + "\n" + `</SCRIPT></html>`),
		"routes.html":              file(`<html>routes<script>three()</script></html>`),
		"routes.txt":               file(`0:data`),
		"routes/__next._tree.txt":  file(`tree`),
		"404.html":                 file(`<html>not here</html>`),
		"_next/static/a.js":        file(`a()`),
		"_next/static/f.woff2":     file(`font`),
		".env":                     file(`hidden`),
		"_next/static/.secret/key": file(`hidden`),
	}
}

func directive(policy, name string) string {
	for d := range strings.SplitSeq(policy, "; ") {
		if rest, ok := strings.CutPrefix(d, name+" "); ok {
			return rest
		}
	}
	return ""
}

func TestS12_PagesHaveAStrictPolicy(t *testing.T) {
	f := newFixtureWith(t, testPages())
	b := f.browser()
	hash := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	}
	index := f.send(b, "GET", "/", "").Header.Get("Content-Security-Policy")
	if got, want := directive(index, "script-src"), "'self' "+hash("one()")+" "+hash("two()\n"); got != want {
		t.Errorf("script-src %s\nwant       %s", got, want)
	}
	routes := f.send(b, "GET", "/routes", "").Header.Get("Content-Security-Policy")
	if got, want := directive(routes, "script-src"), "'self' "+hash("three()"); got != want {
		t.Errorf("another page's script-src %s\nwant %s", got, want)
	}
	for name, want := range map[string]string{
		"default-src": "'none'", "connect-src": "'self'", "frame-ancestors": "'none'", "base-uri": "'none'", "form-action": "'self'",
	} {
		if got := directive(index, name); got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
	cookie := f.session(acmeAdmin)
	for _, path := range []string{"/", "/routes", "/missing", "/_next/static/a.js", "/api/v1/me", "/api/v1/none", "/healthz", "/auth/login"} {
		res := f.send(b, "GET", path, "", "Cookie", cookie)
		h := res.Header
		csp := h.Get("Content-Security-Policy")
		if directive(csp, "default-src") != "'none'" || directive(csp, "frame-ancestors") != "'none'" ||
			strings.Contains(csp, "unsafe-eval") || strings.Contains(directive(csp, "script-src"), "unsafe") {
			t.Errorf("%s: policy %q", path, csp)
		}
		if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "same-origin" || h.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: headers %v", path, h)
		}
		if h.Get("Strict-Transport-Security") != "" {
			t.Errorf("%s: Strict-Transport-Security on plain http", path)
		}
	}
	f.serve(Config{URL: "https://console.example.com", Issuer: f.idp.URL, ClientID: "c", ClientSecret: "s"})
	res := f.send(b, "GET", "/api/v1/me", "", "Host", "Console.example.com:443")
	if res.StatusCode != http.StatusUnauthorized || res.Header.Get("Strict-Transport-Security") == "" {
		t.Errorf("https: %d %v", res.StatusCode, res.Header)
	}
}

func TestS27_StaticFiles(t *testing.T) {
	f := newFixtureWith(t, testPages())
	b := f.browser()
	for _, tc := range []struct {
		path      string
		status    int
		body      string
		mediaType string
		caching   string
	}{
		{"/", 200, "one()", "text/html; charset=utf-8", "no-cache"},
		{"/routes", 200, "routes", "text/html; charset=utf-8", "no-cache"},
		{"/routes?_rsc=1", 200, "routes", "text/html; charset=utf-8", "no-cache"},
		{"/routes.txt", 200, "0:data", "text/plain; charset=utf-8", "no-cache"},
		{"/routes/__next._tree.txt", 200, "tree", "text/plain; charset=utf-8", "no-cache"},
		{"/_next/static/a.js", 200, "a()", "text/javascript; charset=utf-8", "public, max-age=31536000, immutable"},
		{"/_next/static/f.woff2", 200, "font", "font/woff2", "public, max-age=31536000, immutable"},
		{"/_next/static/", 404, "not here", "text/html; charset=utf-8", "no-cache"},
		{"/_next/static", 404, "not here", "text/html; charset=utf-8", "no-cache"},
		{"/_next/static/gone.js", 404, "not here", "text/html; charset=utf-8", "no-cache"},
		{"/.env", 404, "not here", "text/html; charset=utf-8", "no-cache"},
		{"/_next/static/.secret/key", 404, "not here", "text/html; charset=utf-8", "no-cache"},
		{"/%2e%2e/console.go", 404, "not here", "text/html; charset=utf-8", "no-cache"},
		{"/..%2f..%2fetc%2fpasswd", 404, "not here", "text/html; charset=utf-8", "no-cache"},
		{"/routes.html%00.js", 404, "not here", "text/html; charset=utf-8", "no-cache"},
	} {
		res := f.send(b, "GET", tc.path, "")
		if res.StatusCode >= 300 && res.StatusCode < 400 { // the mux cleaned the path
			res = f.send(b, "GET", res.Header.Get("Location"), "")
		}
		if res.StatusCode != tc.status || !strings.Contains(res.body, tc.body) || res.Header.Get("Content-Type") != tc.mediaType || res.Header.Get("Cache-Control") != tc.caching {
			t.Errorf("%s: %d %q %q %q", tc.path, res.StatusCode, res.body, res.Header.Get("Content-Type"), res.Header.Get("Cache-Control"))
		}
	}
	tag := f.send(b, "GET", "/routes", "").Header.Get("Etag")
	if res := f.send(b, "GET", "/routes", "", "If-None-Match", tag); res.StatusCode != http.StatusNotModified {
		t.Errorf("same version: %d", res.StatusCode)
	}
	if res := f.send(b, "POST", "/routes", ""); res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST to a page: %d", res.StatusCode)
	}
	bare := newFixture(t)
	if res := bare.send(bare.browser(), "GET", "/", ""); res.StatusCode != http.StatusNotFound || res.code() != "not_found" {
		t.Errorf("without pages: %d %s", res.StatusCode, res.body)
	}
}

func TestS27_StaticFolderIsRead(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	for name, text := range map[string]string{filepath.Join(dir, "index.html"): "home", outside: "secret"} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	p, err := loadPages(t.Context(), os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	if p.files["/index.html"] == nil || p.files["/link.txt"] != nil {
		t.Errorf("files: %v", p.files)
	}
	if _, err := loadPages(t.Context(), fstest.MapFS{"a.txt": {}}); err == nil {
		t.Error("a folder without index.html was accepted")
	}
}
