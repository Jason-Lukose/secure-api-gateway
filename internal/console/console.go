package console

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
	"github.com/Jason-Lukose/secure-api-gateway/internal/ratelimit"
)

// Config holds the console's settings.
type Config struct {
	URL          string // public address of the console, such as http://localhost:8090; no path
	Issuer       string // OpenID Connect issuer; https, or http on loopback
	ClientID     string
	ClientSecret string
	Static       fs.FS // the exported pages, read once by New; nil: the API only
}

type app struct {
	store    Store
	log      *slog.Logger
	origin   string // such as https://console.example.com
	host     string // as in the Host header, without a default port
	scheme   string
	provider *provider
	// callbacks limits sign-ins by address, in memory: one console runs at a time.
	callbacks *ratelimit.Limiter
	pages     *pages // nil: the API only
	sameSite  *http.CrossOriginProtection
	mux       *http.ServeMux
}

// New returns the console. It does not contact the identity provider: that
// happens at the first sign-in, and again until it works. ctx bounds the start only.
func New(ctx context.Context, cfg Config, st Store, log *slog.Logger) (http.Handler, error) {
	u, err := parseOrigin(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("console URL: %w", err)
	}
	s := &app{
		store: st, log: log, scheme: u.Scheme, host: plainHost(u.Scheme, u.Host),
		sameSite: http.NewCrossOriginProtection(), callbacks: ratelimit.New(nil, 0),
	}
	s.origin = u.Scheme + "://" + s.host
	if s.provider, err = newProvider(cfg, s.origin+"/auth/callback"); err != nil {
		return nil, err
	}
	if cfg.Static != nil {
		if s.pages, err = loadPages(ctx, cfg.Static); err != nil {
			return nil, fmt.Errorf("console pages: %w", err)
		}
	}
	s.mux = s.routes()
	return s, nil
}

func (s *app) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /auth/login", s.login)
	mux.HandleFunc("GET /auth/callback", s.callback)
	mux.HandleFunc("POST /auth/logout", s.logout)
	for path, method := range map[string]string{
		"/auth/login": http.MethodGet, "/auth/callback": http.MethodGet, "/auth/logout": http.MethodPost, "/healthz": http.MethodGet,
	} {
		mux.HandleFunc(path, wrongMethod(method))
	}
	mux.HandleFunc("/auth/", func(w http.ResponseWriter, _ *http.Request) { write(w, errNotFound) })
	s.mountAPI(mux)
	mux.HandleFunc("/", s.page)
	return mux
}

func (s *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'") // pages replace it
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	// Not no-referrer: browsers would then send "Origin: null" with the sign-out form.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store") // static files replace it
	if s.scheme == "https" {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}

	health := r.Method == http.MethodGet && r.URL.Path == "/healthz" // probes use other host names
	if !health && plainHost(s.scheme, r.Host) != s.host {
		// Another name that points at us (DNS rebinding) would count as same-origin.
		observe.SetReason(r.Context(), "wrong host")
		write(w, &problem{http.StatusForbidden, apierr.CodeForbidden, "This is not the console's address."})
		return
	}
	if err := s.crossSite(r); err != nil {
		observe.SetReason(r.Context(), "cross-site request")
		write(w, &problem{http.StatusForbidden, apierr.CodeForbidden, "This request must come from the console's own pages."})
		return
	}
	s.mux.ServeHTTP(w, r)
}

// crossSite refuses changes that another site started (T-46). The standard check
// compares host names only, so we also compare the scheme and port of Origin.
func (s *app) crossSite(r *http.Request) error {
	if err := s.sameSite.Check(r); err != nil {
		return err
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return nil
	}
	for _, o := range r.Header.Values("Origin") {
		if o != s.origin {
			return errors.New("origin does not match")
		}
	}
	return nil
}

func wrongMethod(allow string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", allow)
		write(w, &problem{http.StatusMethodNotAllowed, apierr.CodeMethod, "This path does not support that method."})
	}
}

// parseOrigin accepts https, or http on this machine, with nothing after the host.
func parseOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("not a valid URL")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return nil, errors.New("must not have a path, query, or fragment")
	}
	return u, checkSecure(u)
}

// checkSecure requires https, except on loopback.
func checkSecure(u *url.URL) error {
	if u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return errors.New("must be an absolute URL without a user name")
	}
	if u.Scheme == "https" || (u.Scheme == "http" && loopback(u.Hostname())) {
		return nil
	}
	return errors.New("must use https, or http on a loopback address")
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// plainHost lower-cases a Host value and drops the scheme's default port, as
// browsers do.
func plainHost(scheme, host string) string {
	host = strings.ToLower(host)
	port := map[string]string{"http": "80", "https": "443"}[scheme]
	if h, p, err := net.SplitHostPort(host); err == nil && p == port {
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	return host
}
