package console

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
	"github.com/Jason-Lukose/secure-api-gateway/internal/ratelimit"
	"github.com/Jason-Lukose/secure-api-gateway/internal/server"
)

const (
	flowCookie      = "__Host-signin"
	flowLifetime    = 10 * time.Minute
	providerTimeout = 10 * time.Second
	maxProviderBody = 1 << 20
	maxCallbacks    = 16 // sign-ins that may talk to the provider at once
	maxClaim        = 255
)

// callbackLimit is for one address. Finishing a sign-in needs one of the few slots,
// which one visitor could otherwise keep busy for everyone (T-87).
var callbackLimit = config.RateLimit{PerMinute: 30, Burst: 10}

// provider talks to the identity provider.
type provider struct {
	issuer   string
	oauth    oauth2.Config // without endpoints
	client   *http.Client
	slots    chan struct{}
	group    singleflight.Group
	verified atomic.Pointer[discovered]
}

// discovered is what the provider's discovery document tells us.
type discovered struct {
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
}

func newProvider(cfg Config, callback string) (*provider, error) {
	u, err := url.Parse(cfg.Issuer)
	if err != nil {
		return nil, errors.New("OpenID Connect issuer: not a valid URL")
	}
	if err := checkSecure(u); err != nil {
		return nil, fmt.Errorf("OpenID Connect issuer: %w", err)
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, errors.New("OpenID Connect client ID and secret are required")
	}
	return &provider{
		issuer: cfg.Issuer,
		oauth: oauth2.Config{
			ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, RedirectURL: callback,
			Scopes: []string{oidc.ScopeOpenID, oidc.ScopeEmail},
		},
		client: &http.Client{
			Timeout:   providerTimeout,
			Transport: cappedTransport{&http.Transport{TLSHandshakeTimeout: providerTimeout, MaxIdleConnsPerHost: 2, IdleConnTimeout: time.Minute}},
			// A redirect could take the code and our secret somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("the provider sent a redirect") },
		},
		slots: make(chan struct{}, maxCallbacks),
	}, nil
}

// cappedTransport limits what we read of an answer.
type cappedTransport struct{ next http.RoundTripper }

func (t cappedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := t.next.RoundTrip(r)
	if err == nil {
		res.Body = http.MaxBytesReader(nil, res.Body, maxProviderBody)
	}
	return res, err
}

// discover returns the provider's endpoints. Success is kept until the program
// ends; a failure is not, so the next sign-in tries again.
func (p *provider) discover(ctx context.Context) (*discovered, error) {
	if d := p.verified.Load(); d != nil {
		return d, nil
	}
	ch := p.group.DoChan("", func() (any, error) {
		// Not the caller's context: others wait for this too.
		ctx, cancel := context.WithTimeout(oidc.ClientContext(context.Background(), p.client), providerTimeout)
		defer cancel()
		found, err := oidc.NewProvider(ctx, p.issuer)
		if err != nil {
			return nil, fmt.Errorf("discovery: %w", err)
		}
		var keys struct {
			URL string `json:"jwks_uri"`
		}
		if err := found.Claims(&keys); err != nil {
			return nil, fmt.Errorf("discovery: %w", err)
		}
		d := &discovered{oauth: p.oauth}
		d.oauth.Endpoint = found.Endpoint()
		// Fixed, because trying both ways would send the code twice.
		d.oauth.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
		for _, raw := range []string{d.oauth.Endpoint.AuthURL, d.oauth.Endpoint.TokenURL, keys.URL} {
			u, err := url.Parse(raw)
			if err != nil {
				return nil, errors.New("discovery: an endpoint is not a valid URL")
			}
			if err := checkSecure(u); err != nil {
				return nil, fmt.Errorf("discovery: endpoint %w", err)
			}
		}
		d.verifier = found.Verifier(&oidc.Config{ClientID: p.oauth.ClientID, SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256}})
		p.verified.Store(d)
		return d, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*discovered), nil
	}
}

// login sends the browser to the provider. The cookie ties the answer to this
// browser; a second tab replaces it, so only the latest attempt can finish.
func (s *app) login(w http.ResponseWriter, r *http.Request) {
	d, err := s.provider.discover(r.Context())
	if err != nil {
		s.refuse(w, r, "failed", err)
		return
	}
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	setCookie(w, flowCookie, state+"."+nonce+"."+verifier, flowLifetime)
	// Without select_account, someone signed in to the wrong account at the
	// provider would be sent back with it again and again.
	http.Redirect(w, r, d.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("prompt", "select_account")), http.StatusSeeOther)
}

func (s *app) callback(w http.ResponseWriter, r *http.Request) {
	setCookie(w, flowCookie, "", 0) // each attempt counts once
	who, err := s.identify(r)
	if err != nil {
		s.refuse(w, r, "failed", err)
		return
	}
	// Always a new session, so one that an attacker planted is worth nothing.
	value, hash := newSession()
	ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
	defer cancel()
	p, err := s.store.SignIn(ctx, who, hash)
	switch {
	case errors.Is(err, ErrNotInvited):
		s.refuse(w, r, "not_invited", err)
		return
	case err != nil:
		s.refuse(w, r, "failed", fmt.Errorf("store: %w", err))
		return
	}
	if old, ok := sessionHash(r); ok {
		if err := s.store.SignOut(ctx, old); err != nil && !errors.Is(err, ErrNoSession) {
			s.logError(r, "previous session was not ended", err)
		}
	}
	setCookie(w, sessionCookie, value, SessionMax)
	observe.SetClient(r.Context(), p.UserID, "session", "")
	s.log.LogAttrs(r.Context(), slog.LevelInfo, "signed in",
		slog.String("request_id", observe.RequestID(r.Context())), slog.String("tenant", p.Tenant), slog.String("user", p.UserID))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// identify finishes the flow and returns who the provider vouches for. Its errors
// are for the log and hold no token or code.
func (s *app) identify(r *http.Request) (Login, error) {
	cookies := r.CookiesNamed(flowCookie)
	if len(cookies) != 1 {
		return Login{}, errors.New("no sign-in was started in this browser, or it took too long")
	}
	parts := strings.Split(cookies[0].Value, ".")
	if len(parts) != 3 || slices.Contains(parts, "") {
		return Login{}, errors.New("malformed sign-in cookie")
	}
	state, nonce, verifier := parts[0], parts[1], parts[2]
	q := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
		return Login{}, errors.New("wrong state")
	}
	if e := q.Get("error"); e != "" {
		return Login{}, fmt.Errorf("the provider answered %.64q", e)
	}
	if q.Get("code") == "" {
		return Login{}, errors.New("no code")
	}

	visitor := ratelimit.Key{Route: "/auth/callback", Subject: server.CallerGroup(r.RemoteAddr)}
	if d, err := s.callbacks.Allow(r.Context(), visitor, callbackLimit, config.RedisDownLocal, false); err != nil || !d.Allowed {
		return Login{}, errors.New("too many sign-ins from this address")
	}
	select {
	case s.provider.slots <- struct{}{}:
		defer func() { <-s.provider.slots }()
	default:
		return Login{}, errors.New("too many sign-ins at once")
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(r.Context(), s.provider.client), 2*providerTimeout)
	defer cancel()
	d, err := s.provider.discover(ctx)
	if err != nil {
		return Login{}, err
	}
	token, err := d.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(verifier))
	var refused *oauth2.RetrieveError
	if errors.As(err, &refused) { // its text holds the whole answer
		return Login{}, fmt.Errorf("token request refused: %.64q", refused.ErrorCode)
	} else if err != nil {
		return Login{}, fmt.Errorf("token request: %w", err)
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return Login{}, errors.New("the provider sent no ID token")
	}
	return s.provider.check(ctx, d, raw, nonce)
}

// check verifies the ID token (T-68).
func (p *provider) check(ctx context.Context, d *discovered, raw, nonce string) (Login, error) {
	id, err := d.verifier.Verify(ctx, raw) // signature, algorithm, issuer, audience, expiry
	if err != nil {
		return Login{}, fmt.Errorf("ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(nonce)) != 1 {
		return Login{}, errors.New("ID token: wrong nonce")
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Party         string `json:"azp"`
	}
	if err := id.Claims(&claims); err != nil {
		return Login{}, fmt.Errorf("ID token claims: %w", err)
	}
	switch {
	case len(id.Audience) > 1 && claims.Party != p.oauth.ClientID:
		return Login{}, errors.New("ID token: made for another client")
	case id.Subject == "" || len(id.Subject) > maxClaim:
		return Login{}, errors.New("ID token: no usable subject")
	case !claims.EmailVerified:
		return Login{}, errors.New("ID token: the email address is not verified")
	case !validEmail(claims.Email):
		return Login{}, errors.New("ID token: no usable email address")
	}
	return Login{Issuer: p.issuer, Subject: id.Subject, Email: strings.ToLower(claims.Email)}, nil
}

// validEmail allows visible ASCII only: some other letters turn into ASCII ones in
// lower case (the Kelvin sign becomes "k"), which would match someone else's address.
func validEmail(s string) bool {
	return len(s) <= maxClaim && strings.Contains(s, "@") &&
		!strings.ContainsFunc(s, func(c rune) bool { return c <= ' ' || c > '~' })
}

// refuse sends the browser back to the sign-in page. Only the log gets the reason.
func (s *app) refuse(w http.ResponseWriter, r *http.Request, code string, reason error) {
	s.log.LogAttrs(r.Context(), slog.LevelWarn, "sign-in refused",
		slog.String("request_id", observe.RequestID(r.Context())), slog.String("reason", fmt.Sprintf("%.500s", reason.Error())))
	http.Redirect(w, r, "/signin?error="+code, http.StatusSeeOther)
}
