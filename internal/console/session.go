package console

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
)

const (
	sessionCookie = "__Host-session"
	storeTimeout  = 5 * time.Second
)

// newSession returns 256 random bits for the cookie, and the hash for the store.
func newSession() (value string, hash [32]byte) {
	var b [32]byte
	_, _ = rand.Read(b[:]) // never fails: it ends the program instead
	return base64.RawURLEncoding.EncodeToString(b[:]), sha256.Sum256(b[:])
}

// sessionHash reads the cookie. Two cookies with the name mean someone interfered.
func sessionHash(r *http.Request) (hash [32]byte, ok bool) {
	cookies := r.CookiesNamed(sessionCookie)
	if len(cookies) != 1 {
		return hash, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(cookies[0].Value)
	if err != nil || len(b) != 32 {
		return hash, false
	}
	return sha256.Sum256(b), true
}

// setCookie sets a cookie that scripts cannot read and that only this exact host
// gets. SameSite must be Lax: with Strict, browsers would leave the cookies out when
// they come back from the identity provider. An empty value deletes the cookie.
func setCookie(w http.ResponseWriter, name, value string, age time.Duration) {
	c := &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: int(age.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	}
	if value == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

// principal returns who is signed in. Without a live session it is errNotSignedIn.
func (s *app) principal(r *http.Request) (Principal, error) {
	hash, ok := sessionHash(r)
	if !ok {
		return Principal{}, errNotSignedIn
	}
	ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
	defer cancel()
	p, err := s.store.Session(ctx, hash)
	if err != nil {
		return Principal{}, err
	}
	if p.Tenant == "" || p.UserID == "" { // an empty tenant must never reach a query
		return Principal{}, errors.New("the store returned a session without a tenant or user")
	}
	observe.SetClient(r.Context(), p.UserID, "session", "")
	return p, nil
}

func (s *app) logout(w http.ResponseWriter, r *http.Request) {
	if hash, ok := sessionHash(r); ok {
		ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
		defer cancel()
		if err := s.store.SignOut(ctx, hash); err != nil && !errors.Is(err, ErrNoSession) {
			// Keep the cookie: without it, nobody could end this session any more.
			s.fail(w, r, err)
			return
		}
	}
	setCookie(w, sessionCookie, "", 0)
	w.WriteHeader(http.StatusNoContent)
}
