package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/token"
)

// The gateway's own verifier must accept what this issuer signs.
func TestIssuedTokenIsAccepted(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newHandler("https://issuer.test/", key))
	defer srv.Close()
	res, err := http.PostForm(srv.URL+"/token", url.Values{"client_id": {"partner-1"}, "audience": {"orders-api"}, "scope": {"orders:read"}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	tenant := config.Tenant{ID: "acme", Issuer: &config.Issuer{
		URL: "https://issuer.test/", JWKSURL: srv.URL + "/keys", Audience: "orders-api", Algorithms: []string{"ES256"},
	}}
	c, err := token.NewVerifier(srv.Client(), slog.New(slog.DiscardHandler)).Verify(t.Context(), tenant, out.AccessToken)
	if err != nil || c.ID != "partner-1" || !c.HasScopes([]string{"orders:read"}) {
		t.Fatalf("%+v, %v", c, err)
	}
}

func TestRefusesToListenBeyondLoopback(t *testing.T) {
	if err := run("0.0.0.0:0", t.TempDir()+"/ca.pem"); err == nil {
		t.Fatal("listened on every interface")
	}
}
