// Command sampleissuer is a token issuer for local demos and tests. It gives a
// token to anyone who asks, so it refuses to listen anywhere but loopback.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

const (
	keyID      = "local-1"
	defaultTTL = 5 * time.Minute
	maxTTL     = time.Hour
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9443", "loopback address to listen on")
	caFile := flag.String("ca-out", "tmp/issuer-ca.pem", "where to write the certificate that clients must trust")
	flag.Parse()
	if err := run(*addr, *caFile); err != nil {
		fmt.Fprintln(os.Stderr, "sampleissuer:", err)
		os.Exit(1)
	}
}

func run(addr, caFile string) error {
	if err := config.CheckListen(addr); err != nil {
		return err
	}
	cert, caPEM, err := selfSigned()
	if err != nil {
		return err
	}
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{
		Addr: addr, Handler: newHandler("https://"+addr+"/", key),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
	}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	slog.Info("sample issuer listening; anyone who can reach it gets a token", "addr", addr)
	if err := srv.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// newHandler serves GET /keys and POST /token (client_id, audience, scope, ttl).
func newHandler(issuer string, key *ecdsa.PrivateKey) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		raw, err := key.PublicKey.Bytes() // 0x04 || X || Y
		if err != nil {
			http.Error(w, "cannot encode key", http.StatusInternalServerError)
			return
		}
		b64 := base64.RawURLEncoding.EncodeToString
		writeJSON(w, map[string]any{"keys": []any{map[string]string{
			"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": keyID, "x": b64(raw[1:33]), "y": b64(raw[33:]),
		}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		ttl := defaultTTL
		if v := r.PostFormValue("ttl"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d.Abs() > maxTTL { // below zero: a token that has expired, for tests
				http.Error(w, "ttl must be a duration from -1h to 1h", http.StatusBadRequest)
				return
			}
			ttl = d
		}
		clientID, audience := r.PostFormValue("client_id"), r.PostFormValue("audience")
		if clientID == "" || audience == "" {
			http.Error(w, "client_id and audience are required", http.StatusBadRequest)
			return
		}
		now := time.Now()
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss": issuer, "aud": audience, "sub": clientID, "client_id": clientID, "scope": r.PostFormValue("scope"),
			"iat": now.Unix(), "exp": now.Add(ttl).Unix(), "jti": rand.Text(),
		})
		tok.Header["typ"], tok.Header["kid"] = "at+jwt", keyID
		signed, err := tok.SignedString(key)
		if err != nil {
			http.Error(w, "cannot sign", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"access_token": signed, "token_type": "Bearer", "expires_in": int(ttl.Seconds())})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

// selfSigned makes a certificate for loopback that lasts one day.
func selfSigned() (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "local sample issuer"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true,
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}
