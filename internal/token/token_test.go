package token

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
)

var (
	rsaKey   = must(rsa.GenerateKey(rand.Reader, 2048))
	otherRSA = must(rsa.GenerateKey(rand.Reader, 2048))
	ecKey    = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func rsaJWK(kid string, k *rsa.PublicKey) map[string]any {
	return map[string]any{"kty": "RSA", "kid": kid, "use": "sig", "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
}

func ecJWK(kid string, k *ecdsa.PublicKey) map[string]any {
	raw := must(k.Bytes()) // 0x04 || X || Y
	return map[string]any{"kty": "EC", "crv": "P-256", "kid": kid, "x": b64(raw[1:33]), "y": b64(raw[33:])}
}

// issuer is a fake key server that answers without a network.
type issuer struct {
	mu      sync.Mutex
	keys    []map[string]any
	fail    bool
	delay   time.Duration
	fetches atomic.Int32
	urls    []string
	status  int // 0 means 200
}

func (s *issuer) RoundTrip(r *http.Request) (*http.Response, error) {
	s.fetches.Add(1)
	s.mu.Lock()
	s.urls = append(s.urls, r.URL.String())
	fail, delay, status := s.fail, s.delay, max(s.status, 0)
	if status == 0 {
		status = 200
	}
	body := must(json.Marshal(map[string]any{"keys": s.keys}))
	s.mu.Unlock()
	time.Sleep(delay)
	if fail {
		return nil, errors.New("key server is down")
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(string(body))), Request: r}, nil
}

func (s *issuer) set(f func()) { s.mu.Lock(); defer s.mu.Unlock(); f() }

func setup() (*Verifier, *issuer, config.Tenant) {
	s := &issuer{keys: []map[string]any{rsaJWK("k1", &rsaKey.PublicKey), ecJWK("e1", &ecKey.PublicKey)}}
	t := config.Tenant{ID: "acme", Issuer: &config.Issuer{
		URL: "https://issuer.acme.test/", JWKSURL: "https://issuer.acme.test/keys", Audience: "orders-api", Algorithms: []string{"RS256", "ES256"},
	}}
	return NewVerifier(&http.Client{Transport: s}, slog.New(slog.DiscardHandler)), s, t
}

func goodClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"iss": "https://issuer.acme.test/", "aud": "orders-api", "exp": time.Now().Add(time.Minute).Unix(),
		"client_id": "partner-1", "scope": "orders:read orders:write",
	}
}

type edit struct {
	header map[string]any // nil value deletes
	claims map[string]any
	method jwt.SigningMethod
	key    any
}

func sign(e edit) string {
	if e.method == nil {
		e.method, e.key = jwt.SigningMethodRS256, rsaKey
	}
	c := goodClaims()
	apply(c, e.claims)
	tok := jwt.NewWithClaims(e.method, c)
	tok.Header["typ"], tok.Header["kid"] = "at+jwt", "k1"
	apply(tok.Header, e.header)
	return must(tok.SignedString(e.key))
}

func apply(dst, changes map[string]any) {
	maps.Copy(dst, changes)
	maps.DeleteFunc(dst, func(_ string, v any) bool { return v == nil })
}

func wantInvalid(t *testing.T, v *Verifier, tenant config.Tenant, raw string) {
	t.Helper()
	c, err := v.Verify(t.Context(), tenant, raw)
	if !errors.Is(err, identity.ErrInvalid) || errors.Is(err, identity.ErrUnavailable) || c.ID != "" {
		t.Errorf("client %+v, error %v; want ErrInvalid", c, err)
	}
}

func TestS08_ValidTokens(t *testing.T) {
	v, _, tenant := setup()
	for name, raw := range map[string]string{
		"RS256":           sign(edit{}),
		"ES256":           sign(edit{method: jwt.SigningMethodES256, key: ecKey, header: map[string]any{"kid": "e1"}}),
		"long typ":        sign(edit{header: map[string]any{"typ": "application/at+JWT"}}),
		"several aud":     sign(edit{claims: map[string]any{"aud": []string{"x", "orders-api"}}}),
		"slightly behind": sign(edit{claims: map[string]any{"exp": time.Now().Add(-10 * time.Second).Unix()}}),
	} {
		c, err := v.Verify(t.Context(), tenant, raw)
		if err != nil || c.Tenant != "acme" || c.ID != "partner-1" || !slices.Equal(c.Scopes, []string{"orders:read", "orders:write"}) {
			t.Errorf("%s: %+v, %v", name, c, err)
		}
	}
}

func TestS08_AlteredTokenRejected(t *testing.T) {
	v, _, tenant := setup()
	good := strings.Split(sign(edit{}), ".")
	richer := goodClaims()
	richer["scope"] = "admin"
	payload := b64(must(json.Marshal(richer)))
	flipped := []byte(good[2])
	flipped[10] ^= 1
	for name, raw := range map[string]string{
		"payload":         good[0] + "." + payload + "." + good[2],
		"signature":       good[0] + "." + good[1] + "." + string(flipped),
		"no signature":    good[0] + "." + good[1] + ".",
		"signed by other": sign(edit{method: jwt.SigningMethodRS256, key: otherRSA}),
		"garbage":         "a.b.c",
		"empty":           "",
		"too long":        strings.Repeat("a", maxTokenBytes+1),
	} {
		t.Run(name, func(t *testing.T) { wantInvalid(t, v, tenant, raw) })
	}
}

func TestS08_AlgorithmConfusionRejected(t *testing.T) {
	v, _, tenant := setup()
	// Attackers try each public form of the key as an HMAC secret.
	der := must(x509.MarshalPKIXPublicKey(&rsaKey.PublicKey))
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	for name, raw := range map[string]string{
		"none":                 sign(edit{method: jwt.SigningMethodNone, key: jwt.UnsafeAllowNoneSignatureType}),
		"HS256 with PEM":       sign(edit{method: jwt.SigningMethodHS256, key: pemKey}),
		"HS256 with DER":       sign(edit{method: jwt.SigningMethodHS256, key: der}),
		"HS256 with modulus":   sign(edit{method: jwt.SigningMethodHS256, key: rsaKey.N.Bytes()}),
		"RS512 not configured": sign(edit{method: jwt.SigningMethodRS512, key: rsaKey}),
		"RS256 on an EC key":   sign(edit{header: map[string]any{"kid": "e1"}}),
	} {
		t.Run(name, func(t *testing.T) { wantInvalid(t, v, tenant, raw) })
	}
}

func TestS08_KeyRestrictedToItsAlgorithm(t *testing.T) {
	v, s, tenant := setup()
	tenant.Issuer.Algorithms = []string{"RS256", "PS256"}
	s.keys[0]["alg"] = "RS256"
	wantInvalid(t, v, tenant, sign(edit{method: jwt.SigningMethodPS256, key: crypto.Signer(rsaKey)}))
}

func TestS08_TimeClaims(t *testing.T) {
	v, _, tenant := setup()
	for name, c := range map[string]map[string]any{
		"expired":       {"exp": time.Now().Add(-31 * time.Second).Unix()},
		"no expiry":     {"exp": nil},
		"zero expiry":   {"exp": 0},
		"text expiry":   {"exp": "tomorrow"},
		"not yet valid": {"nbf": time.Now().Add(time.Minute).Unix()},
	} {
		t.Run(name, func(t *testing.T) { wantInvalid(t, v, tenant, sign(edit{claims: c})) })
	}
}

func TestS08_WrongIssuerAudienceOrType(t *testing.T) {
	v, _, tenant := setup()
	for name, e := range map[string]edit{
		"other issuer":         {claims: map[string]any{"iss": "https://evil.test/"}},
		"issuer without slash": {claims: map[string]any{"iss": "https://issuer.acme.test"}},
		"no issuer":            {claims: map[string]any{"iss": nil}},
		"other audience":       {claims: map[string]any{"aud": "billing-api"}},
		"no audience":          {claims: map[string]any{"aud": nil}},
		"ID token type":        {header: map[string]any{"typ": "JWT"}},
		"no type":              {header: map[string]any{"typ": nil}},
		"critical extension":   {header: map[string]any{"crit": []string{"exp"}}},
	} {
		t.Run(name, func(t *testing.T) { wantInvalid(t, v, tenant, sign(e)) })
	}
	tenant.Issuer.AllowPlainJWTType = true
	if _, err := v.Verify(t.Context(), tenant, sign(edit{header: map[string]any{"typ": "JWT"}})); err != nil {
		t.Errorf("opt-out: %v", err)
	}
}

func TestS08_TokenCannotChooseItsKey(t *testing.T) {
	v, s, tenant := setup()
	for name, h := range map[string]map[string]any{
		"jku":    {"jku": "https://evil.test/keys", "kid": "evil"},
		"x5u":    {"x5u": "https://evil.test/cert"},
		"jwk":    {"jwk": rsaJWK("k1", &otherRSA.PublicKey)},
		"no kid": {"kid": nil},
	} {
		t.Run(name, func(t *testing.T) {
			if c, err := v.Verify(t.Context(), tenant, sign(edit{method: jwt.SigningMethodRS256, key: otherRSA, header: h})); err == nil {
				t.Errorf("accepted %+v", c)
			}
		})
	}
	for _, u := range s.urls {
		if u != tenant.Issuer.JWKSURL {
			t.Errorf("fetched %s", u)
		}
	}
}

func TestS08_UnsafeClientIDOrScope(t *testing.T) {
	v, _, tenant := setup()
	for name, c := range map[string]map[string]any{
		"no client": {"client_id": nil}, "newline": {"client_id": "a\r\nX-Admin: 1"}, "long": {"client_id": strings.Repeat("a", 129)},
		"scope with quote": {"scope": `a"b`},
	} {
		t.Run(name, func(t *testing.T) { wantInvalid(t, v, tenant, sign(edit{claims: c})) })
	}
}

func TestS09_KeyListCannotMakeUsFetchOtherURLs(t *testing.T) {
	v, s, tenant := setup()
	s.keys[0]["x5u"] = "https://169.254.169.254/latest"
	if _, err := v.Verify(t.Context(), tenant, sign(edit{})); err != nil {
		t.Fatal(err)
	}
	if n := s.fetches.Load(); n != 1 {
		t.Fatalf("fetched %v", s.urls)
	}
}

func TestS09_UnusableKeysAreIgnored(t *testing.T) {
	small := must(rsa.GenerateKey(rand.Reader, 2048)).PublicKey
	small.N = new(big.Int).Rsh(small.N, 1100)
	v, s, tenant := setup()
	s.keys = append(s.keys,
		map[string]any{"kty": "oct", "kid": "shared", "k": b64([]byte("secret"))},
		map[string]any{"kty": "new-type", "kid": "future"},
		rsaJWK("small", &small),
	)
	if _, err := v.Verify(t.Context(), tenant, sign(edit{})); err != nil {
		t.Fatalf("one odd key broke the others: %v", err)
	}
	for _, kid := range []string{"shared", "small"} {
		if _, ok := v.caches["acme"].keys[kid]; ok {
			t.Errorf("accepted key %q", kid)
		}
	}
}

func unknown(i int) string {
	return sign(edit{header: map[string]any{"kid": "random-" + string(rune('a'+i%26)) + time.Now().String()}})
}

func TestS09_UnknownKeyIDsDoNotFloodIssuer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v, s, tenant := setup()
		s.delay = time.Second
		var wg sync.WaitGroup
		for i := range 100 { // all at once
			wg.Go(func() { wantInvalid(t, v, tenant, unknown(i)) })
		}
		wg.Wait()
		if n := s.fetches.Load(); n != 1 {
			t.Fatalf("100 simultaneous unknown keys caused %d fetches, want 1", n)
		}
		for i := range 600 { // then ten a second for a minute
			_, _ = v.Verify(t.Context(), tenant, unknown(i))
			time.Sleep(100 * time.Millisecond)
		}
		if n := s.fetches.Load(); n > 8 {
			t.Fatalf("a minute of unknown keys caused %d fetches", n)
		}
	})
}

func TestS09_RotatedKeyIsPickedUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v, s, tenant := setup()
		if _, err := v.Verify(t.Context(), tenant, sign(edit{})); err != nil {
			t.Fatal(err)
		}
		time.Sleep(fetchPause)
		s.set(func() { s.keys = append(s.keys, rsaJWK("k2", &otherRSA.PublicKey)) })
		if _, err := v.Verify(t.Context(), tenant, sign(edit{method: jwt.SigningMethodRS256, key: otherRSA, header: map[string]any{"kid": "k2"}})); err != nil {
			t.Fatalf("new key was not picked up: %v", err)
		}
	})
}

func TestS09_RemovedKeyStopsWorking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v, s, tenant := setup()
		verify := func() error { _, err := v.Verify(t.Context(), tenant, sign(edit{})); return err }
		if err := verify(); err != nil {
			t.Fatal(err)
		}
		s.set(func() { s.keys, s.delay = s.keys[1:], time.Second })
		// Nobody called for an hour less a minute. The first call must already fail.
		time.Sleep(59 * time.Minute)
		if err := verify(); !errors.Is(err, identity.ErrInvalid) {
			t.Fatalf("withdrawn key still works: %v", err)
		}
	})
}

func TestS09_BadKeyServerKeepsLastGoodKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v, s, tenant := setup()
		verify := func() error { _, err := v.Verify(t.Context(), tenant, sign(edit{})); return err }
		if err := verify(); err != nil {
			t.Fatal(err)
		}
		s.set(func() { s.fail = true })
		for range 59 {
			time.Sleep(time.Minute)
			if err := verify(); err != nil {
				t.Fatalf("good key stopped during an outage: %v", err)
			}
			synctest.Wait()
		}
		time.Sleep(time.Minute)
		if err := verify(); !errors.Is(err, identity.ErrUnavailable) {
			t.Fatalf("after %v: %v, want ErrUnavailable", maxKeyAge, err)
		}
		s.set(func() { s.fail = false })
		time.Sleep(fetchPause)
		if err := verify(); err != nil {
			t.Fatalf("did not recover: %v", err)
		}
	})
}

func TestS09_OneCallerLeavingDoesNotFailOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v, s, tenant := setup()
		s.delay = time.Second
		ctx, cancel := context.WithCancel(t.Context())
		raw := sign(edit{})
		var wg sync.WaitGroup
		wg.Go(func() {
			if _, err := v.Verify(ctx, tenant, raw); !errors.Is(err, identity.ErrUnavailable) {
				t.Errorf("cancelled caller: %v", err)
			}
		})
		synctest.Wait()
		wg.Go(func() {
			if _, err := v.Verify(t.Context(), tenant, raw); err != nil {
				t.Errorf("other caller: %v", err)
			}
		})
		synctest.Wait()
		cancel()
		wg.Wait()
	})
}

func TestS13_TokenFromAnotherTenantRejected(t *testing.T) {
	v, s, acme := setup()
	if _, err := v.Verify(t.Context(), acme, sign(edit{})); err != nil {
		t.Fatal(err)
	}
	// Globex claims the same issuer name and audience but has its own keys.
	globex := config.Tenant{ID: "globex", Issuer: new(config.Issuer)}
	*globex.Issuer = *acme.Issuer
	globex.Issuer.JWKSURL = "https://globex.test/keys"
	s.set(func() { s.keys = []map[string]any{rsaJWK("k1", &otherRSA.PublicKey)} })
	wantInvalid(t, v, globex, sign(edit{}))
	wantInvalid(t, v, acme, sign(edit{method: jwt.SigningMethodRS256, key: otherRSA}))
	wantInvalid(t, v, config.Tenant{ID: "keys-only"}, sign(edit{}))
}

// A tenant that moves away from a compromised key server must not keep its keys.
func TestS09_ChangingTheKeyURLDropsOldKeys(t *testing.T) {
	v, s, tenant := setup()
	if _, err := v.Verify(t.Context(), tenant, sign(edit{})); err != nil {
		t.Fatal(err)
	}
	moved := *tenant.Issuer
	moved.JWKSURL = "https://new.acme.test/keys"
	tenant.Issuer = &moved
	s.set(func() { s.keys = []map[string]any{rsaJWK("k2", &otherRSA.PublicKey)} })
	wantInvalid(t, v, tenant, sign(edit{}))
}

func TestS08_ClaimNamesAreExact(t *testing.T) {
	v, _, tenant := setup()
	c, err := v.Verify(t.Context(), tenant, sign(edit{claims: map[string]any{"Scope": "admin", "SCOPE": "admin", "Client_ID": "partner-2"}}))
	if err != nil || c.ID != "partner-1" || slices.Contains(c.Scopes, "admin") {
		t.Errorf("a custom claim replaced a real one: %+v, %v", c, err)
	}
	wantInvalid(t, v, tenant, sign(edit{claims: map[string]any{"exp": time.Now().Add(-time.Hour).Unix(), "EXP": time.Now().Add(time.Hour).Unix()}}))
	wantInvalid(t, v, tenant, sign(edit{claims: map[string]any{"aud": "billing", "Aud": "orders-api"}}))
	wantInvalid(t, v, tenant, sign(edit{claims: map[string]any{"client_id": 7}}))
}

func TestS08_LongTokenRejectedEvenIfValid(t *testing.T) {
	v, _, tenant := setup()
	wantInvalid(t, v, tenant, sign(edit{claims: map[string]any{"padding": strings.Repeat("a", maxTokenBytes)}}))
}

func TestS08_CurveMustMatchAlgorithm(t *testing.T) {
	if fits(publicKey{key: &ecKey.PublicKey}, "ES384") || !fits(publicKey{key: &ecKey.PublicKey}, "ES256") {
		t.Error("a P-256 key must work with ES256 only")
	}
}

func TestS09_BadKeyListsAreRefused(t *testing.T) {
	good := rsaJWK("k1", &rsaKey.PublicKey)
	encryption := rsaJWK("enc", &rsaKey.PublicKey)
	encryption["use"] = "enc"
	list := func(keys ...map[string]any) []byte { return must(json.Marshal(map[string]any{"keys": keys})) }
	var many []map[string]any
	for i := range maxKeys + 1 {
		many = append(many, rsaJWK(fmt.Sprint("k", i), &rsaKey.PublicKey))
	}
	if keys, err := parseKeys(list(many[:maxKeys]...)); err != nil || len(keys) != maxKeys {
		t.Errorf("a list of %d good keys gave %d: %v", maxKeys, len(keys), err)
	}
	for name, body := range map[string][]byte{
		"same ID twice": list(good, good), "too many": list(many...),
		"only an encryption key": list(encryption), "empty": list(), "not JSON": []byte("<html>"),
	} {
		if keys, err := parseKeys(body); err == nil {
			t.Errorf("%s: accepted %v", name, keys)
		}
	}
	v, s, tenant := setup()
	s.status = 500
	if _, err := v.Verify(t.Context(), tenant, sign(edit{})); !errors.Is(err, identity.ErrUnavailable) {
		t.Errorf("an error page was used as a key list: %v", err)
	}
}

func TestS09_NewKeyDuringPauseIsNotCalledInvalid(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v, s, tenant := setup()
		wantInvalid(t, v, tenant, unknown(1)) // junk uses up the fetch
		s.set(func() { s.keys = append(s.keys, rsaJWK("k2", &otherRSA.PublicKey)) })
		rotated := sign(edit{method: jwt.SigningMethodRS256, key: otherRSA, header: map[string]any{"kid": "k2"}})
		if _, err := v.Verify(t.Context(), tenant, rotated); !errors.Is(err, identity.ErrUnavailable) {
			t.Fatalf("got %v, want ErrUnavailable so that the caller tries again", err)
		}
		time.Sleep(fetchPause)
		if _, err := v.Verify(t.Context(), tenant, rotated); err != nil {
			t.Fatal(err)
		}
	})
}

func TestS09_FetchFailureIsLoggedOnce(t *testing.T) {
	v, s, tenant := setup()
	var logs strings.Builder
	v.log = slog.New(slog.NewTextHandler(&logs, nil))
	s.fail = true
	for i := range 100 {
		_, _ = v.Verify(t.Context(), tenant, unknown(i))
	}
	if n := strings.Count(logs.String(), "\n"); n != 1 {
		t.Errorf("%d log lines for one failed fetch", n)
	}
}

func TestS09_CacheOnlyNeverFetches(t *testing.T) {
	v, s, tenant := setup()
	ctx := identity.WithCacheOnly(t.Context())
	if _, err := v.Verify(ctx, tenant, sign(edit{})); !errors.Is(err, identity.ErrNotCached) || s.fetches.Load() != 0 {
		t.Fatalf("%v after %d fetches", err, s.fetches.Load())
	}
	if _, err := v.Verify(t.Context(), tenant, sign(edit{})); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(ctx, tenant, sign(edit{})); err != nil {
		t.Errorf("a known key was refused: %v", err)
	}
}

// The last character of a signature holds spare bits. Ignoring them would give one
// token several spellings, so a copy could slip past anything that compares tokens.
func TestS08_SignatureHasOnlyOneSpelling(t *testing.T) {
	v, _, tenant := setup()
	raw := sign(edit{})
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, raw[len(raw)-1])
	other := raw[:len(raw)-1] + alphabet[last+1:last+2]
	signature := func(s string) string {
		return string(must(base64.RawURLEncoding.DecodeString(s[strings.LastIndexByte(s, '.')+1:])))
	}
	if signature(raw) != signature(other) {
		t.Fatal("test is wrong: the two spellings differ in more than spare bits")
	}
	if _, err := v.Verify(t.Context(), tenant, raw); err != nil {
		t.Fatal(err)
	}
	wantInvalid(t, v, tenant, other)
}

// A huge key would make every check slow.
func TestS09_RSAKeySizeIsBounded(t *testing.T) {
	for bits, want := range map[int]bool{2047: false, 2048: true, 8192: true, 8193: false} {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		n.SetBit(n, 0, 1)
		body := must(json.Marshal(map[string]any{"keys": []any{rsaJWK("k", &rsa.PublicKey{N: n, E: 65537})}}))
		if keys, err := parseKeys(body); (err == nil) != want {
			t.Errorf("%d bits: %d keys, error %v; want accepted = %v", bits, len(keys), err, want)
		}
	}
}

// A key may be withdrawn while a slow answer is on its way, so its age counts from
// the question, not the answer.
func TestS09_KeyAgeCountsFromTheStartOfTheFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v, s, tenant := setup()
		s.delay = 2 * time.Minute
		raw := sign(edit{claims: map[string]any{"exp": time.Now().Add(time.Hour).Unix()}})
		if _, err := v.Verify(t.Context(), tenant, raw); err != nil {
			t.Fatal(err)
		}
		s.set(func() { s.keys, s.delay = s.keys[1:], time.Second })
		time.Sleep(mustRefresh - 2*time.Minute)
		wantInvalid(t, v, tenant, raw)
	})
}
