package webhook

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The vector published with Standard Webhooks, also checked with openssl.
const (
	vectorSecret    = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	vectorID        = "msg_p5jXN8AQM9LWM0D4loKWxJek"
	vectorUnix      = 1614265330
	vectorBody      = `{"test": 2432232314}`
	vectorSignature = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
)

func sign(t *testing.T, secret, id string, unix int64, body string) string {
	t.Helper()
	got, err := Sign(secret, id, time.Unix(unix, 999), []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestSignMatchesThePublishedVector(t *testing.T) {
	if got := sign(t, vectorSecret, vectorID, vectorUnix, vectorBody); got != vectorSignature {
		t.Errorf("got %s, want %s", got, vectorSignature)
	}
}

func TestS17_AnyChangeBreaksTheSignature(t *testing.T) {
	other, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]string{
		"secret":        sign(t, other, vectorID, vectorUnix, vectorBody),
		"body byte":     sign(t, vectorSecret, vectorID, vectorUnix, `{"test": 2432232315}`),
		"body space":    sign(t, vectorSecret, vectorID, vectorUnix, `{"test":2432232314}`),
		"trailing byte": sign(t, vectorSecret, vectorID, vectorUnix, vectorBody+"\n"),
		"empty body":    sign(t, vectorSecret, vectorID, vectorUnix, ""),
	} {
		if got == vectorSignature {
			t.Errorf("changing the %s kept the signature", name)
		}
	}
}

func TestS17_TimestampAndEventIDAreSigned(t *testing.T) {
	if sign(t, vectorSecret, vectorID, vectorUnix+1, vectorBody) == vectorSignature {
		t.Error("the timestamp is not signed")
	}
	if sign(t, vectorSecret, vectorID+"x", vectorUnix, vectorBody) == vectorSignature {
		t.Error("the event ID is not signed")
	}
	// Otherwise "a" + "1.x" and "a.1" + "x" would sign the same bytes.
	for _, id := range []string{"", "a.1"} {
		if _, err := Sign(vectorSecret, id, time.Now(), nil); err == nil {
			t.Errorf("event ID %q was accepted", id)
		}
	}
}

func TestSignRefusesMalformedSecrets(t *testing.T) {
	for _, secret := range []string{"", "whsec_", "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "whsec_not base64!"} {
		_, err := Sign(secret, vectorID, time.Now(), nil)
		if err == nil {
			t.Errorf("%q was accepted", secret)
		} else if len(secret) > 6 && strings.Contains(err.Error(), secret[6:]) {
			t.Errorf("the error holds the secret: %v", err)
		}
	}
}

func TestNewIDAndSecret(t *testing.T) {
	id := NewID("evt")
	if !regexp.MustCompile(`^evt_[a-z2-7]{26}$`).MatchString(id) || id == NewID("evt") {
		t.Errorf("ID %q", id)
	}
	a, errA := NewSecret()
	b, errB := NewSecret()
	if errA != nil || errB != nil || a == b {
		t.Fatal("secrets are not fresh", errA, errB)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(a, "whsec_"))
	if !strings.HasPrefix(a, "whsec_") || err != nil || len(key) != 32 {
		t.Errorf("secret has the wrong form: %d bytes, %v", len(key), err)
	}
}
