package webhook

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	secretPrefix = "whsec_"
	secretBytes  = 32
)

// NewID returns prefix, "_", and 26 lower-case base32 characters (128 bits).
func NewID(prefix string) string {
	return prefix + "_" + strings.ToLower(rand.Text()[:26])
}

// NewSecret returns a new signing secret. It is shown to the owner once.
func NewSecret() (string, error) {
	key := make([]byte, secretBytes)
	if _, err := rand.Read(key); err != nil {
		return "", fmt.Errorf("webhook: new secret: %w", err)
	}
	return secretPrefix + base64.StdEncoding.EncodeToString(key), nil
}

// Sign returns one signature of the webhook-signature header. The errors never
// hold the secret.
func Sign(plaintext, eventID string, at time.Time, body []byte) (string, error) {
	encoded, ok := strings.CutPrefix(plaintext, secretPrefix)
	key, err := base64.StdEncoding.DecodeString(encoded)
	if !ok || err != nil || len(key) == 0 {
		return "", errors.New("webhook: malformed signing secret")
	}
	// A dot separates the signed parts, so an ID with one would be ambiguous.
	if eventID == "" || strings.Contains(eventID, ".") {
		return "", errors.New("webhook: malformed event ID")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(eventID + "." + strconv.FormatInt(at.Unix(), 10) + "."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}
