// Package apikey creates API keys and checks the ones callers present.
//
// A key is gwk_<id>_<secret>. The ID is public: it finds the stored record and
// is safe to log. The secret is shown once; only its hash is stored.
package apikey

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

const (
	prefix    = "gwk_"
	alphabet  = "abcdefghijklmnopqrstuvwxyz234567"
	idBytes   = 10 // 16 characters
	secBytes  = 32 // 256 random bits, 52 characters
	idLen     = 16
	secretLen = 52
	keyLen    = len(prefix) + idLen + 1 + secretLen
)

var encoding = base32.NewEncoding(alphabet).WithPadding(base32.NoPadding)

// New is a freshly generated key. Show Plaintext once, then store ID and Hash.
// Printing, logging, or JSON-encoding a New shows only the ID.
type New struct {
	ID        string
	Plaintext string
	Hash      [32]byte
}

// Format covers every fmt verb. String and GoString would miss some, such as %d,
// which would then print the fields.
func (n New) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "apikey.New{ID:"+n.ID+", secret redacted}")
}

// LogValue keeps the secret out of slog.
func (n New) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(n)) }

// MarshalJSON keeps the secret and hash out of JSON.
func (n New) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct{ ID string }{n.ID})
}

// Generate makes a new random key.
func Generate() (New, error) {
	var b [idBytes + secBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return New{}, fmt.Errorf("read random bytes: %w", err)
	}
	id := encoding.EncodeToString(b[:idBytes])
	secret := encoding.EncodeToString(b[idBytes:])
	return New{ID: id, Plaintext: prefix + id + "_" + secret, Hash: hashSecret(secret)}, nil
}

// hashSecret is a single SHA-256. Slow hashes such as bcrypt exist to make
// guessing low-entropy passwords expensive. The secret here is 256 random bits,
// which cannot be guessed however fast the hash is, and a slow hash would let
// anyone burn our CPU by sending junk keys.
func hashSecret(secret string) [32]byte {
	return sha256.Sum256([]byte(secret))
}

// parse splits a presented key. It accepts only the exact form Generate makes,
// so junk is rejected before it reaches the cache or the database.
func parse(s string) (id, secret string, ok bool) {
	if len(s) != keyLen || !strings.HasPrefix(s, prefix) {
		return "", "", false
	}
	id, rest := s[len(prefix):len(prefix)+idLen], s[len(prefix)+idLen:]
	secret = rest[1:]
	if rest[0] != '_' || !inAlphabet(id) || !inAlphabet(secret) {
		return "", "", false
	}
	// 52 characters hold 260 bits and the secret is 256, so the last character
	// has four unused bits. They must be zero, which leaves "a" or "q".
	if last := secret[secretLen-1]; last != 'a' && last != 'q' {
		return "", "", false
	}
	return id, secret, true
}

func inAlphabet(s string) bool {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(alphabet, s[i]) < 0 {
			return false
		}
	}
	return true
}
