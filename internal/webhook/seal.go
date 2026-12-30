package webhook

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	sealVersion = 1 // first byte of every sealed value
	sealKeySize = 32
)

var errOpen = errors.New("webhook: cannot open sealed secret")

// Sealer encrypts signing secrets before they are stored (AES-256-GCM).
type Sealer struct {
	keys []cipher.AEAD // the first seals; all are tried when opening
}

// ParseSealer reads comma-separated base64 keys of 32 bytes. To rotate, put the
// new key first and keep the old one while values sealed with it remain. Errors
// name a key by position only.
func ParseSealer(keys string) (*Sealer, error) {
	s := &Sealer{}
	for i, part := range strings.Split(keys, ",") {
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(part))
		if err != nil || len(key) != sealKeySize {
			return nil, fmt.Errorf("webhook: sealing key %d is not %d bytes of base64", i+1, sealKeySize)
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("webhook: sealing key %d: %w", i+1, err)
		}
		aead, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, fmt.Errorf("webhook: sealing key %d: %w", i+1, err)
		}
		s.keys = append(s.keys, aead)
	}
	return s, nil
}

// Seal encrypts plaintext so that it opens only for the same tenant, endpoint,
// and secret ID: a value copied to another row is useless there.
func (s *Sealer) Seal(tenant, endpointID, secretID, plaintext string) ([]byte, error) {
	aad := sealedFor(tenant, endpointID, secretID)
	return s.keys[0].Seal([]byte{sealVersion}, nil, []byte(plaintext), aad), nil //nolint:gosec // G407: the nonce must be nil here; GCM picks a random one
}

// Open decrypts a value from Seal.
func (s *Sealer) Open(tenant, endpointID, secretID string, sealed []byte) (string, error) {
	if len(sealed) == 0 || sealed[0] != sealVersion {
		return "", errOpen
	}
	aad := sealedFor(tenant, endpointID, secretID)
	for _, key := range s.keys {
		if plain, err := key.Open(nil, nil, sealed[1:], aad); err == nil {
			return string(plain), nil
		}
	}
	return "", errOpen
}

// sealedFor is the additional data. Each part is preceded by its length, so
// ("ab", "c") and ("a", "bc") differ.
func sealedFor(tenant, endpointID, secretID string) []byte {
	aad := []byte{sealVersion}
	for _, part := range []string{tenant, endpointID, secretID} {
		aad = binary.AppendUvarint(aad, uint64(len(part)))
		aad = append(aad, part...)
	}
	return aad
}
