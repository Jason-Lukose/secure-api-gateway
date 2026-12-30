package webhook

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func testKey(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

func testSealer(t *testing.T, keys ...string) *Sealer {
	t.Helper()
	s, err := ParseSealer(strings.Join(keys, ","))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func seal(t *testing.T, s *Sealer, tenant, endpoint, secretID, plaintext string) []byte {
	t.Helper()
	sealed, err := s.Seal(tenant, endpoint, secretID, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func TestS17_SealedSecretIsBoundToItsRow(t *testing.T) {
	s := testSealer(t, testKey(1))
	sealed := seal(t, s, "acme", "ep_1", "sec_1", vectorSecret)

	if got, err := s.Open("acme", "ep_1", "sec_1", sealed); err != nil || got != vectorSecret {
		t.Fatalf("own row: %q, %v", got, err)
	}
	for _, row := range [][3]string{
		{"other", "ep_1", "sec_1"},
		{"acme", "ep_2", "sec_1"},
		{"acme", "ep_1", "sec_2"},
		{"ep_1", "acme", "sec_1"},
		// The same bytes, split differently.
		{"acmee", "p_1", "sec_1"},
		{"acme", "ep_1s", "ec_1"},
	} {
		if _, err := s.Open(row[0], row[1], row[2], sealed); err == nil {
			t.Errorf("opened for %v", row)
		}
	}
	// Lengths, not separators: no byte in a name can move a boundary.
	nul := seal(t, s, "a\x00b", "c", "d", "x")
	if _, err := s.Open("a", "b\x00c", "d", nul); err == nil {
		t.Error("a NUL byte moved the boundary")
	}
	for i := range sealed {
		changed := bytes.Clone(sealed)
		changed[i] ^= 1
		if _, err := s.Open("acme", "ep_1", "sec_1", changed); err == nil {
			t.Errorf("opened with byte %d changed", i)
		}
	}
	for _, short := range [][]byte{nil, {}, {sealVersion}, sealed[:len(sealed)-1]} {
		if _, err := s.Open("acme", "ep_1", "sec_1", short); err == nil {
			t.Errorf("opened %d bytes", len(short))
		}
	}
}

func TestSealingIsEncryption(t *testing.T) {
	s := testSealer(t, testKey(1))
	a := seal(t, s, "acme", "ep_1", "sec_1", vectorSecret)
	b := seal(t, s, "acme", "ep_1", "sec_1", vectorSecret)
	if a[0] != sealVersion || bytes.Equal(a, b) || bytes.Contains(a, []byte(vectorSecret[6:])) {
		t.Error("sealed values must be versioned, randomised, and unreadable")
	}
}

func TestSealingKeysCanBeRotated(t *testing.T) {
	old := testSealer(t, testKey(1))
	both := testSealer(t, testKey(2), " "+testKey(1))
	fresh := testSealer(t, testKey(2))

	if got, err := both.Open("a", "b", "c", seal(t, old, "a", "b", "c", "x")); err != nil || got != "x" {
		t.Errorf("old value after rotation: %q, %v", got, err)
	}
	sealed := seal(t, both, "a", "b", "c", "y")
	if got, err := fresh.Open("a", "b", "c", sealed); err != nil || got != "y" {
		t.Errorf("the first key must seal: %q, %v", got, err)
	}
	if _, err := old.Open("a", "b", "c", sealed); err == nil {
		t.Error("the old key opened a new value")
	}
}

func TestParseSealerNeverShowsKeys(t *testing.T) {
	short := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 16))
	long := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 33))
	for _, keys := range []string{"", ",", short, long, "@@secret@@", testKey(1) + ",", testKey(1) + "," + short} {
		s, err := ParseSealer(keys)
		if err == nil || s != nil {
			t.Errorf("%q was accepted", keys)
			continue
		}
		for _, part := range strings.Split(keys, ",") {
			if len(part) > 8 && strings.Contains(err.Error(), part[:8]) {
				t.Errorf("the error holds the key: %v", err)
			}
		}
	}
}
