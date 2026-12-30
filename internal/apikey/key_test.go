package apikey

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"testing"
)

func mustGenerate(t testing.TB) New {
	t.Helper()
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestS10_KeyFormat(t *testing.T) {
	format := regexp.MustCompile(`^gwk_[a-z2-7]{16}_[a-z2-7]{51}[aq]$`)
	seen := map[string]bool{}
	for range 200 {
		k := mustGenerate(t)
		if !format.MatchString(k.Plaintext) {
			t.Fatal("generated key has the wrong format")
		}
		id, secret, ok := parse(k.Plaintext)
		if !ok || id != k.ID || hashSecret(secret) != k.Hash {
			t.Fatal("generated key does not parse back to its ID and hash")
		}
		if seen[id] || seen[secret] {
			t.Fatal("repeated ID or secret")
		}
		seen[id], seen[secret] = true, true
	}

	good := "gwk_" + strings.Repeat("b", 16) + "_" + strings.Repeat("c", 51) + "a"
	if _, _, ok := parse(good); !ok {
		t.Fatal("control key rejected")
	}
	replace := func(i int, c string) string { return good[:i] + c + good[i+1:] }
	for name, s := range map[string]string{
		"empty":                "",
		"short":                good[:len(good)-1],
		"long":                 good + "a",
		"prefix":               replace(0, "x"),
		"upper case":           replace(4, "B"),
		"not base32 in ID":     replace(4, "1"),
		"not base32 in secret": replace(30, "="),
		"separator":            replace(20, "b"),
		"non-canonical end":    replace(len(good)-1, "b"),
		"trailing newline":     good[:len(good)-1] + "\n",
	} {
		if _, _, ok := parse(s); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestS10_NewKeyDoesNotPrintItsSecret(t *testing.T) {
	k := mustGenerate(t)
	_, secret, _ := parse(k.Plaintext)

	var out bytes.Buffer
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		fmt.Fprintf(&out, verb+"\n", k)
		fmt.Fprintf(&out, verb+"\n", &k)
		fmt.Fprintf(&out, verb+"\n", struct{ K New }{k})
	}
	for _, h := range []slog.Handler{slog.NewTextHandler(&out, nil), slog.NewJSONHandler(&out, nil)} {
		slog.New(h).Info("made", "key", k, "ptr", &k, "nested", struct{ K New }{k})
	}
	j, err := json.Marshal([]any{k, &k, struct{ K New }{k}})
	if err != nil {
		t.Fatal(err)
	}
	out.Write(j)

	got := out.String()
	for name, leak := range map[string]string{
		"secret":       secret,
		"secret hex":   fmt.Sprintf("%x", secret),
		"hash hex":     fmt.Sprintf("%x", k.Hash),
		"hash decimal": strings.Trim(fmt.Sprint(k.Hash), "[]"),
		"hash field":   "Hash",
	} {
		if strings.Contains(got, leak) {
			t.Errorf("output contains the %s", name)
		}
	}
	if !strings.Contains(got, k.ID) {
		t.Error("output should still name the key ID")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(mustGenerate(f).Plaintext)
	f.Add("gwk_" + strings.Repeat("a", 16) + "_" + strings.Repeat("a", 52))
	f.Add("gwk_")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		id, secret, ok := parse(s)
		if !ok {
			return
		}
		if s != "gwk_"+id+"_"+secret {
			t.Fatalf("parts do not rebuild %q", s)
		}
		// Canonical: exactly one spelling for each ID and secret.
		for part, size := range map[string]int{id: idBytes, secret: secBytes} {
			raw, err := encoding.DecodeString(part)
			if err != nil || len(raw) != size || encoding.EncodeToString(raw) != part {
				t.Fatalf("accepted a non-canonical part %q", part)
			}
		}
	})
}
