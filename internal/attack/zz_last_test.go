//go:build attack

package attack

import (
	"os"
	"strings"
	"testing"
)

// Go runs files in name order, so this file is last: the test uses up this address's allowance for failed attempts.
func TestAttack_ZGuessingKeysIsLimited(t *testing.T) {
	var limited int
	key := os.Getenv("KEY")
	for range 100 {
		if code, h, _ := call(t, "GET", acme, "/orders/echo", "X-Api-Key", key[:len(key)-4]+"aaaa"); code == 429 && h.Get("Retry-After") != "" {
			limited++
		} else if code != 401 && code != 429 {
			t.Fatalf("status %d", code)
		}
	}
	if limited < 50 {
		t.Errorf("only %d of 100 guesses were limited", limited)
	}
	// Nothing sent in this whole run may appear in the logs.
	publisher := os.Getenv("PUBLISH_KEY")
	for _, file := range []string{"gateway.log", "worker.log"} {
		logs, err := os.ReadFile("../../tmp/" + file)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{key[len(key)-52:], publisher[len(publisher)-52:], "eyJ", "whsec_"} {
			if strings.Contains(string(logs), secret) {
				t.Errorf("%s contains %.6s...", file, secret)
			}
		}
	}
}
