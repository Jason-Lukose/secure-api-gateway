package config

import (
	"strings"
	"testing"
)

func TestS11_GatewayPrefixIsReserved(t *testing.T) {
	file := func(prefix string) []byte {
		return []byte(`listen: 127.0.0.1:0
routes: [{id: a, tenant: acme, host: api.acme.test, path_prefix: "` + prefix + `", policy: public, backend: "http://127.0.0.1:9001"}]`)
	}
	good, err := Parse(file("/ok"))
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{
		"/_gateway", "/_gateway/", "/_gateway/v1", "/_GATEWAY", "/_Gateway/x", "/_gateway.", "/_gateway./x", "/_gateway;a/x", "/_gateway.;x",
	} {
		if _, err := Parse(file(prefix)); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("file with %q: %v", prefix, err)
		}
		stored := good.Routes[0]
		stored.PathPrefix = prefix
		if _, err := CheckTenant(Tenant{ID: "acme"}, []Route{stored}); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("stored route with %q: %v", prefix, err)
		}
	}
	// Loose readings that the path rules refuse for other reasons.
	for _, prefix := range []string{"/_gateway ", "/_gateway. .", "/_GaTeWaY"} {
		if !Reserved(prefix) {
			t.Errorf("Reserved(%q) = false", prefix)
		}
	}
	for _, prefix := range []string{"/", "/_gatewayx", "/_gate", "/x/_gateway", "/gateway", "/_gateway-v2"} {
		if Reserved(prefix) {
			t.Errorf("Reserved(%q) = true", prefix)
		}
	}
}
