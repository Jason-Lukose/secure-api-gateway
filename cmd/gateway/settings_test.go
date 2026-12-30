package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenSource_CloudRunAndCaps(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "tls.yaml")
	if err := os.WriteFile(bad, []byte("backends: []"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		env    map[string]string
		listen string // "" when it must not start
		perIP  int
	}{
		{"local", map[string]string{}, "127.0.0.1:8080", 256},
		{"PORT alone means nothing", map[string]string{"PORT": "9999"}, "127.0.0.1:8080", 256},
		{"Cloud Run", map[string]string{"CLOUD_RUN": "true", "PORT": "9999"}, ":9999", 0},
		{"Cloud Run with an address", map[string]string{"CLOUD_RUN": "true", "PORT": "9999", "GATEWAY_LISTEN": "0.0.0.0:1"}, "0.0.0.0:1", 0},
		{"Cloud Run keeps the cap off", map[string]string{"CLOUD_RUN": "true", "PORT": "1", "GATEWAY_MAX_CONNECTIONS_PER_ADDRESS": "5"}, ":1", 0},
		{"another cap", map[string]string{"GATEWAY_MAX_CONNECTIONS_PER_ADDRESS": "5"}, "127.0.0.1:8080", 5},
		{"unclear setting", map[string]string{"CLOUD_RUN": "yes"}, "", 0},
		{"bad port", map[string]string{"CLOUD_RUN": "true", "PORT": "x"}, "", 0},
		{"bad cap", map[string]string{"GATEWAY_MAX_CONNECTIONS_PER_ADDRESS": "0"}, "", 0},
		{"bad certificate list", map[string]string{"BACKEND_TLS_FILE": bad}, "", 0},
		{"no certificate list", map[string]string{"BACKEND_TLS_FILE": bad + "x"}, "", 0},
	} {
		src, err := openSource(t.Context(), "../../config/routes.yaml", func(k string) string { return tc.env[k] }, slog.New(slog.DiscardHandler))
		if err != nil {
			if tc.listen != "" {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		if src.snap.Listen != tc.listen || src.snap.Limits.MaxPerAddress != tc.perIP || src.deps.CloudRun != (tc.env["CLOUD_RUN"] == "true") {
			t.Errorf("%s: listens on %q, cap %d, Cloud Run %v", tc.name, src.snap.Listen, src.snap.Limits.MaxPerAddress, src.deps.CloudRun)
		}
		src.close()
	}
}
