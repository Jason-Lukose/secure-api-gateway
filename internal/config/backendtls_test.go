package config

import (
	"strings"
	"testing"
)

const backendTLSFile = `backends:
  - tenant: acme
    backend: https://10.8.0.2:9444
    ca_file: ca.pem
    cert_file: client.pem
    key_file: client-key.pem
    server_name: backend.internal
`

func TestS07_ParseBackendTLS(t *testing.T) {
	got, err := ParseBackendTLS([]byte(backendTLSFile))
	if err != nil || len(got) != 1 || got[0].Tenant != "acme" || got[0].Backend.Host != "10.8.0.2:9444" ||
		got[0].CAFile != "ca.pem" || got[0].CertFile != "client.pem" || got[0].KeyFile != "client-key.pem" || got[0].ServerName != "backend.internal" {
		t.Fatalf("%+v, %v", got, err)
	}
	for _, tc := range []struct{ name, old, new, want string }{
		{"plain http", "https://", "http://", "must be an https URL"},
		{"path in the URL", ":9444", ":9444/x", "must not contain a path"},
		{"password in the URL", "https://", "https://user:hunter2@", "user name or password"},
		{"no tenant", "tenant: acme", `tenant: ""`, "tenant: required"},
		{"no authority", "    ca_file: ca.pem\n", "", "ca_file: required"},
		{"no key", "    key_file: client-key.pem\n", "", "key_file: required"},
		{"empty value", "ca_file: ca.pem", "ca_file:", "has no value"},
		{"unknown field", "ca_file: ca.pem", "ca_file: ca.pem\n    insecure: true", "insecure"},
		{"bad server name", "backend.internal", "a b", "server_name"},
		{"no entries", backendTLSFile, "backends: []", "at least one"},
		{"empty file", backendTLSFile, "", "empty"},
		{"two documents", "backends:", "---\nbackends: []\n---\nbackends:", "one YAML document"},
	} {
		_, err := ParseBackendTLS([]byte(strings.Replace(backendTLSFile, tc.old, tc.new, 1)))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the error quotes a password", tc.name)
		}
	}
}

func TestS06_HealthPath(t *testing.T) {
	with := func(path string) ([]Route, error) {
		snap, err := Parse([]byte(strings.Replace(protectedFile, "    backend:", "    health_path: "+path+"\n    backend:", 1)))
		if err != nil {
			return nil, err
		}
		return snap.Routes, nil
	}
	for _, path := range []string{"/", "/healthz", "/a/b-c_d.json", "/" + strings.Repeat("a", 199)} {
		routes, err := with(path)
		if err != nil || routes[0].HealthPath != path {
			t.Errorf("%s: %v, %v", path, routes, err)
			continue
		}
		// The same rules apply to what the database holds.
		stored, err := CheckTenant(Tenant{ID: "acme", Issuer: nil}, routes)
		if err != nil || stored[0].HealthPath != path {
			t.Errorf("%s from the database: %v, %v", path, stored, err)
		}
		routes[0].HealthPath = "/../x"
		if _, err := CheckTenant(Tenant{ID: "acme"}, routes); err == nil {
			t.Error("a bad path from the database was accepted")
		}
	}
	for _, path := range []string{"healthz", "https://evil.test/", "//evil.test/x", "/a?b=c", `"/a#b"`, "/a/../b", `"/a b"`, `"/a\tb"`, "/%2e%2e", `'/a\b'`, "/é", "/" + strings.Repeat("a", 200)} {
		if _, err := with(path); err == nil || !strings.Contains(err.Error(), "health_path") {
			t.Errorf("%s: %v", path, err)
		}
	}
}

// Plain HTTP must not leave this machine, except behind Cloud Run (T-24).
func TestS04_AnyListenAddressOnlyForCloudRun(t *testing.T) {
	for _, addr := range []string{":8080", "0.0.0.0:8080", "[::]:8080"} {
		if err := CheckAnyListen(addr); err != nil {
			t.Error(err)
		}
		if err := CheckListen(addr); err == nil {
			t.Errorf("%s is allowed without Cloud Run", addr)
		}
	}
	for _, addr := range []string{"", "8080", ":x", ":70000"} {
		if err := CheckAnyListen(addr); err == nil {
			t.Errorf("%q was accepted", addr)
		}
	}
}
