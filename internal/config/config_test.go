package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const validFile = `listen: 127.0.0.1:8080
routes:
  - id: acme-orders
    tenant: acme
    host: api.acme.test
    path_prefix: /orders
    policy: public
    backend: http://127.0.0.1:9001
`

// edit replaces one piece of validFile, failing if the piece is not there.
func edit(t *testing.T, old, replacement string) string {
	t.Helper()
	if !strings.Contains(validFile, old) {
		t.Fatalf("test bug: %q is not in validFile", old)
	}
	return strings.Replace(validFile, old, replacement, 1)
}

// second returns validFile plus a second route.
func second(id, tenant, host, prefix string) string {
	return validFile + "  - {id: " + id + ", tenant: " + tenant + ", host: " + host +
		", path_prefix: " + prefix + ", policy: public, backend: 'http://127.0.0.1:9002'}\n"
}

func wantError(t *testing.T, data string, want ...string) {
	t.Helper()
	snap, err := Parse([]byte(data))
	if err == nil {
		t.Fatalf("accepted:\n%s", data)
	}
	if snap != nil {
		t.Errorf("got a snapshot together with an error")
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("error does not mention %q:\n%v", w, err)
		}
	}
}

func TestS11_PolicyIsRequiredAndKnown(t *testing.T) {
	const line = "    policy: public\n"
	tests := []struct {
		name, replacement, want string
	}{
		{"missing", "", "missing"},
		{"empty string", "    policy: \"\"\n", "missing"},
		{"no value", "    policy:\n", "has no value"},
		{"unknown", "    policy: authenticated\n", `unknown policy "authenticated"`},
		{"wrong case", "    policy: Public\n", "unknown policy"},
		{"trailing space", "    policy: \"public \"\n", "unknown policy"},
		{"list", "    policy: [public]\n", "cannot unmarshal"},
		{"misspelled key", "    polcy: public\n", "field polcy not found"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wantError(t, edit(t, line, tc.replacement), `route "acme-orders": `, tc.want)
		})
	}
}

func TestS11_DenyByDefaultIsExplained(t *testing.T) {
	wantError(t, edit(t, "    policy: public\n", ""), `route "acme-orders": policy:`, "deny by default", `"public"`)
}

func TestConfig_FullExample(t *testing.T) {
	data := `listen: "[::1]:0"
limits:
  read_header_timeout: 1s
  idle_timeout: 2s
  body_idle_timeout: 3s
  max_header_bytes: 4096
  max_header_count: 7
routes:
  - id: acme-orders
    tenant: acme
    host: API.Acme.Test
    path_prefix: /orders/
    policy: public
    backend: http://127.0.0.1:9001
    max_body_bytes: 10
    timeouts:
      connect: 100ms
      first_byte: 200ms
      response_idle: 2m
      total: 1m
  - id: acme-root
    tenant: acme
    host: api.acme.test
    path_prefix: /
    policy: public
    backend: https://backend.internal/
`
	path := filepath.Join(t.TempDir(), "routes.yaml")
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}

	if snap.Listen != "[::1]:0" {
		t.Errorf("Listen = %q", snap.Listen)
	}
	wantLimits := Limits{time.Second, 2 * time.Second, 3 * time.Second, 4096, 7, 10000, 256}
	if snap.Limits != wantLimits {
		t.Errorf("Limits = %+v, want %+v", snap.Limits, wantLimits)
	}

	want := []struct {
		id, tenant, host, prefix, backend string
		body                              int64
		timeouts                          Timeouts
	}{
		{"acme-orders", "acme", "api.acme.test", "/orders", "http://127.0.0.1:9001", 10,
			Timeouts{100 * time.Millisecond, 200 * time.Millisecond, 2 * time.Minute, time.Minute}},
		{"acme-root", "acme", "api.acme.test", "/", "https://backend.internal/", 1048576,
			Timeouts{2 * time.Second, 10 * time.Second, 30 * time.Second, 60 * time.Second}},
	}
	if len(snap.Routes) != len(want) {
		t.Fatalf("got %d routes", len(snap.Routes))
	}
	for i, w := range want {
		r := snap.Routes[i]
		got := []any{r.ID, r.Tenant, r.Host, r.PathPrefix, r.Policy, r.Backend.String(), r.MaxBodyBytes, r.Timeouts}
		exp := []any{w.id, w.tenant, w.host, w.prefix, PolicyPublic, w.backend, w.body, w.timeouts}
		if !reflect.DeepEqual(got, exp) {
			t.Errorf("route %d = %v, want %v", i, got, exp)
		}
	}
}

func TestConfig_DefaultLimits(t *testing.T) {
	for name, data := range map[string]string{"omitted": validFile, "empty map": validFile + "limits: {}\n"} {
		t.Run(name, func(t *testing.T) {
			snap, err := Parse([]byte(data))
			if err != nil {
				t.Fatal(err)
			}
			want := Limits{5 * time.Second, 60 * time.Second, 10 * time.Second, 16384, 100, 10000, 256}
			if snap.Limits != want {
				t.Errorf("Limits = %+v, want %+v", snap.Limits, want)
			}
		})
	}
}

func TestConfig_Accepted(t *testing.T) {
	tests := []struct{ name, data string }{
		{"localhost", edit(t, "127.0.0.1:8080", "localhost:8080")},
		{"other 127/8", edit(t, "127.0.0.1:8080", "127.9.9.9:0")},
		{"ipv6 backend", edit(t, "http://127.0.0.1:9001", "'http://[::1]:9001'")},
		{"dot inside a segment", edit(t, "/orders", "/v1.0/orders")},
		{"same tenant, other path", second("b", "acme", "api.acme.test", "/users")},
		{"other tenant, other host", second("b", "globex", "api.globex.test", "/orders")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.data)); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestConfig_RejectedFile(t *testing.T) {
	tests := []struct{ name, data, want string }{
		{"empty", "", "empty"},
		{"only comments", "# nothing\n", "empty"},
		{"null document", "---\n", "has no value"},
		{"not a mapping", "- a\n", "cannot unmarshal"},
		{"bad syntax", "listen: [", "parse YAML"},
		{"two documents", validFile + "---\n" + validFile, "exactly one YAML document"},
		{"trailing document marker", validFile + "---\n", "exactly one YAML document"},
		{"broken second document", validFile + "---\n[", "exactly one YAML document"},
		{"no routes", "listen: 127.0.0.1:8080\n", "at least one route"},
		{"empty routes", "listen: 127.0.0.1:8080\nroutes: []\n", "at least one route"},
		{"null route", validFile + "  -\n", "route #2: "},
		{"unknown top field", validFile + "debug: true\n", "field debug not found"},
		{"unknown limits field", validFile + "limits: {max_conns: 1}\n", "field max_conns not found"},
		{"unknown route field", validFile + "    retries: 3\n", `route "acme-orders": line 9: field retries not found`},
		{"unknown timeout field", validFile + "    timeouts: {read: 1s}\n", "field read not found"},
		{"duplicate key", validFile + "    policy: public\n", "already defined"},
		{"limits without value", validFile + "limits:\n", "limits: line 9: has no value"},
		{"timeout without value", validFile + "    timeouts:\n      total:\n", `route "acme-orders": timeouts.total: line 10: has no value`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) { wantError(t, tc.data, tc.want) })
	}
}

func TestConfig_RejectedValues(t *testing.T) {
	// Each case sets one field of validFile to a bad value.
	fields := map[string]struct {
		line, format, label string
		values              []string
	}{
		"listen": {"listen: 127.0.0.1:8080", "listen: %s", "listen:", []string{
			`""`, "8080", "':8080'", "0.0.0.0:8080", "'[::]:8080'", "192.168.1.5:80", "example.com:80",
			"localhost.example.com:80", "'[::ffff:127.0.0.1]:80'", "127.0.0.1", "127.0.0.1:http", "127.0.0.1:70000",
		}},
		"id":     {"id: acme-orders", "id: %s", "id:", []string{`""`, `" "`, "'a b'", "Acme"}},
		"tenant": {"tenant: acme", "tenant: %s", "tenant:", []string{`""`, "'acme '", "ACME"}},
		"host": {"host: api.acme.test", "host: %s", "host:", []string{
			`""`, "api.acme.test:80", "'*.acme.test'", "'api acme.test'", "' api.acme.test'", "api_acme.test",
			"api..test", ".acme.test", "acme.test.", "-acme.test", "a/b", "user@acme.test", "\u212a.test",
			"'[::1]'", strings.Repeat("a", 64) + ".test",
		}},
		"path_prefix": {"path_prefix: /orders", "path_prefix: %s", "path_prefix:", []string{
			`""`, "orders", "/a/../b", "/..", "/a..b", "/.", "/./a", "/a/.", "//", "/a//b", "/a//",
			"/a%2fb", "/%2e%2e", `'/a\b'`, "'/a?x=1'", "'/a#f'", "'/a b'", "/café",
		}},
		"backend": {"backend: http://127.0.0.1:9001", "backend: %s", "backend:", []string{
			`""`, "127.0.0.1:9001", "/relative", "//host", "ftp://host", "http://", "'http:opaque'", "http://:80",
			"http://u@host", "http://u:p@host", "'http://host?a=1'", "'http://host?'", "'http://host#f'", "'http://host#'",
			"http://host/api", "http://host//", "http://host:0", "http://host:99999", "'http://host:'", "'http://ho st'",
		}},
	}
	for field, f := range fields {
		for _, value := range f.values {
			t.Run(field+" "+value, func(t *testing.T) {
				wantError(t, edit(t, f.line, strings.Replace(f.format, "%s", value, 1)), f.label)
			})
		}
	}
}

func TestConfig_RejectedNumbersAndDurations(t *testing.T) {
	groups := []struct {
		format, label string
		values        []string
	}{
		{"limits: {read_header_timeout: %s}", "limits.read_header_timeout:", []string{"0", "0s", "-1s", "5", "soon"}},
		{"limits: {idle_timeout: %s}", "limits.idle_timeout:", []string{"0s"}},
		{"limits: {body_idle_timeout: %s}", "limits.body_idle_timeout:", []string{"0s"}},
		{"limits: {max_header_bytes: %s}", "limits.max_header_bytes:", []string{"0", "-1", "1.5", "16k"}},
		{"limits: {max_header_count: %s}", "limits.max_header_count:", []string{"0", "-1"}},
		{"    max_body_bytes: %s", `route "acme-orders": max_body_bytes:`, []string{"0", "-1", "0.5", `""`, "9223372036854775808"}},
		{"    timeouts: {connect: %s}", `route "acme-orders": timeouts.connect:`, []string{"0s", "-1s"}},
		{"    timeouts: {first_byte: %s}", `route "acme-orders": timeouts.first_byte:`, []string{"0"}},
		{"    timeouts: {response_idle: %s}", `route "acme-orders": timeouts.response_idle:`, []string{"0s", "5m1s"}},
		{"    timeouts: {total: %s}", `route "acme-orders": timeouts.total:`, []string{"0s", "5m1s", "1000h"}},
		// connect and first_byte must fit inside total, including defaults.
		{"    timeouts: {connect: %s, total: 30s}", "timeouts.connect:", []string{"31s"}},
		{"    timeouts: {first_byte: %s, total: 30s}", "timeouts.first_byte:", []string{"31s"}},
		{"    timeouts: {total: %s}", "timeouts.first_byte:", []string{"5s"}},
	}
	for _, g := range groups {
		for _, value := range g.values {
			line := strings.Replace(g.format, "%s", value, 1)
			t.Run(line, func(t *testing.T) { wantError(t, validFile+line+"\n", g.label) })
		}
	}
}

func TestConfig_Conflicts(t *testing.T) {
	if _, err := Parse([]byte(second("acme-orders", "globex", "api.globex.test", "/orders"))); err != nil {
		t.Errorf("T-84: two tenants may use the same route ID: %v", err)
	}
	tests := []struct{ name, data, want string }{
		{"duplicate id", second("acme-orders", "acme", "api.acme.test", "/users"), "id: used by more than one"},
		{"duplicate match", second("b", "acme", "api.acme.test", "/orders"), `already claimed by route "acme-orders"`},
		{"duplicate after normalising", second("b", "acme", "API.ACME.TEST", "/orders/"), `route "b": host and path_prefix:`},
		{"two tenants, same path", second("b", "globex", "api.acme.test", "/orders"), `belongs to tenant "acme"`},
		{"two tenants, same host", second("b", "globex", "Api.Acme.Test", "/users"), `route "b": host:`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) { wantError(t, tc.data, tc.want) })
	}
}

func TestConfig_ReportsEveryProblem(t *testing.T) {
	wantError(t, `listen: 0.0.0.0:80
extra: 1
routes:
  - id: a
  - backend: ftp://x
`,
		"field extra", "listen:", `route "a": tenant:`, `route "a": host:`, `route "a": path_prefix:`,
		`route "a": policy:`, `route "a": backend:`, "route #2: id:", "route #2: backend:")
}

func TestConfig_ErrorsDoNotLeakBackendPassword(t *testing.T) {
	for _, backend := range []string{"http://u:hunter2@host", "'http://u:hunter2@ho st'", "ftp://u:hunter2@host"} {
		_, err := Parse([]byte(edit(t, "http://127.0.0.1:9001", backend)))
		if err == nil {
			t.Fatalf("accepted %s", backend)
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("password in error: %v", err)
		}
	}
}

func TestConfig_Load(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "absent.yaml")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
	path := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("error should name the file: %v", err)
	}
}
