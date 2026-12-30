package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apikey"
	"github.com/Jason-Lukose/secure-api-gateway/internal/console"
	"github.com/Jason-Lukose/secure-api-gateway/internal/store"
	"github.com/Jason-Lukose/secure-api-gateway/internal/testenv"
)

func ctl(t *testing.T, args ...string) (out, errOut string, err error) {
	t.Helper()
	env := map[string]string{"ADMIN_DATABASE_URL": testenv.Postgres(t, "admin"), "OWNER_DATABASE_URL": testenv.Postgres(t, "owner")}
	var o, e bytes.Buffer
	err = run(t.Context(), args, &o, &e, func(k string) string { return env[k] })
	return o.String(), e.String(), err
}

func routeFile(t *testing.T, tenant, prefixes string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("listen: 127.0.0.1:0\nroutes:\n")
	for i, p := range strings.Split(prefixes, ",") {
		b.WriteString("  - {id: " + tenant + "-" + string(rune('a'+i)) + ", tenant: " + tenant + ", host: " + tenant + ".test, path_prefix: " + p +
			", policy: protected, scopes: [\"orders:read\"], backend: \"https://backend.example.com\"}\n")
	}
	path := filepath.Join(t.TempDir(), "routes.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestS10_KeyIsShownOnce(t *testing.T) {
	_, _, err := ctl(t, "migrate")
	must(t, err)
	tenant := testenv.Tenant(t)
	_, _, err = ctl(t, "apply", "-f", routeFile(t, tenant, "/a"))
	must(t, err)
	_, _, err = ctl(t, "client-create", "-tenant", tenant, "-client", "partner")
	must(t, err)

	out, logs, err := ctl(t, "key-create", "-tenant", tenant, "-client", "partner", "-scopes", "orders:read", "-expires", "1h")
	must(t, err)
	key := strings.TrimSpace(out)
	id, secret := strings.Split(key, "_")[1], strings.Split(key, "_")[2]
	if !strings.Contains(logs, id) || !strings.Contains(logs, `"actor"`) || strings.Contains(logs, secret) {
		t.Fatalf("log must name the key ID and actor but not the secret: %s", logs)
	}

	st, err := store.Open(t.Context(), testenv.Postgres(t, "app"))
	must(t, err)
	defer st.Close()
	verify := func() error {
		_, _, err := apikey.NewVerifier(st.APIKey, 0).Verify(t.Context(), tenant, key)
		return err
	}
	must(t, verify())

	list, _, err := ctl(t, "key-list", "-tenant", tenant)
	must(t, err)
	if !strings.Contains(list, id) || strings.Contains(list, secret) {
		t.Fatalf("list: %s", list)
	}
	// A key given as an argument would stay in shell history, and must not be echoed.
	if _, logs, err := ctl(t, "key-revoke", "-tenant", tenant, key); err == nil || strings.Contains(err.Error()+logs, secret) {
		t.Fatalf("extra argument: %v %s", err, logs)
	}
	_, _, err = ctl(t, "key-revoke", "-tenant", tenant, "-key", id)
	must(t, err)
	if verify() == nil {
		t.Fatal("revoked key still works")
	}
}

func TestApplyRefusesRoutesTheGatewayCouldNotLoad(t *testing.T) {
	_, _, err := ctl(t, "migrate")
	must(t, err)
	tenant := testenv.Tenant(t)
	if _, _, err := ctl(t, "apply", "-f", routeFile(t, tenant, "/a,/A")); err == nil {
		t.Fatal("stored two prefixes that differ only by case")
	}
}

func TestBadArguments(t *testing.T) {
	for _, args := range [][]string{
		{}, {"nope", "-tenant", "acme"}, {"key-create", "-client", "c"},
		{"key-create", "-tenant", "acme", "-client", "c", "-scopes", ""},
		{"key-create", "-tenant", "acme", "-client", "c", "-scopes", "a", "-expires", "-1h"},
		{"user-invite", "-tenant", "acme", "-email", "a@b.test", "-role", "admin"},
		{"user-invite", "-tenant", "acme", "-email", "a@b.test", "-role", "admin", "-issuer", "idp"},
		{"user-invite", "-tenant", "acme", "-email", "a@b.test", "-role", "owner", "-issuer", "https://idp.test"},
		{"user-invite", "-tenant", "acme", "-email", "A <a@b.test>", "-role", "admin", "-issuer", "https://idp.test"},
		{"user-role", "-tenant", "acme", "-email", "a@b.test"},
		{"user-remove", "-tenant", "acme"},
	} {
		if _, _, err := ctl(t, args...); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
}

func TestS12_OperatorManagesUsers(t *testing.T) {
	_, _, err := ctl(t, "migrate")
	must(t, err)
	tenant := testenv.Tenant(t)
	_, _, err = ctl(t, "apply", "-f", routeFile(t, tenant, "/a"))
	must(t, err)
	email := tenant + "@people.test"
	_, logs, err := ctl(t, "user-invite", "-tenant", tenant, "-email", email, "-role", "admin", "-issuer", "https://idp.test")
	must(t, err)
	if !strings.Contains(logs, email) || !strings.Contains(logs, `"actor"`) {
		t.Errorf("log: %s", logs)
	}
	st, err := store.OpenConsole(t.Context(), testenv.Postgres(t, "console"))
	must(t, err)
	defer st.Close()
	session := [32]byte{}
	copy(session[:], tenant)
	p, err := st.SignIn(t.Context(), console.Login{Issuer: "https://idp.test", Subject: tenant, Email: email}, session)
	must(t, err)
	if p.Tenant != tenant || p.Role != console.Admin {
		t.Errorf("signed in as %+v", p)
	}
	_, _, err = ctl(t, "user-role", "-tenant", tenant, "-email", email, "-role", "viewer")
	must(t, err)
	if p, err = st.Session(t.Context(), session); err != nil || p.Role != console.Viewer {
		t.Errorf("after user-role: %+v, %v", p, err)
	}
	_, _, err = ctl(t, "user-remove", "-tenant", tenant, "-email", email)
	must(t, err)
	if _, err = st.Session(t.Context(), session); err == nil {
		t.Error("the session of a removed user still works")
	}
	entries, err := st.Audit(t.Context(), tenant, 0, 10)
	must(t, err)
	var got []string
	for _, e := range entries {
		got = append(got, e.Action)
		if !strings.HasPrefix(e.Actor, "operator:") || e.Actor == "operator:" {
			t.Errorf("actor %q", e.Actor)
		}
	}
	if strings.Join(got, " ") != "user.remove user.role user.invite config.apply" {
		t.Errorf("audit log: %v", got)
	}
}
