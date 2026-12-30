package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/testenv"
)

// env is one test's connections. Everything it creates belongs to a tenant it
// named through env.tenant, and is deleted when the test ends.
type env struct {
	t     *testing.T
	ctx   context.Context
	store *Store
	admin *Admin
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := Migrate(ctx, testenv.Postgres(t, "owner")); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, testenv.Postgres(t, "app"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	a, err := OpenAdmin(ctx, testenv.Postgres(t, "admin"), "tester")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return &env{t: t, ctx: ctx, store: s, admin: a}
}

func random() string { return strings.ToLower(rand.Text()[:12]) }

// tenant returns a new random tenant ID; its rows are removed after the test.
func (e *env) tenant() string {
	e.t.Helper()
	return testenv.Tenant(e.t)
}

// superuser connects past row security, only to clean up and to create
// throwaway databases. The password is the local one from compose.yaml.
func superuser(t *testing.T, database string) *pgx.Conn {
	t.Helper()
	u, err := url.Parse(testenv.Postgres(t, "owner"))
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("postgres", "local-superuser-only")
	if database != "" {
		u.Path = "/" + database
	}
	return connect(t, u.String())
}

func raw(t *testing.T, role string) *pgx.Conn {
	t.Helper()
	return connect(t, testenv.Postgres(t, role))
}

func connect(t *testing.T, rawURL string) *pgx.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := pgx.Connect(ctx, rawURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func route(t *testing.T, tenant, host, prefix string) config.Route {
	t.Helper()
	backend, err := url.Parse("http://127.0.0.1:9001")
	if err != nil {
		t.Fatal(err)
	}
	return config.Route{
		ID: "r-" + random(), Tenant: tenant, Host: host, PathPrefix: prefix,
		Policy: config.PolicyPublic, RedisDown: config.RedisDownAuto,
		RateLimit: config.RateLimit{PerMinute: 600, Burst: 60},
		Backend:   backend, MaxBodyBytes: 1 << 20,
		Timeouts: config.Timeouts{Connect: time.Second, FirstByte: time.Second, ResponseIdle: time.Second, Total: time.Second},
	}
}

func snapshot(routes []config.Route, tenants ...config.Tenant) *config.Snapshot {
	s := &config.Snapshot{Tenants: map[string]config.Tenant{}, Routes: routes}
	for _, t := range tenants {
		s.Tenants[t.ID] = t
	}
	return s
}

func (e *env) apply(snap *config.Snapshot) {
	e.t.Helper()
	if err := e.admin.Apply(e.ctx, snap); err != nil {
		e.t.Fatal(err)
	}
}

// loaded returns the part of the stored snapshot that belongs to tenant.
func (e *env) loaded(tenant string) (config.Tenant, []config.Route, bool) {
	e.t.Helper()
	snap, err := e.store.Snapshot(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	var routes []config.Route
	for _, r := range snap.Routes {
		if r.Tenant == tenant {
			routes = append(routes, r)
		}
	}
	got, ok := snap.Tenants[tenant]
	return got, routes, ok
}

// key creates a tenant with one client and one key.
func (e *env) key() identity.KeyRecord {
	e.t.Helper()
	tenant := e.tenant()
	e.apply(snapshot(nil, config.Tenant{ID: tenant}))
	if err := e.admin.CreateClient(e.ctx, tenant, "partner"); err != nil {
		e.t.Fatal(err)
	}
	rec := identity.KeyRecord{
		ID: random(), Tenant: tenant, ClientID: "partner",
		Hash: sha256.Sum256([]byte(rand.Text())), Scopes: []string{"orders:read"},
	}
	if err := e.admin.CreateKey(e.ctx, rec); err != nil {
		e.t.Fatal(err)
	}
	return rec
}

// wantCode fails unless err is a Postgres error with this SQLSTATE.
func wantCode(t *testing.T, err error, code, what string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code {
		t.Errorf("%s: got %v, want SQLSTATE %s", what, err, code)
	}
}

const denied = "42501" // insufficient_privilege, also a row security violation
