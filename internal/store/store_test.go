package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3/lock"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/testenv"
)

func TestSnapshotRoundTripsEveryField(t *testing.T) {
	e := newEnv(t)
	a, b := e.tenant(), e.tenant()
	suffix := random()
	// Load through the real loader, so the values are the ones it produces.
	want, err := config.Parse([]byte(strings.NewReplacer("TA", a, "TB", b, "SFX", suffix).Replace(`
listen: 127.0.0.1:8080
tenants:
  - id: TA
    issuer:
      url: https://issuer.test/realm
      jwks_url: https://issuer.test/keys?v=1
      audience: orders
      algorithms: [ES256, EdDSA]
      allow_plain_jwt_type: true
  - id: TB
routes:
  - id: a-SFX
    tenant: TA
    host: a-SFX.test
    path_prefix: /orders
    policy: protected
    scopes: [orders:write, orders:read]
    rate_limit: {per_minute: 7, burst: 3}
    redis_down: strict
    backend: https://backend.test:9443
    max_body_bytes: 9000000000
    timeouts: {connect: 1ns, first_byte: 1500ms, response_idle: 4m, total: 5m}
  - id: b-SFX
    tenant: TB
    host: b-SFX.test
    path_prefix: /
    policy: public
    backend: http://[::1]:9001/
`)))
	if err != nil {
		t.Fatal(err)
	}
	e.apply(want)

	for i, tenant := range []string{a, b} {
		got, routes, ok := e.loaded(tenant)
		if !ok || !reflect.DeepEqual(got, want.Tenants[tenant]) {
			t.Errorf("tenant = %+v (issuer %+v), want %+v", got, got.Issuer, want.Tenants[tenant])
		}
		if len(routes) != 1 || !reflect.DeepEqual(routes[0], want.Routes[i]) {
			t.Errorf("routes = %+v, want %+v", routes, want.Routes[i])
		}
	}
}

func TestSnapshotOrderIsStable(t *testing.T) {
	e := newEnv(t)
	tenant := e.tenant()
	host := random() + ".test"
	e.apply(snapshot([]config.Route{
		route(t, tenant, host, "/c"), route(t, tenant, host, "/a"), route(t, tenant, host, "/b"),
	}, config.Tenant{ID: tenant}))
	_, routes, _ := e.loaded(tenant)
	var got []string
	for _, r := range routes {
		got = append(got, r.PathPrefix)
	}
	if strings.Join(got, " ") != "/a /b /c" {
		t.Errorf("order = %v", got)
	}
}

func TestApplyReplacesOnlyListedTenants(t *testing.T) {
	e := newEnv(t)
	rec := e.key()
	a, other := rec.Tenant, e.tenant()
	issuer := &config.Issuer{URL: "https://i.test", JWKSURL: "https://i.test/k", Audience: "a", Algorithms: []string{"RS256"}}
	hostA, hostOther := random()+".test", random()+".test"

	e.apply(snapshot([]config.Route{route(t, a, hostA, "/old"), route(t, other, hostOther, "/keep")},
		config.Tenant{ID: a, Issuer: issuer}, config.Tenant{ID: other, Issuer: issuer}))
	e.apply(snapshot([]config.Route{route(t, a, hostA, "/new")}, config.Tenant{ID: a}))

	got, routes, _ := e.loaded(a)
	if got.Issuer != nil || len(routes) != 1 || routes[0].PathPrefix != "/new" {
		t.Errorf("listed tenant: issuer %v, routes %+v", got.Issuer, routes)
	}
	got, routes, _ = e.loaded(other)
	if got.Issuer == nil || len(routes) != 1 || routes[0].PathPrefix != "/keep" {
		t.Errorf("unlisted tenant changed: issuer %v, routes %+v", got.Issuer, routes)
	}
	if _, err := e.store.APIKey(e.ctx, a, rec.ID); err != nil {
		t.Errorf("Apply lost a key: %v", err)
	}

	// A failure part way through changes nothing.
	bad := route(t, a, hostA, "/bad")
	bad.MaxBodyBytes = 0
	if err := e.admin.Apply(e.ctx, snapshot([]config.Route{route(t, a, hostA, "/x"), bad}, config.Tenant{ID: a})); err == nil {
		t.Fatal("invalid route accepted")
	}
	if _, routes, _ = e.loaded(a); len(routes) != 1 || routes[0].PathPrefix != "/new" {
		t.Errorf("failed Apply left %+v", routes)
	}

	if err := e.admin.Apply(e.ctx, snapshot([]config.Route{route(t, other, hostOther, "/x")}, config.Tenant{ID: a})); err == nil {
		t.Error("route for an unlisted tenant accepted")
	}
}

func TestApplyMovesAHostWhenBothTenantsAreListed(t *testing.T) {
	e := newEnv(t)
	// Both orders of the tenant IDs, because Apply works through them sorted.
	first, second := e.tenant(), e.tenant()
	host := random() + ".test"
	e.apply(snapshot([]config.Route{route(t, first, host, "/a")}, config.Tenant{ID: first}))
	for _, to := range []string{second, first} {
		e.apply(snapshot([]config.Route{route(t, to, host, "/a")}, config.Tenant{ID: first}, config.Tenant{ID: second}))
		if _, routes, _ := e.loaded(to); len(routes) != 1 || routes[0].Host != host {
			t.Errorf("host did not move to %s: %+v", to, routes)
		}
	}
}

func TestApplyRunsOneAtATime(t *testing.T) {
	e := newEnv(t)
	tenant := e.tenant()
	// The tenant must exist already. Creating it would itself make the calls wait
	// for each other, and hide a missing lock.
	e.apply(snapshot(nil, config.Tenant{ID: tenant}))
	host := random() + ".test"
	var snaps []*config.Snapshot
	for range 8 {
		snaps = append(snaps, snapshot([]config.Route{route(t, tenant, host, "/"+random())}, config.Tenant{ID: tenant}))
	}
	var wg sync.WaitGroup
	for _, s := range snaps {
		wg.Go(func() {
			if err := e.admin.Apply(e.ctx, s); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if _, routes, _ := e.loaded(tenant); len(routes) != 1 {
		t.Errorf("got %d routes, want exactly one Apply to win", len(routes))
	}
}

func TestKeysCreateRevokeList(t *testing.T) {
	e := newEnv(t)
	first := e.key()
	tenant := first.Tenant
	other := e.key()

	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)
	second := identity.KeyRecord{
		ID: random(), Tenant: tenant, ClientID: "partner",
		Hash: sha256.Sum256([]byte("second")), ExpiresAt: expires,
	}
	if err := e.admin.CreateKey(e.ctx, second); err != nil {
		t.Fatal(err)
	}

	got, err := e.store.APIKey(e.ctx, tenant, second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.CreatedAt.IsZero() {
		t.Error("CreatedAt not set")
	}
	second.CreatedAt = got.CreatedAt
	if !reflect.DeepEqual(got, second) {
		t.Errorf("got %+v, want %+v", got, second)
	}

	if _, err := e.store.APIKey(e.ctx, other.Tenant, first.ID); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("another tenant's key: %v", err)
	}
	if err := e.admin.RevokeKey(e.ctx, other.Tenant, first.ID); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("revoking another tenant's key: %v", err)
	}
	if err := e.admin.RevokeKey(e.ctx, tenant, "missing"); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("revoking a missing key: %v", err)
	}

	if err := e.admin.RevokeKey(e.ctx, tenant, first.ID); err != nil {
		t.Fatal(err)
	}
	revoked, err := e.store.APIKey(e.ctx, tenant, first.ID)
	if err != nil || revoked.RevokedAt.IsZero() {
		t.Fatalf("revoked key: %+v, %v", revoked, err)
	}
	if err := e.admin.RevokeKey(e.ctx, tenant, first.ID); err != nil {
		t.Fatal(err)
	}
	keys, err := e.admin.ListKeys(e.ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0].ID != first.ID || keys[1].ID != second.ID {
		t.Fatalf("keys = %+v", keys)
	}
	if !keys[0].RevokedAt.Equal(revoked.RevokedAt) || !keys[1].RevokedAt.IsZero() {
		t.Errorf("revocation times = %v, %v", keys[0].RevokedAt, keys[1].RevokedAt)
	}
}

func TestS13_KeyCannotPointAtAnotherTenantsClient(t *testing.T) {
	e := newEnv(t)
	a, b := e.key(), e.key()
	if err := e.admin.CreateClient(e.ctx, b.Tenant, "only-b"); err != nil {
		t.Fatal(err)
	}
	err := e.admin.CreateKey(e.ctx, identity.KeyRecord{ID: random(), Tenant: a.Tenant, ClientID: "only-b"})
	wantCode(t, err, foreignKeyViolation, "key for another tenant's client")

	wantCode(t, e.admin.CreateClient(e.ctx, a.Tenant, "partner"), uniqueViolation, "duplicate client")
	wantCode(t, e.admin.CreateClient(e.ctx, "t-"+random(), "x"), foreignKeyViolation, "unknown tenant")
}

// emptyDatabase creates a throwaway database and returns its name and the
// owner's URL for it. It is dropped when the test ends.
func emptyDatabase(t *testing.T) (name, ownerURL string) {
	t.Helper()
	u, err := url.Parse(testenv.Postgres(t, "owner"))
	if err != nil {
		t.Fatal(err)
	}
	name = "store_migrate_" + random()
	u.Path = "/" + name
	su := superuser(t, "")
	ident := pgx.Identifier{name}.Sanitize()
	if _, err := su.Exec(context.Background(), "CREATE DATABASE "+ident+" OWNER gateway_owner"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := su.Exec(context.Background(), "DROP DATABASE "+ident+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
	})
	return name, u.String()
}

func TestMigrateInParallelOnAnEmptyDatabase(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, ownerURL := emptyDatabase(t)

	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if err := Migrate(ctx, ownerURL); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if err := Migrate(ctx, ownerURL); err != nil {
		t.Errorf("migrating again: %v", err)
	}
}

// The parallel test alone can pass by luck of timing, so this one holds the lock
// itself and checks that Migrate waits for it.
func TestMigrateWaitsForTheAdvisoryLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	name, ownerURL := emptyDatabase(t)
	holder := superuser(t, name) // advisory locks are per database
	if _, err := holder.Exec(ctx, "SELECT pg_advisory_lock($1)", lock.DefaultLockID); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- Migrate(ctx, ownerURL) }()
	select {
	case err := <-done:
		t.Fatalf("Migrate did not wait for the lock: %v", err)
	case <-time.After(1500 * time.Millisecond):
	}
	if _, err := holder.Exec(ctx, "SELECT pg_advisory_unlock($1)", lock.DefaultLockID); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestErrorsDoNotContainPasswords(t *testing.T) {
	const secret = "hunter2-secret"
	for _, u := range []string{
		"postgres://gateway_app:" + secret + "@127.0.0.1:55432/gateway?sslmode=disable", // wrong password
		"postgres://gateway_app:" + secret + "@127.0.0.1:1/gateway?sslmode=disable",     // nothing listening
		"postgres://gateway_app:" + secret + "@127.0.0.1:port/gateway",                  // unparsable
		"host=127.0.0.1 password=" + secret + " sslmode=bogus",
	} {
		for _, connect := range []func(context.Context) error{
			func(ctx context.Context) error { _, err := Open(ctx, u); return err },
			func(ctx context.Context) error { _, err := OpenAdmin(ctx, u, "tester"); return err },
			func(ctx context.Context) error { return Migrate(ctx, u) },
		} {
			ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond) // or it would wait for Postgres to start
			err := connect(ctx)
			cancel()
			if err == nil {
				t.Errorf("connected with a bad URL")
			} else if strings.Contains(err.Error(), secret) {
				t.Errorf("error contains the password: %v", err)
			}
		}
	}
}

// An Apply that lands while a Snapshot is being read must not be half visible.
func TestSnapshotSeesAnApplyWholly(t *testing.T) {
	e := newEnv(t)
	tenant := e.tenant()
	host := random() + ".test"
	version := func(v string) *config.Snapshot {
		issuer := &config.Issuer{URL: "https://i.test", JWKSURL: "https://i.test/k", Audience: v, Algorithms: []string{"RS256"}}
		return snapshot([]config.Route{route(t, tenant, host, "/"+v)}, config.Tenant{ID: tenant, Issuer: issuer})
	}
	versions := []*config.Snapshot{version("one"), version("two")}
	e.apply(versions[0])

	stop := make(chan struct{})
	var wg sync.WaitGroup
	defer wg.Wait()
	defer close(stop)
	wg.Go(func() {
		for i := 1; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if err := e.admin.Apply(e.ctx, versions[i%2]); err != nil {
				t.Error(err)
				return
			}
		}
	})
	for range 300 {
		got, routes, _ := e.loaded(tenant)
		if got.Issuer == nil || len(routes) != 1 || routes[0].PathPrefix != "/"+got.Issuer.Audience {
			t.Fatalf("mixed snapshot: issuer %+v, routes %+v", got.Issuer, routes)
		}
	}
}
