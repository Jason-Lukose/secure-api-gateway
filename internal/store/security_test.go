package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/store/db"
	"github.com/Jason-Lukose/secure-api-gateway/internal/testenv"
)

// column returns the rows of a query that selects one text column.
func column(t *testing.T, c interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, query string, args ...any) []string {
	t.Helper()
	rows, err := c.Query(context.Background(), query, args...)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return out
}

// asTenant runs fn in a transaction with app.tenant_id set, then rolls back.
func asTenant(t *testing.T, c *pgx.Conn, tenant string, fn func(pgx.Tx)) {
	t.Helper()
	tx, err := c.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(context.Background(), "SELECT set_config('app.tenant_id', $1, true)", tenant); err != nil {
		t.Fatal(err)
	}
	fn(tx)
}

const (
	allKeys    = "SELECT tenant_id FROM api_keys"
	allClients = "SELECT tenant_id FROM clients"
)

func TestS13_RowSecurityBlocksUnscopedQuery(t *testing.T) {
	e := newEnv(t)
	a, b := e.key(), e.key()
	ctx := context.Background()

	for role, queries := range map[string][]string{
		"app":   {allKeys},
		"admin": {allKeys, allClients},
		"owner": {allKeys, allClients, // FORCE: even the owner has no way in
			"SELECT tenant_id FROM webhook_endpoints", "SELECT tenant_id FROM webhook_secrets"},
	} {
		t.Run(role+" without a tenant sees nothing", func(t *testing.T) {
			c := raw(t, role)
			for _, q := range queries {
				if got := column(t, c, q); len(got) != 0 {
					t.Errorf("%s returned %d rows", q, len(got))
				}
			}
		})
	}

	for role, queries := range map[string][]string{"app": {allKeys}, "admin": {allKeys, allClients}} {
		t.Run(role+" with a tenant sees only that tenant", func(t *testing.T) {
			asTenant(t, raw(t, role), a.Tenant, func(tx pgx.Tx) {
				for _, q := range queries {
					if got := column(t, tx, q); !slices.Equal(got, []string{a.Tenant}) {
						t.Errorf("%s returned tenants %v, want only %s", q, got, a.Tenant)
					}
				}
			})
		})
	}

	// Publishing checks that the receiving client exists, one tenant at a time.
	t.Run("app sees only its tenant's clients and cannot change them", func(t *testing.T) {
		if got := column(t, raw(t, "app"), allClients); len(got) != 0 {
			t.Errorf("without a tenant: %d rows", len(got))
		}
		asTenant(t, raw(t, "app"), a.Tenant, func(tx pgx.Tx) {
			if got := column(t, tx, allClients); !slices.Equal(got, []string{a.Tenant}) {
				t.Errorf("with a tenant: %v", got)
			}
		})
		asTenant(t, raw(t, "app"), a.Tenant, func(tx pgx.Tx) {
			_, err := tx.Exec(ctx, "INSERT INTO clients (tenant_id, id) VALUES ($1, 'intruder')", a.Tenant)
			wantCode(t, err, denied, "app insert client")
		})
	})

	t.Run("worker has no access to keys, clients, or routes", func(t *testing.T) {
		for _, q := range []string{allKeys, allClients, "SELECT tenant_id FROM routes", "SELECT id FROM tenants", "SELECT tenant_id FROM issuers"} {
			_, err := raw(t, "worker").Exec(ctx, q)
			wantCode(t, err, denied, q)
		}
	})

	hash := sha256.Sum256(nil)
	insertClient := "INSERT INTO clients (tenant_id, id) VALUES ($1, 'intruder')"
	insertKey := "INSERT INTO api_keys (tenant_id, id, client_id, hash, scopes) VALUES ($1, 'intruder', 'partner', $2, '{}')"

	t.Run("admin without a tenant cannot write", func(t *testing.T) {
		c := raw(t, "admin")
		_, err := c.Exec(ctx, insertClient, b.Tenant)
		wantCode(t, err, denied, "insert client")
		_, err = c.Exec(ctx, insertKey, b.Tenant, hash[:])
		wantCode(t, err, denied, "insert key")
		tag, err := c.Exec(ctx, "UPDATE api_keys SET revoked_at = now()")
		if err != nil || tag.RowsAffected() != 0 {
			t.Errorf("unscoped update changed %d rows, err %v", tag.RowsAffected(), err)
		}
	})

	t.Run("admin in one tenant cannot write another", func(t *testing.T) {
		for _, q := range []struct {
			sql  string
			args []any
		}{{insertClient, []any{b.Tenant}}, {insertKey, []any{b.Tenant, hash[:]}}} {
			asTenant(t, raw(t, "admin"), a.Tenant, func(tx pgx.Tx) {
				_, err := tx.Exec(ctx, q.sql, q.args...)
				wantCode(t, err, denied, q.sql)
			})
		}
		asTenant(t, raw(t, "admin"), a.Tenant, func(tx pgx.Tx) {
			tag, err := tx.Exec(ctx, "UPDATE api_keys SET revoked_at = now() WHERE tenant_id = $1", b.Tenant)
			if err != nil || tag.RowsAffected() != 0 {
				t.Errorf("update of another tenant changed %d rows, err %v", tag.RowsAffected(), err)
			}
		})
	})
}

func TestS13_TenantSettingDoesNotLeakAcrossPool(t *testing.T) {
	e := newEnv(t)
	rec := e.key()

	// One connection, so every statement below reuses it.
	pool, err := openPool(e.ctx, testenv.Postgres(t, "app"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	s := &Store{pool: pool}

	check := func(after string) {
		t.Helper()
		var setting string
		var visible int
		err := pool.QueryRow(e.ctx,
			"SELECT coalesce(current_setting('app.tenant_id', true), ''), (SELECT count(*) FROM api_keys)",
		).Scan(&setting, &visible)
		if err != nil {
			t.Fatal(err)
		}
		if setting != "" || visible != 0 {
			t.Errorf("after %s: the next query has tenant %q and sees %d keys", after, setting, visible)
		}
	}

	if _, err := s.APIKey(e.ctx, rec.Tenant, rec.ID); err != nil {
		t.Fatal(err)
	}
	check("a successful lookup")
	if _, err := s.APIKey(e.ctx, rec.Tenant, "missing"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("missing key: %v", err)
	}
	check("a failed lookup")
}

func TestS13_HostBelongsToOneTenant(t *testing.T) {
	e := newEnv(t)
	a, b := e.tenant(), e.tenant()
	host := random() + ".test"
	e.apply(snapshot([]config.Route{route(t, a, host, "/a")}, config.Tenant{ID: a}))

	err := e.admin.Apply(e.ctx, snapshot([]config.Route{route(t, b, host, "/b")}, config.Tenant{ID: b}))
	wantCode(t, err, uniqueViolation, "second tenant claims the host")
	if _, _, ok := e.loaded(b); ok {
		t.Error("the refused Apply left its tenant behind")
	}
	err = e.admin.Apply(e.ctx, snapshot(
		[]config.Route{route(t, a, host, "/a"), route(t, b, host, "/b")},
		config.Tenant{ID: a}, config.Tenant{ID: b}))
	wantCode(t, err, uniqueViolation, "two tenants in one Apply")

	// The database refuses it without help from the code.
	e.apply(snapshot(nil, config.Tenant{ID: b}))
	_, err = raw(t, "admin").Exec(e.ctx, `INSERT INTO routes
		SELECT $1, $2, host, '/raw', policy, scopes, rate_per_minute, rate_burst, redis_down, backend,
		       max_body_bytes, connect_timeout_ns, first_byte_timeout_ns, response_idle_timeout_ns, total_timeout_ns
		FROM routes WHERE host = $3`, "r-"+random(), b, host)
	wantCode(t, err, exclusionViolation, "raw insert")

	// One tenant may have several paths on its host, but each path once.
	e.apply(snapshot([]config.Route{route(t, a, host, "/a"), route(t, a, host, "/b")}, config.Tenant{ID: a}))
	err = e.admin.Apply(e.ctx, snapshot([]config.Route{route(t, a, host, "/a"), route(t, a, host, "/a")}, config.Tenant{ID: a}))
	wantCode(t, err, uniqueViolation, "same host and path twice")
}

func TestS10_OnlyHashIsStored(t *testing.T) {
	e := newEnv(t)
	rec := e.key()
	ctx := context.Background()

	// Exactly these columns. A new one must be looked at before this test is changed.
	got := column(t, raw(t, "admin"), `SELECT column_name || ' ' || udt_name FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'api_keys' ORDER BY ordinal_position`)
	want := []string{
		"tenant_id text", "id text", "client_id text", "hash bytea", "scopes _text",
		"expires_at timestamptz", "revoked_at timestamptz", "created_at timestamptz",
	}
	if !slices.Equal(got, want) {
		t.Errorf("api_keys columns = %v, want %v", got, want)
	}

	// A whole key fits neither the hash column nor the ID column.
	plaintext := "gwk_" + strings.Repeat("a", 16) + "_" + strings.Repeat("b", 52)
	hash := sha256.Sum256([]byte("x"))
	insert := "INSERT INTO api_keys (tenant_id, id, client_id, hash, scopes) VALUES ($1, $2, 'partner', $3, '{}')"
	for what, args := range map[string][]any{
		"key as hash": {rec.Tenant, "k1", []byte(plaintext)},
		"short hash":  {rec.Tenant, "k2", hash[:31]},
		"key as id":   {rec.Tenant, plaintext, hash[:]},
	} {
		asTenant(t, raw(t, "admin"), rec.Tenant, func(tx pgx.Tx) {
			_, err := tx.Exec(ctx, insert, args...)
			wantCode(t, err, "23514", what) // check_violation
		})
	}

	// The gateway's role cannot write keys, even for the right tenant.
	for _, q := range []string{
		"INSERT INTO api_keys (tenant_id, id, client_id, hash, scopes) SELECT tenant_id, 'x', client_id, hash, scopes FROM api_keys",
		"UPDATE api_keys SET hash = hash",
		"UPDATE api_keys SET revoked_at = NULL",
		"DELETE FROM api_keys",
	} {
		asTenant(t, raw(t, "app"), rec.Tenant, func(tx pgx.Tx) {
			_, err := tx.Exec(ctx, q)
			wantCode(t, err, denied, q)
		})
	}
}

// Every privilege the roles hold, so that a new grant fails this test.
func TestS13_RolesHaveOnlyTheseGrants(t *testing.T) {
	newEnv(t)
	c := raw(t, "owner")
	got := column(t, c, `
		SELECT r || ' ' || t.relname || ' ' || p
		FROM pg_class t,
		     unnest(ARRAY['gateway_app','gateway_admin','gateway_worker','gateway_console']) r,
		     unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER','MAINTAIN']) p
		WHERE t.relnamespace = 'public'::regnamespace AND t.relkind IN ('r','v','m','p')
		  AND has_table_privilege(r, t.oid, p)
		UNION ALL
		SELECT r || ' ' || t.relname || '.' || a.attname || ' ' || p
		FROM pg_class t JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum > 0 AND NOT a.attisdropped,
		     unnest(ARRAY['gateway_app','gateway_admin','gateway_worker','gateway_console']) r,
		     unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) p
		WHERE t.relnamespace = 'public'::regnamespace AND t.relkind = 'r'
		  AND has_column_privilege(r, t.oid, a.attnum, p) AND NOT has_table_privilege(r, t.oid, p)
		ORDER BY 1`)
	want := []string{
		"gateway_admin api_keys INSERT", "gateway_admin api_keys SELECT", "gateway_admin api_keys.revoked_at UPDATE",
		"gateway_admin clients INSERT", "gateway_admin clients SELECT",
		// The operator's switch-off: no URL, body, or secret.
		"gateway_admin clients.disabled_at UPDATE",
		"gateway_admin webhook_endpoints.tenant_id SELECT", "gateway_admin webhook_endpoints.id SELECT",
		"gateway_admin webhook_endpoints.client_id SELECT", "gateway_admin webhook_endpoints.disabled_reason SELECT",
		"gateway_admin webhook_endpoints.disabled_reason UPDATE",
		"gateway_admin webhook_deliveries.tenant_id SELECT", "gateway_admin webhook_deliveries.id SELECT",
		"gateway_admin webhook_deliveries.endpoint_id SELECT", "gateway_admin webhook_deliveries.state SELECT",
		"gateway_admin webhook_deliveries.state UPDATE", "gateway_admin webhook_deliveries.next_attempt_at UPDATE",
		"gateway_admin issuers DELETE", "gateway_admin issuers INSERT", "gateway_admin issuers SELECT",
		"gateway_admin routes DELETE", "gateway_admin routes INSERT", "gateway_admin routes SELECT",
		"gateway_admin tenants INSERT", "gateway_admin tenants SELECT",
		"gateway_app api_keys SELECT", "gateway_app issuers SELECT",
		"gateway_app routes SELECT", "gateway_app tenants SELECT",
		// Webhooks. The gateway may write a secret and never read one back.
		"gateway_app clients SELECT",
		"gateway_app webhook_endpoints SELECT",
		"gateway_app webhook_endpoints INSERT",
		"gateway_app webhook_endpoints DELETE",
		"gateway_app webhook_endpoints.disabled_reason UPDATE",
		"gateway_app webhook_endpoints.failures UPDATE",
		"gateway_app webhook_endpoints.failing_since UPDATE",
		"gateway_app webhook_secrets.tenant_id SELECT",
		"gateway_app webhook_secrets.endpoint_id SELECT",
		"gateway_app webhook_secrets.id SELECT",
		"gateway_app webhook_secrets.created_at SELECT",
		"gateway_app webhook_secrets.expires_at SELECT",
		"gateway_app webhook_secrets INSERT",
		"gateway_app webhook_secrets.expires_at UPDATE",
		"gateway_app webhook_events SELECT",
		"gateway_app webhook_events INSERT",
		"gateway_app webhook_deliveries SELECT",
		"gateway_app webhook_deliveries INSERT",
		"gateway_app webhook_deliveries.state UPDATE",
		"gateway_app webhook_deliveries.round_start UPDATE",
		"gateway_app webhook_deliveries.next_attempt_at UPDATE",
		"gateway_app webhook_deliveries.lease_until UPDATE",
		"gateway_app webhook_attempts SELECT",
		"gateway_worker webhook_endpoints SELECT",
		"gateway_worker webhook_endpoints.disabled_reason UPDATE",
		"gateway_worker webhook_endpoints.failures UPDATE",
		"gateway_worker webhook_endpoints.failing_since UPDATE",
		"gateway_worker webhook_secrets SELECT",
		"gateway_worker webhook_secrets DELETE",
		"gateway_worker webhook_events SELECT",
		"gateway_worker webhook_events DELETE",
		"gateway_worker webhook_deliveries SELECT",
		"gateway_worker webhook_deliveries.state UPDATE",
		"gateway_worker webhook_deliveries.attempts UPDATE",
		"gateway_worker webhook_deliveries.next_attempt_at UPDATE",
		"gateway_worker webhook_deliveries.lease_until UPDATE",
		"gateway_worker webhook_deliveries.claimed_at UPDATE",
		"gateway_worker webhook_attempts SELECT",
		"gateway_worker webhook_attempts INSERT",
		"gateway_worker webhook_attempts.duration_ms UPDATE",
		"gateway_worker webhook_attempts.status_code UPDATE",
		"gateway_worker webhook_attempts.error UPDATE",
		// The audit log: add entries, and choose neither their number nor their time.
		"gateway_admin audit_log.tenant_id INSERT",
		"gateway_admin audit_log.actor INSERT",
		"gateway_admin audit_log.action INSERT",
		"gateway_admin audit_log.target INSERT",
		"gateway_admin audit_log.details INSERT",
		"gateway_admin audit_log.request_id INSERT",
		"gateway_console audit_log SELECT",
		"gateway_console audit_log.tenant_id INSERT",
		"gateway_console audit_log.actor INSERT",
		"gateway_console audit_log.action INSERT",
		"gateway_console audit_log.target INSERT",
		"gateway_console audit_log.details INSERT",
		"gateway_console audit_log.request_id INSERT",
		// The operator assigns hosts and invites people.
		"gateway_admin tenant_hosts SELECT",
		"gateway_admin tenant_hosts INSERT",
		"gateway_admin tenant_hosts DELETE",
		"gateway_admin console_users DELETE",
		"gateway_admin console_users.role UPDATE",
		"gateway_admin console_users.tenant_id SELECT",
		"gateway_admin console_users.id SELECT",
		"gateway_admin console_users.issuer SELECT",
		"gateway_admin console_users.email SELECT",
		"gateway_admin console_users.role SELECT",
		"gateway_admin console_users.tenant_id INSERT",
		"gateway_admin console_users.id INSERT",
		"gateway_admin console_users.issuer INSERT",
		"gateway_admin console_users.email INSERT",
		"gateway_admin console_users.role INSERT",
		// Traffic counts: the gateway adds, the worker deletes old ones.
		"gateway_app traffic_minutes SELECT",
		"gateway_app traffic_minutes INSERT",
		"gateway_app traffic_minutes.requests UPDATE",
		"gateway_app traffic_minutes.errors UPDATE",
		"gateway_app traffic_minutes.refused UPDATE",
		"gateway_app traffic_minutes.limited UPDATE",
		"gateway_app traffic_minutes.latency UPDATE",
		"gateway_worker traffic_minutes DELETE",
		"gateway_worker traffic_minutes.minute SELECT",
		// The console. No hash of a key, no webhook secret, no event body.
		"gateway_console tenant_hosts SELECT",
		"gateway_console traffic_minutes SELECT",
		"gateway_console console_users SELECT",
		"gateway_console console_users.subject UPDATE",
		"gateway_console console_sessions SELECT",
		"gateway_console console_sessions DELETE",
		"gateway_console console_sessions.last_seen_at UPDATE",
		"gateway_console console_sessions.hash INSERT",
		"gateway_console console_sessions.tenant_id INSERT",
		"gateway_console console_sessions.user_id INSERT",
		"gateway_console routes SELECT",
		"gateway_console routes INSERT",
		"gateway_console routes DELETE",
		"gateway_console routes.host UPDATE",
		"gateway_console routes.path_prefix UPDATE",
		"gateway_console routes.policy UPDATE",
		"gateway_console routes.scopes UPDATE",
		"gateway_console routes.rate_per_minute UPDATE",
		"gateway_console routes.rate_burst UPDATE",
		"gateway_console routes.redis_down UPDATE",
		"gateway_console routes.backend UPDATE",
		"gateway_console routes.health_path UPDATE",
		"gateway_console routes.max_body_bytes UPDATE",
		"gateway_console routes.connect_timeout_ns UPDATE",
		"gateway_console routes.first_byte_timeout_ns UPDATE",
		"gateway_console routes.response_idle_timeout_ns UPDATE",
		"gateway_console routes.total_timeout_ns UPDATE",
		"gateway_console clients SELECT",
		"gateway_console clients.disabled_at UPDATE",
		"gateway_console clients.tenant_id INSERT",
		"gateway_console clients.id INSERT",
		"gateway_console api_keys.tenant_id SELECT",
		"gateway_console api_keys.id SELECT",
		"gateway_console api_keys.client_id SELECT",
		"gateway_console api_keys.scopes SELECT",
		"gateway_console api_keys.expires_at SELECT",
		"gateway_console api_keys.revoked_at SELECT",
		"gateway_console api_keys.created_at SELECT",
		"gateway_console api_keys.tenant_id INSERT",
		"gateway_console api_keys.id INSERT",
		"gateway_console api_keys.client_id INSERT",
		"gateway_console api_keys.hash INSERT",
		"gateway_console api_keys.scopes INSERT",
		"gateway_console api_keys.expires_at INSERT",
		"gateway_console api_keys.created_at INSERT",
		"gateway_console api_keys.revoked_at UPDATE",
		"gateway_console webhook_endpoints SELECT",
		"gateway_console webhook_endpoints DELETE",
		"gateway_console webhook_endpoints.disabled_reason UPDATE",
		"gateway_console webhook_endpoints.failures UPDATE",
		"gateway_console webhook_endpoints.failing_since UPDATE",
		"gateway_console webhook_events.tenant_id SELECT",
		"gateway_console webhook_events.id SELECT",
		"gateway_console webhook_events.client_id SELECT",
		"gateway_console webhook_events.type SELECT",
		"gateway_console webhook_deliveries SELECT",
		"gateway_console webhook_deliveries.state UPDATE",
		"gateway_console webhook_deliveries.round_start UPDATE",
		"gateway_console webhook_deliveries.next_attempt_at UPDATE",
		"gateway_console webhook_deliveries.lease_until UPDATE",
		"gateway_console webhook_attempts SELECT",
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("grants:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// PUBLIC, meaning any role, has nothing on the schema or the database.
	public := column(t, c, `
		SELECT 'schema ' || a.privilege_type FROM pg_namespace n, aclexplode(n.nspacl) a
		WHERE n.nspname = 'public' AND a.grantee = 0
		UNION ALL
		SELECT 'database ' || a.privilege_type FROM pg_database d, aclexplode(d.datacl) a
		WHERE d.datname = current_database() AND a.grantee = 0`)
	if len(public) != 0 {
		t.Errorf("PUBLIC still holds %v", public)
	}

	// Row security is on and forced, and only the owner owns tables.
	bad := column(t, c, `SELECT relname::text FROM pg_class
		WHERE relnamespace = 'public'::regnamespace AND relkind = 'r'
		  AND (relowner <> 'gateway_owner'::regrole
		       OR (relname <> 'goose_db_version' AND NOT (relrowsecurity AND relforcerowsecurity)))`)
	if len(bad) != 0 {
		t.Errorf("tables with the wrong owner or without forced row security: %v", bad)
	}
}

func TestS13_RolesCannotWeakenRowSecurity(t *testing.T) {
	newEnv(t)
	statements := []string{
		"ALTER TABLE api_keys DISABLE ROW LEVEL SECURITY",
		"ALTER TABLE api_keys NO FORCE ROW LEVEL SECURITY",
		"DROP POLICY one_tenant ON api_keys",
		"CREATE POLICY everything ON api_keys USING (true)",
		"ALTER TABLE api_keys ADD COLUMN plaintext text",
		"ALTER TABLE api_keys OWNER TO CURRENT_USER",
		"DROP TABLE api_keys",
		"TRUNCATE api_keys",
		"CREATE TABLE public.mine (x int)",
		"SET ROLE gateway_owner",
		"SET SESSION AUTHORIZATION gateway_owner",
		"ALTER ROLE CURRENT_USER BYPASSRLS",
		"SET row_security = off; SELECT * FROM api_keys",
		"SELECT * FROM goose_db_version",
		"INSERT INTO goose_db_version (version_id, is_applied) VALUES (99, true)",
		"UPDATE goose_db_version SET is_applied = false",
		"DELETE FROM goose_db_version",
		"ALTER TABLE webhook_secrets DISABLE ROW LEVEL SECURITY",
		"DROP POLICY one_tenant ON webhook_endpoints",
		"DROP POLICY worker_all ON webhook_endpoints",
		"CREATE POLICY everything ON webhook_endpoints USING (true)",
		"TRUNCATE webhook_events",
		"DROP POLICY one_tenant_console ON routes",
		"CREATE POLICY everything ON console_users USING (true)",
		"ALTER TABLE audit_log DISABLE ROW LEVEL SECURITY",
		"TRUNCATE audit_log",
	}
	for _, role := range []string{"app", "admin", "worker", "console"} {
		t.Run(role, func(t *testing.T) {
			for _, q := range statements {
				// A new connection each time, so no statement affects the next.
				// Rolled back, so that a failure here cannot destroy local data.
				ctx := context.Background()
				tx, err := raw(t, role).Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				_, err = tx.Exec(ctx, q)
				_ = tx.Rollback(ctx)
				wantCode(t, err, denied, q)
			}
		})
	}
}

// The database itself refuses values the loader would refuse.
func TestS11_DatabaseRejectsInvalidRoutes(t *testing.T) {
	e := newEnv(t)
	tenant := e.tenant()
	e.apply(snapshot(nil, config.Tenant{ID: tenant}))
	for name, change := range map[string]func(*config.Route){
		"no policy":               func(r *config.Route) { r.Policy = "" },
		"unknown policy":          func(r *config.Route) { r.Policy = "open" },
		"protected, no scopes":    func(r *config.Route) { r.Policy = config.PolicyProtected },
		"public with scopes":      func(r *config.Route) { r.Scopes = []string{"x"} },
		"unknown redis_down":      func(r *config.Route) { r.RedisDown = "allow" },
		"zero rate":               func(r *config.Route) { r.RateLimit.PerMinute = 0 },
		"negative burst":          func(r *config.Route) { r.RateLimit.Burst = -1 },
		"zero body limit":         func(r *config.Route) { r.MaxBodyBytes = 0 },
		"zero connect timeout":    func(r *config.Route) { r.Timeouts.Connect = 0 },
		"zero first byte timeout": func(r *config.Route) { r.Timeouts.FirstByte = 0 },
		"zero idle timeout":       func(r *config.Route) { r.Timeouts.ResponseIdle = 0 },
		"zero total timeout":      func(r *config.Route) { r.Timeouts.Total = 0 },
		"upper case host":         func(r *config.Route) { r.Host = "A" + r.Host },
		"trailing slash":          func(r *config.Route) { r.PathPrefix = "/a/" },
	} {
		r := route(t, tenant, random()+".test", "/a")
		change(&r)
		err := e.admin.Apply(e.ctx, snapshot([]config.Route{r}, config.Tenant{ID: tenant}))
		wantCode(t, err, "23514", name)
	}
	issuer := &config.Issuer{URL: "https://i.test", JWKSURL: "https://i.test/k", Audience: "a", Algorithms: []string{"HS256"}}
	err := e.admin.Apply(e.ctx, snapshot(nil, config.Tenant{ID: tenant, Issuer: issuer}))
	wantCode(t, err, "23514", "shared-secret algorithm")
}

func TestStore_RefusesIncompleteURL(t *testing.T) {
	// With an empty URL the driver would use these, or the machine's own database.
	t.Setenv("PGHOST", "127.0.0.1")
	t.Setenv("PGPORT", "1")
	for _, u := range []string{"", "postgres://", "postgres:///gateway", "postgres://user@/gateway", "postgres://user@host", "host=x user=y"} {
		_, appErr := Open(t.Context(), u)
		_, adminErr := OpenAdmin(t.Context(), u, "tester")
		_, workerErr := OpenWorker(t.Context(), u)
		_, consoleErr := OpenConsole(t.Context(), u)
		for _, err := range []error{appErr, adminErr, workerErr, consoleErr, Migrate(t.Context(), u)} {
			if !errors.Is(err, errBadURL) {
				t.Errorf("%q: %v", u, err)
			}
		}
	}
}

func TestS10_RevocationIsFinal(t *testing.T) {
	e := newEnv(t)
	tenant := e.tenant()
	e.apply(snapshot(nil, config.Tenant{ID: tenant}))
	if err := e.admin.CreateClient(e.ctx, tenant, "c"); err != nil {
		t.Fatal(err)
	}
	id := random()
	if err := e.admin.CreateKey(e.ctx, identity.KeyRecord{ID: id + "aaaa", Tenant: tenant, ClientID: "c", Scopes: []string{"s"}, Hash: [32]byte{1}}); err != nil {
		t.Fatal(err)
	}
	for range 2 { // revoking twice is fine
		if err := e.admin.RevokeKey(e.ctx, tenant, id+"aaaa"); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := e.admin.pool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(e.ctx) }()
	if err := db.New(tx).SetTenant(e.ctx, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(e.ctx, "UPDATE api_keys SET revoked_at = NULL WHERE tenant_id = $1", tenant); err == nil {
		t.Error("a revoked key was made active again")
	}
}
