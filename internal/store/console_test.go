package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/console"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

const idp = "https://idp.test"

// desk is a database of its own with the console connected to it.
type desk struct {
	*hooks
	cs   *ConsoleStore
	host string // assigned to the tenant, with one route
}

func newDesk(t *testing.T) *desk {
	t.Helper()
	d := &desk{hooks: newHooks(t)}
	var err error
	if d.cs, err = OpenConsole(d.ctx, d.url(t, "console")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.cs.Close)
	d.host = d.assign(d.tenant)
	return d
}

// assign gives a tenant a new host with one route.
func (d *desk) assign(tenant string) string {
	d.t.Helper()
	host := random() + ".test"
	d.apply(snapshot([]config.Route{route(d.t, tenant, host, "/start")}, config.Tenant{ID: tenant}))
	return host
}

func newSession() [32]byte { return sha256.Sum256([]byte(rand.Text())) }

// invite adds a person who has not signed in yet.
func (d *desk) invite(tenant string, role console.Role) console.Login {
	d.t.Helper()
	l := console.Login{Issuer: idp, Subject: "sub-" + random(), Email: random() + "@people.test"}
	if err := d.admin.InviteUser(d.ctx, tenant, l.Issuer, l.Email, role); err != nil {
		d.t.Fatal(err)
	}
	return l
}

func (d *desk) signIn(l console.Login) (console.Principal, [32]byte) {
	d.t.Helper()
	s := newSession()
	p, err := d.cs.SignIn(d.ctx, l, s)
	if err != nil {
		d.t.Fatal(err)
	}
	return p, s
}

func (d *desk) as(tenant string, role console.Role) console.Change {
	d.t.Helper()
	p, _ := d.signIn(d.invite(tenant, role))
	return console.Change{By: p, RequestID: "req-" + random()}
}

// dump returns every row of every table except the audit log, or only the rows that
// name tenant.
func (d *desk) dump(tenant string) string {
	d.t.Helper()
	var out strings.Builder
	for _, table := range column(d.t, d.su, `SELECT relname::text FROM pg_class WHERE relkind = 'r'
		AND relnamespace = 'public'::regnamespace AND relname NOT IN ('audit_log', 'goose_db_version') ORDER BY 1`) {
		for _, row := range column(d.t, d.su, "SELECT t::text FROM "+table+" t WHERE t::text LIKE '%' || $1 || '%' ORDER BY 1", tenant) {
			out.WriteString(table + " " + row + "\n")
		}
	}
	return out.String()
}

func (d *desk) entries(tenant string) []console.AuditEntry {
	d.t.Helper()
	out, err := d.cs.Audit(d.ctx, tenant, 0, 1000)
	if err != nil {
		d.t.Fatal(err)
	}
	return out
}

// things is one of everything that a tenant has, ready to be changed.
type things struct {
	tenant, host, route, client, offClient, key string
	on, off                                     webhook.Endpoint
	delivery                                    string // failed, of the endpoint that is on
}

func (d *desk) things(tenant string) things {
	d.t.Helper()
	x := things{tenant: tenant, host: d.assign(tenant), client: "acme", offClient: "publisher2", key: random()}
	_, routes, _ := d.loaded(tenant)
	x.route = routes[0].ID
	must := func(err error) {
		d.t.Helper()
		if err != nil {
			d.t.Fatal(err)
		}
	}
	must(d.admin.CreateKey(d.ctx, identity.KeyRecord{ID: x.key, Tenant: tenant, ClientID: "acme", Scopes: []string{"s"}, Hash: newSession()}))
	must(d.admin.SetClientEnabled(d.ctx, tenant, x.offClient, false))
	x.off = d.endpointFor(tenant, "acme")
	_, err := d.st.SetEnabled(d.ctx, tenant, "acme", x.off.ID, false)
	must(err)
	x.on = d.endpointFor(tenant, "acme")
	d.publishFor(tenant, "acme", 1)
	j := d.claimOne()
	d.finish(j, dead)
	x.delivery = j.DeliveryID
	return x
}

func (d *desk) newRoute(host string) config.Route { return route(d.t, "", host, "/"+random()) }

// changes calls every method of console.Store that takes a Change, on x.
func (d *desk) changes(x things) map[string]func(console.Change) error {
	return map[string]func(console.Change) error{
		"CreateRoute": func(c console.Change) error { return d.cs.CreateRoute(d.ctx, c, d.newRoute(x.host)) },
		"UpdateRoute": func(c console.Change) error {
			r := d.newRoute(x.host)
			r.ID = x.route
			return d.cs.UpdateRoute(d.ctx, c, r)
		},
		"DeleteRoute":            func(c console.Change) error { return d.cs.DeleteRoute(d.ctx, c, x.route) },
		"CreateClient":           func(c console.Change) error { return d.cs.CreateClient(d.ctx, c, "c-"+random()) },
		"SetClientEnabled off":   func(c console.Change) error { return d.cs.SetClientEnabled(d.ctx, c, x.client, false) },
		"SetClientEnabled on":    func(c console.Change) error { return d.cs.SetClientEnabled(d.ctx, c, x.offClient, true) },
		"CreateKey":              func(c console.Change) error { return d.cs.CreateKey(d.ctx, c, newKey(x.client)) },
		"RevokeKey":              func(c console.Change) error { return d.cs.RevokeKey(d.ctx, c, x.key) },
		"DeleteEndpoint":         func(c console.Change) error { return d.cs.DeleteEndpoint(d.ctx, c, x.on.ID) },
		"SetEndpointEnabled off": func(c console.Change) error { _, err := d.cs.SetEndpointEnabled(d.ctx, c, x.on.ID, false); return err },
		"SetEndpointEnabled on":  func(c console.Change) error { _, err := d.cs.SetEndpointEnabled(d.ctx, c, x.off.ID, true); return err },
		"Replay":                 func(c console.Change) error { _, err := d.cs.Replay(d.ctx, c, x.delivery); return err },
	}
}

func newKey(client string) identity.KeyRecord {
	return identity.KeyRecord{ID: random(), ClientID: client, Scopes: []string{"orders:read"}, Hash: newSession()}
}

// storeMethods lists the methods of console.Store, so that a new one must be tested.
func storeMethods(withChange bool) []string {
	var out []string
	st := reflect.TypeFor[console.Store]()
	for i := range st.NumMethod() {
		m := st.Method(i)
		change := m.Type.NumIn() > 1 && m.Type.In(1) == reflect.TypeFor[console.Change]()
		if change == withChange {
			out = append(out, m.Name)
		}
	}
	return out
}

func wantMethods[F any](t *testing.T, tested map[string]F, want []string) {
	t.Helper()
	var got []string
	for name := range tested {
		name, _, _ = strings.Cut(name, " ")
		got = append(got, name)
	}
	slices.Sort(got)
	slices.Sort(want)
	if got = slices.Compact(got); !slices.Equal(got, want) {
		t.Errorf("methods tested: %v, want %v", got, want)
	}
}

func TestS13_ConsoleIsScopedToTheTenant(t *testing.T) {
	d := newDesk(t)
	mine, second := d.things(d.tenant), d.newTenant()
	own := d.things(second)
	d.addTraffic(row(d.tenant, "_gateway", time.Now(), 7), row(second, "_gateway", time.Now(), 5))
	owner := d.as(d.tenant, console.Admin)
	intruder := d.as(second, console.Admin)
	before, entries := d.dump(d.tenant), len(d.entries(d.tenant))

	changes := d.changes(mine)
	wantMethods(t, changes, storeMethods(true))
	for name, call := range changes {
		want := console.ErrNotFound
		switch name {
		case "CreateRoute":
			want = console.ErrHost
		case "CreateClient":
			continue // names nothing of another tenant; checked below
		case "CreateKey", "SetClientEnabled off", "SetClientEnabled on":
			// The other tenant has clients with the same names, so use a name it lacks.
			continue
		}
		wantErr(t, call(intruder), want, name)
	}
	if got := d.dump(d.tenant); got != before || len(d.entries(d.tenant)) != entries {
		t.Errorf("the other tenant's rows changed:\n%s\nwere:\n%s", got, before)
	}
	if err := d.cs.CreateClient(d.ctx, owner, "only-here"); err != nil {
		t.Fatal(err)
	}
	before, entries = d.dump(d.tenant), entries+1
	wantErr(t, d.cs.CreateKey(d.ctx, intruder, newKey("only-here")), console.ErrNotFound, "CreateKey")
	for _, on := range []bool{true, false} {
		wantErr(t, d.cs.SetClientEnabled(d.ctx, intruder, "only-here", on), console.ErrNotFound, "SetClientEnabled")
	}
	// A record that names another tenant is still written to one's own.
	k, r := newKey("acme"), d.newRoute(own.host)
	k.Tenant, r.Tenant = d.tenant, d.tenant
	if err := errors.Join(d.cs.CreateKey(d.ctx, intruder, k), d.cs.CreateRoute(d.ctx, intruder, r), d.cs.CreateClient(d.ctx, intruder, "only-there")); err != nil {
		t.Fatal(err)
	}
	// A route ID that another tenant uses.
	r = d.newRoute(own.host)
	r.ID = mine.route
	wantErr(t, d.cs.CreateRoute(d.ctx, intruder, r), console.ErrExists, "CreateRoute with a taken ID")
	// An admin of one tenant who claims to be in another.
	forged := intruder
	forged.By.Tenant = d.tenant
	for name, call := range changes {
		wantErr(t, call(forged), errNotAdmin, name+" with a forged tenant")
	}
	if got := d.dump(d.tenant); got != before {
		t.Errorf("the other tenant's rows changed:\n%s\nwere:\n%s", got, before)
	}
	if n := len(d.entries(d.tenant)); n != entries {
		t.Errorf("the other tenant's audit log grew from %d to %d", entries, n)
	}

	all := webhook.Page{Limit: 100}
	hour := console.Range{From: time.Now().Add(-time.Hour).Truncate(time.Minute), To: time.Now().Add(time.Hour), Step: time.Minute}
	reads := map[string]func(tenant string) (any, error){
		"Users":     func(tn string) (any, error) { return d.cs.Users(d.ctx, tn) },
		"Hosts":     func(tn string) (any, error) { return d.cs.Hosts(d.ctx, tn) },
		"Routes":    func(tn string) (any, error) { return d.cs.Routes(d.ctx, tn) },
		"Clients":   func(tn string) (any, error) { return d.cs.Clients(d.ctx, tn) },
		"Keys":      func(tn string) (any, error) { return d.cs.Keys(d.ctx, tn) },
		"Endpoints": func(tn string) (any, error) { return d.cs.Endpoints(d.ctx, tn, all) },
		"Deliveries": func(tn string) (any, error) {
			return d.cs.Deliveries(d.ctx, tn, webhook.DeliveryFilter{}, all)
		},
		"Audit": func(tn string) (any, error) { return d.cs.Audit(d.ctx, tn, 0, 100) },
		"Traffic": func(tn string) (any, error) {
			points, err := d.cs.Traffic(d.ctx, tn, "", hour)
			var n int64
			for _, p := range points {
				n += p.Requests
			}
			return fmt.Sprintf("%d requests", n), err
		},
		"WebhookStats": func(tn string) (any, error) {
			points, err := d.cs.WebhookStats(d.ctx, tn, hour)
			var n int64
			for _, p := range points {
				n += p.Failed
			}
			return fmt.Sprintf("%d failed", n), err
		},
		"Delivery": func(tn string) (any, error) {
			got, _, err := d.cs.Delivery(d.ctx, tn, mine.delivery)
			return got, err
		},
	}
	d.exec("DELETE FROM webhook_attempts WHERE tenant_id = $1", second)
	wantMethods(t, reads, slices.DeleteFunc(storeMethods(false), func(m string) bool {
		return m == "SignIn" || m == "Session" || m == "SignOut" // tested by themselves
	}))
	// What only the first tenant has. Each list must show it there and not here.
	marks := []string{mine.host, mine.route, mine.key, "only-here", mine.on.ID, mine.delivery, owner.By.Email, "7 requests", "1 failed"}
	seen := map[string]bool{}
	for name, read := range reads {
		here, err := read(d.tenant)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		there, err := read(second)
		if name == "Delivery" {
			wantErr(t, err, console.ErrNotFound, name)
		} else if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		none, err := read("")
		if err != nil && !errors.Is(err, console.ErrNotFound) {
			t.Fatalf("%s without a tenant: %v", name, err)
		}
		found := false
		for _, m := range marks {
			if strings.Contains(fmt.Sprintf("%+v", here), m) {
				found, seen[m] = true, true
			}
			if strings.Contains(fmt.Sprintf("%+v", there)+fmt.Sprintf("%+v", none), m) {
				t.Errorf("%s shows another tenant's %q", name, m)
			}
		}
		if !found {
			t.Errorf("%s shows nothing of its own tenant: %+v", name, here)
		}
	}
	if len(seen) != len(marks) {
		t.Errorf("only saw %v", seen)
	}
}

// Past the store: what the console's role can reach with SQL of its own.
func TestS13_ConsoleRoleSeesOneTenant(t *testing.T) {
	d := newDesk(t)
	second := d.newTenant()
	d.things(d.tenant)
	d.things(second)
	d.addTraffic(row(d.tenant, "_gateway", time.Now(), 1), row(second, "_gateway", time.Now(), 1))
	c := connect(t, d.url(t, "console"))
	login := d.invite(d.tenant, console.Admin)
	_, session := d.signIn(login)
	d.signIn(d.invite(second, console.Admin))

	tables := []string{
		"tenant_hosts", "routes", "clients", "api_keys", "console_users", "console_sessions", "audit_log", "traffic_minutes",
		"webhook_endpoints", "webhook_events", "webhook_deliveries", "webhook_attempts",
	}
	for _, table := range tables {
		q := "SELECT DISTINCT tenant_id FROM " + table
		if n := d.count("SELECT count(DISTINCT tenant_id) FROM " + table); n != 2 {
			t.Fatalf("%s has rows of %d tenants, so this proves nothing", table, n)
		}
		if got := column(t, c, q); len(got) != 0 {
			t.Errorf("%s without a tenant: %v", table, got)
		}
		asTenant(t, c, d.tenant, func(tx pgx.Tx) {
			if got := column(t, tx, q); !slices.Equal(got, []string{d.tenant}) {
				t.Errorf("%s: %v", table, got)
			}
		})
	}
	for _, q := range []string{
		"SELECT hash FROM api_keys", "SELECT * FROM api_keys", "SELECT 1 FROM api_keys WHERE hash = ''",
		"SELECT sealed FROM webhook_secrets", "SELECT id FROM webhook_secrets",
		"SELECT body FROM webhook_events", "SELECT * FROM webhook_events",
		"SELECT * FROM tenants", "SELECT * FROM issuers",
		"INSERT INTO tenant_hosts (host, tenant_id) VALUES ('new.test', current_setting('app.tenant_id'))",
		"UPDATE console_users SET role = 'admin'",
		"DELETE FROM console_users",
		"UPDATE console_sessions SET created_at = now()",
		"UPDATE routes SET tenant_id = tenant_id",
		"UPDATE api_keys SET hash = ''",
	} {
		asTenant(t, c, d.tenant, func(tx pgx.Tx) {
			_, err := tx.Exec(d.ctx, q)
			wantCode(t, err, denied, q)
		})
	}
	// Rows cannot be written to another tenant.
	for _, q := range []string{
		"INSERT INTO clients (tenant_id, id) VALUES ($1, 'intruder')",
		"INSERT INTO audit_log (tenant_id, actor, action, target, details, request_id) VALUES ($1, 'a@b', 'x', 'y', '{}', '')",
		"INSERT INTO console_sessions (hash, tenant_id, user_id) SELECT sha256('x'), $1, 'usr_' || repeat('a', 26)",
	} {
		asTenant(t, c, d.tenant, func(tx pgx.Tx) {
			_, err := tx.Exec(d.ctx, q, second)
			wantCode(t, err, denied, q)
		})
	}

	// Before the tenant is known: exactly one person, or one session, and no more.
	with := func(set string, args []any, fn func(pgx.Tx)) {
		t.Helper()
		tx, err := c.Begin(d.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if _, err := tx.Exec(d.ctx, set, args...); err != nil {
			t.Fatal(err)
		}
		fn(tx)
	}
	visible := func(tx pgx.Tx) (out []string) {
		for _, table := range tables {
			for range column(t, tx, "SELECT tenant_id FROM "+table) {
				out = append(out, table)
			}
		}
		return out
	}
	with("SELECT set_config('app.login_issuer', $1, true), set_config('app.login_email', $2, true)", []any{login.Issuer, login.Email}, func(tx pgx.Tx) {
		if got := visible(tx); !slices.Equal(got, []string{"console_users"}) {
			t.Errorf("signing in shows %v", got)
		}
		tag, err := tx.Exec(d.ctx, "UPDATE console_users SET subject = 'thief'")
		if err != nil || tag.RowsAffected() != 0 {
			t.Errorf("a subject was replaced: %v, %v", tag, err)
		}
	})
	with("SELECT set_config('app.session_hash', $1, true)", []any{hex.EncodeToString(session[:])}, func(tx pgx.Tx) {
		if got := visible(tx); !slices.Equal(got, []string{"console_sessions"}) {
			t.Errorf("a session shows %v", got)
		}
	})
}

func TestS28_ChangeAndEntryAreOneTransaction(t *testing.T) {
	d := newDesk(t)
	x := d.things(d.tenant)
	c := d.as(d.tenant, console.Admin)
	person := d.invite(d.tenant, console.Viewer)

	calls := map[string]func() error{}
	for name, call := range d.changes(x) {
		calls["console "+name] = func() error { return call(c) }
	}
	// The operator's changes, on things of their own.
	oKey := newKey("other")
	oKey.Tenant = d.tenant
	if err := d.admin.CreateKey(d.ctx, oKey); err != nil {
		t.Fatal(err)
	}
	d.endpointFor(d.tenant, "other")
	d.publishFor(d.tenant, "other", 1)
	k := newKey("other")
	k.Tenant = d.tenant
	calls["CreateClient"] = func() error { return d.admin.CreateClient(d.ctx, d.tenant, "c-"+random()) }
	calls["SetClientEnabled"] = func() error { return d.admin.SetClientEnabled(d.ctx, d.tenant, "other", false) }
	calls["CreateKey"] = func() error { return d.admin.CreateKey(d.ctx, k) }
	calls["RevokeKey"] = func() error { return d.admin.RevokeKey(d.ctx, d.tenant, oKey.ID) }
	calls["InviteUser"] = func() error {
		return d.admin.InviteUser(d.ctx, d.tenant, idp, random()+"@people.test", console.Viewer)
	}
	calls["SetUserRole"] = func() error { return d.admin.SetUserRole(d.ctx, d.tenant, person.Email, console.Admin) }
	calls["RemoveUser"] = func() error { return d.admin.RemoveUser(d.ctx, d.tenant, person.Email) }
	calls["Apply"] = func() error {
		return d.admin.Apply(d.ctx, snapshot([]config.Route{route(t, d.tenant, d.host, "/"+random())}, config.Tenant{ID: d.tenant}))
	}

	d.exec(`CREATE FUNCTION no_log() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE 'the log is full'; END $$`)
	d.exec("CREATE TRIGGER no_log BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION no_log()")
	before := d.dump("")
	for name, call := range calls {
		if err := call(); err == nil || !strings.Contains(err.Error(), "the log is full") {
			t.Errorf("%s without a log: %v", name, err)
		}
	}
	if after := d.dump(""); after != before {
		t.Errorf("something changed without an entry:\n%s\nbefore:\n%s", after, before)
	}
	d.exec("DROP TRIGGER no_log ON audit_log")

	// Each really changes something, or the check above proves nothing. This order
	// keeps what later calls need.
	names := slices.Sorted(maps.Keys(calls))
	last := []string{"console DeleteEndpoint", "console SetClientEnabled off", "console DeleteRoute", "RemoveUser", "Apply"}
	names = append(slices.DeleteFunc(names, func(n string) bool { return slices.Contains(last, n) }), last...)
	names = slices.DeleteFunc(names, func(n string) bool { return n == "console Replay" })
	names = append([]string{"console Replay"}, names...) // before its endpoint is off
	for _, name := range names {
		was, before := len(d.entries(d.tenant)), d.dump("")
		if err := calls[name](); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got := d.entries(d.tenant)
		if len(got) != was+1 || d.dump("") == before {
			t.Errorf("%s: %d new entries, changed %v", name, len(got)-was, d.dump("") != before)
			continue
		}
		actor, request := "operator:tester", ""
		if strings.HasPrefix(name, "console ") {
			actor, request = c.By.Email, c.RequestID
		}
		e := got[0]
		if e.Actor != actor || e.RequestID != request || e.Action == "" || e.Target == "" || time.Since(e.At).Abs() > time.Minute {
			t.Errorf("%s: entry %+v", name, e)
		}
	}
}

func TestS28_EntriesCannotBeChanged(t *testing.T) {
	d := newDesk(t)
	if len(d.entries(d.tenant)) == 0 {
		t.Fatal("no entry to change")
	}
	before := column(t, d.su, "SELECT t::text FROM audit_log t ORDER BY id")
	const insert = "INSERT INTO audit_log (tenant_id, actor, action, target, details, request_id) VALUES (current_setting('app.tenant_id'), "
	allowed := map[string]string{"console": "boss@people.test", "admin": "operator:x"} // the actors they may name
	for _, role := range []string{"console", "admin", "app", "worker"} {
		c := connect(t, d.url(t, role))
		for _, q := range []string{
			"UPDATE audit_log SET actor = 'nobody'", "DELETE FROM audit_log", "TRUNCATE audit_log",
			"INSERT INTO audit_log (tenant_id, at, actor, action, target, details, request_id) VALUES (current_setting('app.tenant_id'), now() - interval '1 year', '" + allowed[role] + "', 'a', 'b', '{}', '')",
			"INSERT INTO audit_log (id, tenant_id, actor, action, target, details, request_id) OVERRIDING SYSTEM VALUE VALUES (1, current_setting('app.tenant_id'), '" + allowed[role] + "', 'a', 'b', '{}', '')",
		} {
			asTenant(t, c, d.tenant, func(tx pgx.Tx) {
				_, err := tx.Exec(d.ctx, q)
				wantCode(t, err, denied, role+": "+q)
			})
		}
		// Neither the console nor the operator can write in the other's name.
		for other, actor := range allowed {
			if allowed[role] == "" {
				continue
			}
			asTenant(t, c, d.tenant, func(tx pgx.Tx) {
				_, err := tx.Exec(d.ctx, insert+"$1, 'a', 'b', '{}', '')", actor)
				if other != role {
					wantCode(t, err, denied, role+" as "+actor)
				} else if err != nil {
					t.Errorf("%s as itself: %v", role, err)
				}
			})
		}
	}
	// Row security is forced, so even the owner changes nothing by accident.
	asTenant(t, connect(t, d.url(t, "owner")), d.tenant, func(tx pgx.Tx) {
		tag, err := tx.Exec(d.ctx, "DELETE FROM audit_log")
		if err != nil || tag.RowsAffected() != 0 {
			t.Errorf("owner: %v, %v", tag, err)
		}
	})
	if after := column(t, d.su, "SELECT t::text FROM audit_log t ORDER BY id"); !slices.Equal(after, before) {
		t.Errorf("the log changed: %v", after)
	}
}

func TestS28_NoKeyInTheAuditLog(t *testing.T) {
	d := newDesk(t)
	c := d.as(d.tenant, console.Admin)
	expires := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	k1, k2 := newKey("acme"), newKey("acme")
	k1.ExpiresAt, k2.Tenant = expires, d.tenant
	ep := newEndpoint(d.tenant, "acme")
	ep.URL = "https://partner.test/services/partner-token?also=partner-token"
	secret := newSecret()
	if _, err := d.st.CreateEndpoint(d.ctx, ep, secret); err != nil {
		t.Fatal(err)
	}
	_, session := d.signIn(d.invite(d.tenant, console.Viewer))
	for _, err := range []error{
		d.cs.CreateKey(d.ctx, c, k1), d.admin.CreateKey(d.ctx, k2),
		d.cs.RevokeKey(d.ctx, c, k1.ID), d.admin.RevokeKey(d.ctx, d.tenant, k2.ID),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, on := range []bool{false, true} {
		if _, err := d.cs.SetEndpointEnabled(d.ctx, c, ep.ID, on); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.cs.DeleteEndpoint(d.ctx, c, ep.ID); err != nil {
		t.Fatal(err)
	}

	log := strings.Join(column(t, d.su, "SELECT t::text FROM audit_log t"), "\n")
	bad := map[string]string{"URL": "partner-token", "sealed secret": string(secret.Sealed)}
	for name, b := range map[string][]byte{"console key": k1.Hash[:], "operator key": k2.Hash[:], "session": session[:]} {
		bad[name+" hex"], bad[name+" base64"] = hex.EncodeToString(b), base64.StdEncoding.EncodeToString(b)
	}
	for name, s := range bad {
		if strings.Contains(log, s) {
			t.Errorf("the log holds a %s", name)
		}
	}
	for _, e := range d.entries(d.tenant) {
		if e.Action == "key.create" && e.Target == k1.ID {
			want := map[string]any{"client_id": "acme", "scopes": []any{"orders:read"}, "expires_at": "2030-01-02T03:04:05Z"}
			if !reflect.DeepEqual(e.Details, want) {
				t.Errorf("details %v, want %v", e.Details, want)
			}
			return
		}
	}
	t.Error("the key has no entry")
}

func TestS12_SubjectIsFixedAtFirstSignIn(t *testing.T) {
	d := newDesk(t)
	l := d.invite(d.tenant, console.Admin)
	p, _ := d.signIn(l)
	if p.Tenant != d.tenant || p.Email != l.Email || p.Role != console.Admin || !strings.HasPrefix(p.UserID, "usr_") {
		t.Errorf("principal %+v", p)
	}
	d.signIn(l) // the same person again

	thief := l
	thief.Subject = "another-account"
	s := newSession()
	_, err := d.cs.SignIn(d.ctx, thief, s)
	wantErr(t, err, console.ErrNotInvited, "same address, another account")
	_, err = d.cs.Session(d.ctx, s)
	wantErr(t, err, console.ErrNoSession, "the refused session")

	// One account cannot become two people.
	second := d.invite(d.tenant, console.Admin)
	second.Subject = l.Subject
	_, err = d.cs.SignIn(d.ctx, second, newSession())
	wantErr(t, err, console.ErrNotInvited, "same account, another address")

	t.Run("two first sign-ins at once", func(t *testing.T) {
		for range 5 {
			l := d.invite(d.tenant, console.Viewer)
			won := 0
			for _, err := range parallel(5, func(i int) error {
				mine := l
				mine.Subject = fmt.Sprintf("%s-%d", l.Subject, i)
				_, err := d.cs.SignIn(d.ctx, mine, newSession())
				return err
			}) {
				if err == nil {
					won++
				} else {
					wantErr(t, err, console.ErrNotInvited, "the slower one")
				}
			}
			if won != 1 {
				t.Errorf("%d accounts signed in as one person", won)
			}
		}
	})
}

func TestS12_OnlyInvitedPeople(t *testing.T) {
	d := newDesk(t)
	l := d.invite(d.tenant, console.Admin)
	for name, change := range map[string]func(*console.Login){
		"unknown address":  func(l *console.Login) { l.Email = "stranger@people.test" },
		"another provider": func(l *console.Login) { l.Issuer = "https://other.test" },
		"no address":       func(l *console.Login) { l.Email = "" },
		"no subject":       func(l *console.Login) { l.Subject = "" },
		"no issuer":        func(l *console.Login) { l.Issuer = "" },
		"wildcard":         func(l *console.Login) { l.Email = "%" },
		"unstorable":       func(l *console.Login) { l.Email = "a\x00@people.test" },
	} {
		bad := l
		change(&bad)
		_, err := d.cs.SignIn(d.ctx, bad, newSession())
		wantErr(t, err, console.ErrNotInvited, name)
	}
	if n := d.count("SELECT count(*) FROM console_sessions"); n != 0 {
		t.Errorf("%d sessions", n)
	}
	// One person, one tenant.
	second := d.newTenant()
	wantCode(t, d.admin.InviteUser(d.ctx, second, idp, strings.ToUpper(l.Email), console.Admin), uniqueViolation, "invited twice")
	wantCode(t, d.admin.InviteUser(d.ctx, "t-nobody", idp, "x@people.test", console.Admin), foreignKeyViolation, "unknown tenant")
	for _, email := range []string{"", "x", "operator:x@people.test", "a b@people.test"} {
		wantCode(t, d.admin.InviteUser(d.ctx, second, idp, email, console.Admin), checkViolation, email)
	}
	if err := d.admin.InviteUser(d.ctx, second, idp, "x@people.test", "owner"); err == nil {
		t.Error("invited with an unknown role")
	}

	users, err := d.cs.Users(d.ctx, d.tenant)
	if err != nil || len(users) != 1 || users[0].SignedIn || users[0].Email != l.Email || users[0].Role != console.Admin {
		t.Errorf("before: %+v, %v", users, err)
	}
	_, s := d.signIn(l)
	if users, _ = d.cs.Users(d.ctx, d.tenant); !users[0].SignedIn {
		t.Error("the sign-in is not shown")
	}
	wantErr(t, d.admin.RemoveUser(d.ctx, second, l.Email), console.ErrNotFound, "removed by another tenant")
	if err := d.admin.RemoveUser(d.ctx, d.tenant, l.Email); err != nil {
		t.Fatal(err)
	}
	_, err = d.cs.Session(d.ctx, s)
	wantErr(t, err, console.ErrNoSession, "session of a removed user")
	_, err = d.cs.SignIn(d.ctx, l, newSession())
	wantErr(t, err, console.ErrNotInvited, "a removed user")
	wantErr(t, d.admin.RemoveUser(d.ctx, d.tenant, l.Email), console.ErrNotFound, "removed twice")
	wantErr(t, d.admin.SetUserRole(d.ctx, d.tenant, l.Email, console.Admin), console.ErrNotFound, "role of a removed user")
}

func TestS12_StoreRefusesViewers(t *testing.T) {
	d := newDesk(t)
	x := d.things(d.tenant)
	viewer := d.as(d.tenant, console.Viewer)
	// The caller's word for the role does not count.
	viewer.By.Role = console.Admin
	removed := d.as(d.tenant, console.Admin)
	if err := d.admin.RemoveUser(d.ctx, d.tenant, removed.By.Email); err != nil {
		t.Fatal(err)
	}
	demoted := d.as(d.tenant, console.Admin)
	if err := d.admin.SetUserRole(d.ctx, d.tenant, demoted.By.Email, console.Viewer); err != nil {
		t.Fatal(err)
	}

	before, entries := d.dump(""), len(d.entries(d.tenant))
	changes := d.changes(x)
	wantMethods(t, changes, storeMethods(true))
	missing := d.changes(things{route: "none", client: "none", offClient: "none", key: "none", host: "none"})
	for name, call := range changes {
		for who, c := range map[string]console.Change{"viewer": viewer, "removed": removed, "demoted": demoted, "nobody": {}} {
			wantErr(t, call(c), errNotAdmin, who+" "+name)
			// Refused before anything is looked at.
			wantErr(t, missing[name](c), errNotAdmin, who+" "+name+" of nothing")
		}
	}
	if after := d.dump(""); after != before || len(d.entries(d.tenant)) != entries {
		t.Errorf("a refused change left something:\n%s\nbefore:\n%s", after, before)
	}

	// The role is taken away while the change waits for a lock.
	c := d.as(d.tenant, console.Admin)
	tx, err := d.su.Begin(d.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(d.ctx, "SELECT pg_advisory_xact_lock(hashtextextended('gateway.routes:' || $1, 0))", d.tenant); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- d.cs.DeleteRoute(d.ctx, c, x.route) }()
	(&hooks{env: d.env, su: superuser(t, d.db)}).waitForLockWait()
	if err := d.admin.SetUserRole(d.ctx, d.tenant, c.By.Email, console.Viewer); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(d.ctx); err != nil {
		t.Fatal(err)
	}
	wantErr(t, <-done, errNotAdmin, "demoted during the change")
	if _, routes, _ := d.loaded(d.tenant); len(routes) != 1 {
		t.Error("the route is gone")
	}
}

func TestS12_SessionEnds(t *testing.T) {
	d := newDesk(t)
	l := d.invite(d.tenant, console.Admin)
	age := func(s [32]byte, created, seen time.Duration) {
		d.exec(`UPDATE console_sessions SET created_at = now() - make_interval(secs => $2), last_seen_at = now() - make_interval(secs => $3)
			WHERE hash = $1`, s[:], created.Seconds(), seen.Seconds())
	}
	live := func(s [32]byte) bool {
		t.Helper()
		_, err := d.cs.Session(d.ctx, s)
		if err != nil {
			wantErr(t, err, console.ErrNoSession, "session")
		}
		return err == nil
	}
	seen := func(s [32]byte) time.Duration {
		return time.Duration(d.count("SELECT extract(epoch FROM now() - last_seen_at)::int FROM console_sessions WHERE hash = $1", s[:])) * time.Second
	}

	_, s := d.signIn(l)
	_, other := d.signIn(l)
	if !live(s) {
		t.Fatal("a new session is refused")
	}
	for name, c := range map[string]struct {
		created, seen time.Duration
		want          bool
	}{
		"idle almost 30 minutes":      {time.Hour, 29*time.Minute + 50*time.Second, true},
		"idle 30 minutes":             {time.Hour, 30 * time.Minute, false},
		"almost 8 hours old":          {8*time.Hour - 10*time.Second, 0, true},
		"8 hours old and just active": {8 * time.Hour, 0, false},
	} {
		age(s, c.created, c.seen)
		if got := live(s); got != c.want {
			t.Errorf("%s: live %v", name, got)
		}
	}

	// Using it is written down, but at most about once a minute.
	age(s, time.Hour, 50*time.Second)
	if live(s); seen(s) < 50*time.Second {
		t.Error("written again within a minute")
	}
	age(s, time.Hour, 70*time.Second)
	if live(s); seen(s) > 10*time.Second {
		t.Error("the use was not written down")
	}

	// The role is read each time.
	if err := d.admin.SetUserRole(d.ctx, d.tenant, l.Email, console.Viewer); err != nil {
		t.Fatal(err)
	}
	if p, err := d.cs.Session(d.ctx, s); err != nil || p.Role != console.Viewer {
		t.Errorf("after losing the role: %+v, %v", p, err)
	}

	if err := d.cs.SignOut(d.ctx, s); err != nil {
		t.Fatal(err)
	}
	if live(s) || !live(other) {
		t.Error("signing out must end this session and no other")
	}
	if err := d.cs.SignOut(d.ctx, s); err != nil {
		t.Errorf("signing out twice: %v", err)
	}

	// The next sign-in removes what has ended, for this user only.
	_, idle := d.signIn(l)
	_, old := d.signIn(l)
	_, neighbour := d.signIn(d.invite(d.tenant, console.Viewer))
	age(idle, time.Hour, time.Hour)
	age(old, 9*time.Hour, 0)
	age(neighbour, 9*time.Hour, 0)
	d.signIn(l)
	if n := d.count("SELECT count(*) FROM console_sessions"); n != 3 {
		t.Errorf("%d sessions, want the live two and the neighbour's", n)
	}
}

func TestS12_OnlySessionHashIsStored(t *testing.T) {
	d := newDesk(t)
	got := column(t, d.su, `SELECT column_name || ' ' || udt_name FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'console_sessions' ORDER BY ordinal_position`)
	// Exactly these. A new one must be looked at before this test is changed.
	want := []string{"hash bytea", "tenant_id text", "user_id text", "created_at timestamptz", "last_seen_at timestamptz"}
	if !slices.Equal(got, want) {
		t.Errorf("columns %v, want %v", got, want)
	}
	// The cookie's 26 characters, or a longer one, do not fit where a hash belongs.
	p, _ := d.signIn(d.invite(d.tenant, console.Admin))
	for _, id := range []string{rand.Text(), rand.Text() + rand.Text()} {
		_, err := d.su.Exec(d.ctx, "INSERT INTO console_sessions (hash, tenant_id, user_id) VALUES ($1, $2, $3)", []byte(id), p.Tenant, p.UserID)
		wantCode(t, err, checkViolation, "a session ID in place of its hash")
	}
}

func TestS13_ConsoleCannotTakeAHost(t *testing.T) {
	d := newDesk(t)
	second := d.newTenant()
	theirs, unused := d.assign(second), random()+".test"
	c := d.as(d.tenant, console.Admin)
	for _, host := range []string{theirs, strings.ToUpper(theirs), unused} {
		wantErr(t, d.cs.CreateRoute(d.ctx, c, d.newRoute(host)), console.ErrHost, "create on "+host)
		_, routes, _ := d.loaded(d.tenant)
		r := routes[0]
		r.Host = host
		wantErr(t, d.cs.UpdateRoute(d.ctx, c, r), console.ErrHost, "move to "+host)
	}
	// Nor with SQL of its own, not even a host that nobody uses yet.
	d.apply(snapshot(nil, config.Tenant{ID: second}))
	conn := connect(t, d.url(t, "console"))
	for _, host := range []string{theirs, unused} {
		for _, q := range []string{
			"UPDATE routes SET host = $1",
			`INSERT INTO routes SELECT 'raw', tenant_id, $1, path_prefix, policy, scopes, rate_per_minute, rate_burst, redis_down, backend,
				max_body_bytes, connect_timeout_ns, first_byte_timeout_ns, response_idle_timeout_ns, total_timeout_ns FROM routes`,
		} {
			asTenant(t, conn, d.tenant, func(tx pgx.Tx) {
				_, err := tx.Exec(d.ctx, q, host)
				wantCode(t, err, foreignKeyViolation, q)
			})
		}
	}
	if err := d.cs.CreateRoute(d.ctx, c, d.newRoute(strings.ToUpper(d.host))); err != nil {
		t.Errorf("own host: %v", err)
	}
}

func TestS21_PartnerCannotUndoTheCompany(t *testing.T) {
	d := newDesk(t)
	c := d.as(d.tenant, console.Admin)
	partner := func(id string, on bool) error {
		_, err := d.st.SetEnabled(d.ctx, d.tenant, "acme", id, on)
		return err
	}
	company := func(id string, on bool) webhook.Endpoint {
		t.Helper()
		got, err := d.cs.SetEndpointEnabled(d.ctx, c, id, on)
		if err != nil {
			t.Fatal(err)
		}
		if want := d.get(id); got.Disabled != want.Disabled || got.ID != want.ID || !got.FailingSince.Equal(want.FailingSince) {
			t.Errorf("returned %+v, stored %+v", got, want)
		}
		return got
	}
	ep := d.endpoint()
	d.publish(2)
	running := d.claimOne()
	if got := company(ep.ID, false); got.Disabled != webhook.DisabledByCompany || d.pending() != 0 {
		t.Fatalf("disable: %+v with %d pending", got, d.pending())
	}
	wantErr(t, partner(ep.ID, true), webhook.ErrEndpointDisabled, "the partner turns it on")
	// Each of these could replace the reason with one that the partner can undo.
	for name, try := range map[string]func() error{
		"the partner turns it off": func() error { return partner(ep.ID, false) },
		"a 410 arrives late":       func() error { d.finish(running, goneNow); return nil },
		"the client is turned off and on": func() error {
			return errors.Join(d.admin.SetClientEnabled(d.ctx, d.tenant, "acme", false), d.admin.SetClientEnabled(d.ctx, d.tenant, "acme", true))
		},
		"the company turns it off again": func() error { company(ep.ID, false); return nil },
	} {
		if err := try(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if got := d.get(ep.ID).Disabled; got != webhook.DisabledByCompany {
			t.Errorf("%s: the reason is now %q", name, got)
		}
		wantErr(t, partner(ep.ID, true), webhook.ErrEndpointDisabled, name+", then on")
	}
	if got := company(ep.ID, true); got.Disabled != "" {
		t.Errorf("the company cannot undo it: %+v", got)
	}

	// Results of a delivery that the first batch left pending reach the endpoint's
	// failure count, and must stop there.
	smallBatches(t, 1)
	d.publish(3)
	jobs := d.claim(3, 3, 3)
	company(ep.ID, false)
	for _, j := range jobs {
		if err := d.worker.Finish(d.ctx, j, goneNow, 1, 0); err != nil {
			t.Fatal(err)
		}
		if got := d.get(ep.ID).Disabled; got != webhook.DisabledByCompany {
			t.Errorf("a late 410 made the reason %q", got)
		}
	}
	company(ep.ID, true)

	// The company's word also replaces an earlier reason.
	if err := partner(ep.ID, false); err != nil {
		t.Fatal(err)
	}
	company(ep.ID, false)
	wantErr(t, partner(ep.ID, true), webhook.ErrEndpointDisabled, "off by both")

	if err := d.admin.SetClientEnabled(d.ctx, d.tenant, "acme", false); err != nil {
		t.Fatal(err)
	}
	_, err := d.cs.SetEndpointEnabled(d.ctx, c, ep.ID, true)
	wantErr(t, err, console.ErrClientOff, "on while the client is off")
}

func TestS21_ConsoleDisableWorksWithALargeBacklog(t *testing.T) {
	smallBatches(t, 3)
	d := newDesk(t)
	c := d.as(d.tenant, console.Admin)
	ep := d.endpoint()
	d.publish(10)
	if _, err := d.cs.SetEndpointEnabled(d.ctx, c, ep.ID, false); err != nil {
		t.Fatal(err)
	}
	if n := d.pending(); n != 7 || len(d.claim(64, 4, 16)) != 0 {
		t.Errorf("%d pending, want one batch of 3 failed and none claimed", n)
	}
	was := len(d.entries(d.tenant))
	if _, err := d.cs.SetEndpointEnabled(d.ctx, c, ep.ID, true); err != nil {
		t.Fatal(err)
	}
	if n := d.pending(); n != 0 {
		t.Errorf("%d old deliveries revived", n)
	}
	for range 2 { // already on: nothing changes, so nothing is logged
		if n := len(d.entries(d.tenant)) - was; n != 1 {
			t.Errorf("%d entries for one enable", n)
		}
		if _, err := d.cs.SetEndpointEnabled(d.ctx, c, ep.ID, true); err != nil {
			t.Fatal(err)
		}
	}
}

func TestS27_ConsoleRoutes(t *testing.T) {
	d := newDesk(t)
	c := d.as(d.tenant, console.Admin)
	r := d.newRoute(strings.ToUpper(d.host))
	r.PathPrefix, r.HealthPath = "/orders/", "/healthz"
	if err := d.cs.CreateRoute(d.ctx, c, r); err != nil {
		t.Fatal(err)
	}
	stored := func(id string) config.Route {
		t.Helper()
		routes, err := d.cs.Routes(d.ctx, d.tenant)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(routes, func(r config.Route) bool { return r.ID == id })
		if i < 0 {
			t.Fatalf("no route %s", id)
		}
		return routes[i]
	}
	want := r
	want.Tenant, want.Host, want.PathPrefix = d.tenant, d.host, "/orders" // as the route file would load it
	if got := stored(r.ID); !reflect.DeepEqual(got, want) {
		t.Errorf("stored %+v, want %+v", got, want)
	}
	// The gateway reads the same.
	if _, routes, _ := d.loaded(d.tenant); !slices.ContainsFunc(routes, func(g config.Route) bool { return reflect.DeepEqual(g, want) }) {
		t.Errorf("the gateway loads %+v", routes)
	}

	invalid := func(name string, change func(*config.Route)) {
		t.Helper()
		for _, update := range []bool{false, true} {
			bad, call := d.newRoute(d.host), d.cs.CreateRoute
			if update {
				bad.ID, call = r.ID, d.cs.UpdateRoute
			}
			change(&bad)
			err := call(d.ctx, c, bad)
			var inv *console.InvalidError
			if !errors.As(err, &inv) || inv.Message == "" {
				t.Errorf("%s (update %v): %v", name, update, err)
			}
		}
	}
	invalid("no policy", func(r *config.Route) { r.Policy = "" })
	invalid("no backend", func(r *config.Route) { r.Backend = nil })
	invalid("password", func(r *config.Route) {
		r.Backend = &url.URL{Scheme: "https", User: url.UserPassword("u", "p"), Host: "b.test"}
	})
	invalid("taken path", func(r *config.Route) { r.PathPrefix = "/start" })
	invalid("same path to the gateway", func(r *config.Route) { r.PathPrefix = "/START" })
	invalid("reserved path", func(r *config.Route) { r.PathPrefix = "/_gateway/x" })
	invalid("unstorable", func(r *config.Route) { r.PathPrefix = "/a\x00" })

	wantErr(t, d.cs.CreateRoute(d.ctx, c, r), console.ErrExists, "create twice")
	wantErr(t, d.cs.UpdateRoute(d.ctx, c, d.newRoute(d.host)), console.ErrNotFound, "update nothing")
	wantErr(t, d.cs.DeleteRoute(d.ctx, c, "a\x00"), console.ErrNotFound, "delete an ID that cannot be stored")

	was := len(d.entries(d.tenant))
	if err := d.cs.UpdateRoute(d.ctx, c, want); err != nil || len(d.entries(d.tenant)) != was {
		t.Errorf("an update that changes nothing: %v, %d entries", err, len(d.entries(d.tenant))-was)
	}
	// Every field reaches the table.
	next := config.Route{
		ID: r.ID, Tenant: d.tenant, Host: d.host, PathPrefix: "/v2", Policy: config.PolicyProtected, Scopes: []string{"a", "b"},
		RateLimit: config.RateLimit{PerMinute: 7, Burst: 3}, RedisDown: config.RedisDownStrict,
		Backend: &url.URL{Scheme: "https", Host: "new.test:9443"}, HealthPath: "/up", MaxBodyBytes: 99,
		Timeouts: config.Timeouts{Connect: 2 * time.Second, FirstByte: 1500 * time.Millisecond, ResponseIdle: 4 * time.Second, Total: time.Hour},
	}
	if err := d.cs.UpdateRoute(d.ctx, c, next); err != nil {
		t.Fatal(err)
	}
	if got := stored(r.ID); !reflect.DeepEqual(got, next) {
		t.Errorf("stored %+v, want %+v", got, next)
	}
	small := next
	small.RateLimit.Burst, small.Timeouts.FirstByte = 4, time.Second
	if err := d.cs.UpdateRoute(d.ctx, c, small); err != nil {
		t.Fatal(err)
	}
	e := d.entries(d.tenant)[0]
	wantDetails := map[string]any{
		"before": map[string]any{"rate_burst": 3.0, "first_byte_timeout_ms": 1500.0},
		"after":  map[string]any{"rate_burst": 4.0, "first_byte_timeout_ms": 1000.0},
	}
	if e.Action != "route.update" || e.Target != r.ID || !reflect.DeepEqual(e.Details, wantDetails) {
		t.Errorf("entry %+v", e)
	}

	// The last route may go too.
	routes, _ := d.cs.Routes(d.ctx, d.tenant)
	for _, r := range routes {
		if err := d.cs.DeleteRoute(d.ctx, c, r.ID); err != nil {
			t.Fatal(err)
		}
	}
	if hosts, err := d.cs.Hosts(d.ctx, d.tenant); err != nil || !slices.Equal(hosts, []string{d.host}) {
		t.Errorf("the host must stay assigned: %v, %v", hosts, err)
	}

	// Two at once cannot both take paths that are the same to the gateway, which
	// the unique constraint does not see.
	for range 5 {
		path, ok := "/x"+random(), 0
		for _, err := range parallel(4, func(i int) error {
			r := d.newRoute(d.host)
			if r.PathPrefix = path; i%2 == 0 {
				r.PathPrefix = strings.ToUpper(path)
			}
			return d.cs.CreateRoute(d.ctx, c, r)
		}) {
			var inv *console.InvalidError
			if err == nil {
				ok++
			} else if !errors.As(err, &inv) {
				t.Error(err)
			}
		}
		if ok != 1 {
			t.Errorf("%d routes for one path", ok)
		}
	}
}

func TestS27_ConsoleClientsAndKeys(t *testing.T) {
	d := newDesk(t)
	c := d.as(d.tenant, console.Admin)
	wantErr(t, d.cs.CreateClient(d.ctx, c, "acme"), console.ErrExists, "client twice")
	var inv *console.InvalidError
	if err := d.cs.CreateClient(d.ctx, c, "Not Valid"); !errors.As(err, &inv) {
		t.Errorf("invalid client: %v", err)
	}
	k := newKey("acme")
	k.CreatedAt = time.Now().Add(-time.Minute).UTC().Truncate(time.Microsecond)
	if err := d.cs.CreateKey(d.ctx, c, k); err != nil {
		t.Fatal(err)
	}
	wantErr(t, d.cs.CreateKey(d.ctx, c, k), console.ErrExists, "key twice")
	wantErr(t, d.cs.CreateKey(d.ctx, c, newKey("nobody")), console.ErrNotFound, "key of nobody")
	if got, err := d.store.APIKey(d.ctx, d.tenant, k.ID); err != nil || got.Hash != k.Hash || !got.RevokedAt.IsZero() {
		t.Errorf("the gateway finds %+v, %v", got, err)
	}
	keys, err := d.cs.Keys(d.ctx, d.tenant)
	if err != nil || len(keys) != 1 || keys[0].ID != k.ID || keys[0].Hash != [32]byte{} || keys[0].ClientID != "acme" || !keys[0].CreatedAt.Equal(k.CreatedAt) {
		t.Errorf("keys %+v, %v", keys, err)
	}

	off := func(want bool) {
		t.Helper()
		clients, err := d.cs.Clients(d.ctx, d.tenant)
		if err != nil || len(clients) != 4 || clients[0].ID != "acme" || clients[0].DisabledAt.IsZero() == want {
			t.Errorf("clients %+v, %v", clients, err)
		}
	}
	off(false)
	if err := d.cs.SetClientEnabled(d.ctx, c, "acme", false); err != nil {
		t.Fatal(err)
	}
	off(true)
	wantErr(t, d.cs.CreateKey(d.ctx, c, newKey("acme")), console.ErrClientOff, "key of a client that is off")
	if got, _ := d.store.APIKey(d.ctx, d.tenant, k.ID); got.RevokedAt.IsZero() {
		t.Error("its key still works")
	}
	was := len(d.entries(d.tenant))
	if err := d.cs.SetClientEnabled(d.ctx, c, "acme", false); err != nil || len(d.entries(d.tenant)) != was {
		t.Errorf("off twice: %v", err)
	}
	if err := d.cs.SetClientEnabled(d.ctx, c, "acme", true); err != nil {
		t.Fatal(err)
	}
	off(false)
	was = len(d.entries(d.tenant))
	for range 2 {
		if err := d.cs.RevokeKey(d.ctx, c, k.ID); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(d.entries(d.tenant)) - was; n != 1 {
		t.Errorf("%d entries for one revocation", n)
	}
	if got, _ := d.store.APIKey(d.ctx, d.tenant, k.ID); got.RevokedAt.IsZero() {
		t.Error("the revoked key still works")
	}
}

func TestS27_ConsoleDeliveries(t *testing.T) {
	d := newDesk(t)
	c := d.as(d.tenant, console.Admin)
	first, second := d.endpoint(), d.endpointFor(d.tenant, "other")
	d.publish(3)
	d.publishFor(d.tenant, "other", 2)

	var ids []string
	page := webhook.Page{Limit: 2}
	for {
		got, err := d.cs.Deliveries(d.ctx, d.tenant, webhook.DeliveryFilter{}, page)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) == 0 {
			break
		}
		for _, x := range got {
			ids = append(ids, x.ID)
			page.After = webhook.Position{CreatedAt: x.CreatedAt, ID: x.ID}
			if x.EventType != "order.shipped" {
				t.Errorf("delivery %+v", x)
			}
		}
	}
	if n := len(ids); n != 5 || len(sortedUnique(ids)) != 5 {
		t.Errorf("paging found %d deliveries: %v", n, ids)
	}
	for _, f := range []struct {
		webhook.DeliveryFilter
		want int
	}{
		{webhook.DeliveryFilter{EndpointID: second.ID}, 2}, {webhook.DeliveryFilter{State: webhook.Pending}, 5},
		{webhook.DeliveryFilter{State: webhook.Failed}, 0}, {webhook.DeliveryFilter{EndpointID: "\x00"}, 0},
	} {
		if got, err := d.cs.Deliveries(d.ctx, d.tenant, f.DeliveryFilter, webhook.Page{Limit: 100}); err != nil || len(got) != f.want {
			t.Errorf("%+v: %d, %v", f, len(got), err)
		}
	}
	eps, err := d.cs.Endpoints(d.ctx, d.tenant, webhook.Page{Limit: 1})
	if err != nil || len(eps) != 1 || eps[0].ID != second.ID || eps[0].Secrets != nil {
		t.Errorf("endpoints %+v, %v", eps, err)
	}
	eps, err = d.cs.Endpoints(d.ctx, d.tenant, webhook.Page{Limit: 9, After: webhook.Position{CreatedAt: eps[0].CreatedAt, ID: eps[0].ID}})
	if err != nil || len(eps) != 1 || eps[0].ID != first.ID {
		t.Errorf("next endpoints %+v, %v", eps, err)
	}

	j := d.claimOne()
	_, err = d.cs.Replay(d.ctx, c, j.DeliveryID)
	wantErr(t, err, console.ErrConflict, "replay while pending")
	d.finish(j, dead)
	got, attempts, err := d.cs.Delivery(d.ctx, d.tenant, j.DeliveryID)
	if err != nil || got.State != webhook.Failed || len(attempts) != 1 || attempts[0].Outcome != webhook.OutcomeTimeout {
		t.Errorf("delivery %+v, %+v, %v", got, attempts, err)
	}
	if got, err = d.cs.Replay(d.ctx, c, j.DeliveryID); err != nil || got.State != webhook.Pending {
		t.Errorf("replay: %+v, %v", got, err)
	}
	if _, err := d.cs.SetEndpointEnabled(d.ctx, c, j.EndpointID, false); err != nil {
		t.Fatal(err)
	}
	_, err = d.cs.Replay(d.ctx, c, j.DeliveryID)
	wantErr(t, err, console.ErrConflict, "replay to an endpoint that is off")
}

func TestS28_AuditPages(t *testing.T) {
	d := newDesk(t)
	c := d.as(d.tenant, console.Admin)
	for range 5 {
		if err := d.cs.CreateClient(d.ctx, c, "c-"+random()); err != nil {
			t.Fatal(err)
		}
	}
	all := d.entries(d.tenant)
	var paged []console.AuditEntry
	for before := int64(0); ; before = paged[len(paged)-1].ID {
		got, err := d.cs.Audit(d.ctx, d.tenant, before, 2)
		if err != nil {
			t.Fatal(err)
		}
		if paged = append(paged, got...); len(got) < 2 {
			break
		}
	}
	if len(all) < 6 || !reflect.DeepEqual(paged, all) {
		t.Errorf("paged %d of %d entries", len(paged), len(all))
	}
	if !slices.IsSortedFunc(all, func(a, b console.AuditEntry) int { return int(b.ID - a.ID) }) {
		t.Error("not newest first")
	}
}

func TestS28_ApplyIsRecorded(t *testing.T) {
	d := newDesk(t)
	a, b := d.newTenant(), d.newTenant()
	hostA, hostB := random()+".test", random()+".test"
	keep, change, remove, other := route(t, a, hostA, "/keep"), route(t, a, hostA, "/change"), route(t, a, hostB, "/remove"), route(t, b, random()+".test", "/b")
	issuer := &config.Issuer{URL: "https://i.test", JWKSURL: "https://i.test/k", Audience: "a", Algorithms: []string{"RS256"}}
	both := func(issuer *config.Issuer, routes ...config.Route) *config.Snapshot {
		return snapshot(routes, config.Tenant{ID: a, Issuer: issuer}, config.Tenant{ID: b})
	}
	d.apply(both(nil, keep, change, remove, other))
	countA, countB := len(d.entries(a)), len(d.entries(b))

	d.apply(both(nil, keep, change, remove, other)) // the same again
	if len(d.entries(a)) != countA || len(d.entries(b)) != countB {
		t.Error("an Apply that changed nothing was recorded")
	}
	change.HealthPath = "/healthz"
	add := route(t, a, hostA, "/add")
	d.apply(both(issuer, keep, change, add, other))
	got := d.entries(a)
	want := map[string]any{
		"routes_added": []any{add.ID}, "routes_changed": []any{change.ID}, "routes_removed": []any{remove.ID},
		"hosts_removed": []any{hostB}, "issuer_changed": true,
	}
	if len(got) != countA+1 || got[0].Action != "config.apply" || got[0].Actor != "operator:tester" || !reflect.DeepEqual(got[0].Details, want) {
		t.Errorf("entry %+v, want details %v", got[0], want)
	}
	if len(d.entries(b)) != countB {
		t.Error("the tenant that did not change was recorded")
	}
	first := "t-" + random()
	d.apply(snapshot(nil, config.Tenant{ID: first}))
	if got := d.entries(first); len(got) != 1 || !reflect.DeepEqual(got[0].Details, map[string]any{"tenant_created": true}) {
		t.Errorf("a new tenant: %+v", got)
	}
}

// Routes from before this milestone keep working: their hosts become assigned.
func TestMigrationAssignsExistingHosts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	name, ownerURL := emptyDatabase(t)
	cfg, err := pgx.ParseConfig(ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	conn := stdlib.OpenDB(*cfg)
	defer func() { _ = conn.Close() }()
	files, err := fs.Sub(migrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	p, err := goose.NewProvider(goose.DialectPostgres, conn, files)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 3); err != nil {
		t.Fatal(err)
	}
	su := superuser(t, name)
	if _, err := su.Exec(ctx, `INSERT INTO tenants VALUES ('a'), ('b');
		INSERT INTO routes SELECT 'r' || n, t, t || '.test', '/' || n, 'public', '{}', 1, 1, 'auto', 'http://b', 1, 1, 1, 1, 1
		FROM (VALUES (1, 'a'), (2, 'a'), (3, 'b')) v (n, t)`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, ownerURL); err != nil {
		t.Fatal(err)
	}
	if got := column(t, su, "SELECT tenant_id || ' ' || host FROM tenant_hosts ORDER BY 1"); !slices.Equal(got, []string{"a a.test", "b b.test"}) {
		t.Errorf("hosts %v", got)
	}
	if got := column(t, su, "SELECT DISTINCT health_path FROM routes"); !slices.Equal(got, []string{""}) {
		t.Errorf("health paths %q", got)
	}
}
