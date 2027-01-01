// Command gatewayctl lets an operator manage tenants, routes, hosts, clients, API
// keys, and who may use the console. Tenants do most of this in the console too;
// only the operator can create a tenant, assign a host, or invite a user.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/mail"
	"net/url"
	"os"
	"os/user"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apikey"
	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/console"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/router"
	"github.com/Jason-Lukose/secure-api-gateway/internal/secretsfile"
	"github.com/Jason-Lukose/secure-api-gateway/internal/store"
)

const usage = `usage:
  gatewayctl migrate                                  create or update the tables
  gatewayctl apply  -f FILE                           replace the routes and hosts of each tenant in FILE
  gatewayctl client-create -tenant T -client C
  gatewayctl client-disable -tenant T -client C       refuse its keys and stop its webhooks
  gatewayctl client-enable  -tenant T -client C
  gatewayctl key-create    -tenant T -client C -scopes a,b [-expires 720h]
  gatewayctl key-list      -tenant T
  gatewayctl key-revoke    -tenant T -key ID
  gatewayctl user-invite   -tenant T -email E -role admin|viewer -issuer URL
                                                      let a person use the console
  gatewayctl user-remove   -tenant T -email E         also ends their sessions
  gatewayctl user-role     -tenant T -email E -role admin|viewer

Needs ADMIN_DATABASE_URL, or OWNER_DATABASE_URL for migrate.
`

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute) // the first minute may go to waiting for Postgres
	defer cancel()
	err := secretsfile.Load()
	if err == nil {
		err = run(ctx, os.Args[1:], os.Stdout, os.Stderr, os.Getenv)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gatewayctl:", err)
		os.Exit(1)
	}
}

type options struct {
	file, tenant, client, scopes, key string
	email, role, issuer               string
	expires                           time.Duration
}

// run executes one command. Results go to out. Each change is in the audit log, and
// also goes to errOut as one JSON line.
func run(ctx context.Context, args []string, out, errOut io.Writer, getenv func(string) string) error {
	if len(args) == 0 {
		_, _ = fmt.Fprint(errOut, usage)
		return errors.New("no command given")
	}
	var o options
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.StringVar(&o.file, "f", "", "route file")
	fs.StringVar(&o.tenant, "tenant", "", "tenant ID")
	fs.StringVar(&o.client, "client", "", "client ID")
	fs.StringVar(&o.scopes, "scopes", "", "comma-separated scopes")
	fs.StringVar(&o.key, "key", "", "key ID (never the whole key)")
	fs.StringVar(&o.email, "email", "", "email address")
	fs.StringVar(&o.role, "role", "", "admin or viewer")
	fs.StringVar(&o.issuer, "issuer", "", "sign-in provider, exactly as in its tokens")
	fs.DurationVar(&o.expires, "expires", 0, "lifetime; 0 means no expiry")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("unexpected arguments") // not repeated, in case one is a key
	}
	log := slog.New(slog.NewJSONHandler(errOut, nil)).With("actor", actor())

	if args[0] == "migrate" {
		if err := store.Migrate(ctx, getenv("OWNER_DATABASE_URL")); err != nil {
			return err
		}
		log.Info("migrated")
		return nil
	}
	commands := map[string]func(context.Context, *store.Admin, options, io.Writer, *slog.Logger) error{
		"apply": apply, "client-create": clientCreate,
		"client-disable": clientSwitch(false), "client-enable": clientSwitch(true),
		"key-create": keyCreate, "key-list": keyList, "key-revoke": keyRevoke,
		"user-invite": userInvite, "user-remove": userRemove, "user-role": userRole,
	}
	cmd, ok := commands[args[0]]
	if !ok {
		_, _ = fmt.Fprint(errOut, usage)
		return errors.New("unknown command")
	}
	if args[0] != "apply" && !config.ValidName(o.tenant) {
		return errors.New("-tenant is missing or not valid")
	}
	admin, err := store.OpenAdmin(ctx, getenv("ADMIN_DATABASE_URL"), actor())
	if err != nil {
		return err
	}
	defer admin.Close()
	return cmd(ctx, admin, o, out, log)
}

func apply(ctx context.Context, a *store.Admin, o options, _ io.Writer, log *slog.Logger) error {
	snap, err := config.Load(o.file)
	if err != nil {
		return err
	}
	if snap.Limits != config.DefaultLimits() {
		return errors.New("limits are not stored; set GATEWAY_MAX_CONNECTIONS on the gateway instead")
	}
	// Building the router finds conflicts, such as /a and /A. Once stored, one
	// would stop every gateway from loading new routes for any tenant.
	if _, err := router.New(snap.Routes); err != nil {
		return err
	}
	if err := a.Apply(ctx, snap); err != nil {
		return err
	}
	for id, t := range snap.Tenants {
		// Apply replaces the whole tenant, so say plainly when tokens stop working.
		log.Info("routes applied", "tenant", id, "accepts_tokens", t.Issuer != nil)
	}
	return nil
}

func clientCreate(ctx context.Context, a *store.Admin, o options, _ io.Writer, log *slog.Logger) error {
	if !config.ValidName(o.client) {
		return errors.New("-client is missing or not valid")
	}
	if err := a.CreateClient(ctx, o.tenant, o.client); err != nil {
		return err
	}
	log.Info("client created", "tenant", o.tenant, "client", o.client)
	return nil
}

// clientSwitch turns a whole client off or on. Revoking its keys alone would leave
// its webhooks running.
func clientSwitch(enabled bool) func(context.Context, *store.Admin, options, io.Writer, *slog.Logger) error {
	return func(ctx context.Context, a *store.Admin, o options, _ io.Writer, log *slog.Logger) error {
		if !config.ValidName(o.client) {
			return errors.New("-client is missing or not valid")
		}
		if err := a.SetClientEnabled(ctx, o.tenant, o.client, enabled); err != nil {
			return err
		}
		log.Info("client switched", "tenant", o.tenant, "client", o.client, "enabled", enabled)
		return nil
	}
}

func keyCreate(ctx context.Context, a *store.Admin, o options, out io.Writer, log *slog.Logger) error {
	if !config.ValidName(o.client) {
		return errors.New("-client is missing or not valid")
	}
	if o.expires < 0 {
		return errors.New("-expires must not be negative")
	}
	scopes := strings.Split(o.scopes, ",")
	for _, s := range scopes {
		if !config.ValidScope(s) {
			return fmt.Errorf("-scopes: %q is not a valid scope", s)
		}
	}
	key, err := apikey.Generate()
	if err != nil {
		return err
	}
	rec := identity.KeyRecord{ID: key.ID, Tenant: o.tenant, ClientID: o.client, Hash: key.Hash, Scopes: scopes}
	if o.expires > 0 {
		rec.ExpiresAt = time.Now().Add(o.expires)
	}
	if err := a.CreateKey(ctx, rec); err != nil {
		return err
	}
	log.Info("key created", "tenant", o.tenant, "client", o.client, "key_id", key.ID, "scopes", scopes)
	// The only time the key is ever shown. Only its hash was stored.
	_, err = fmt.Fprintln(out, key.Plaintext)
	return err
}

func keyList(ctx context.Context, a *store.Admin, o options, out io.Writer, _ *slog.Logger) error {
	keys, err := a.ListKeys(ctx, o.tenant)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "KEY ID\tCLIENT\tSCOPES\tEXPIRES\tREVOKED")
	for _, k := range keys {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", k.ID, k.ClientID, strings.Join(k.Scopes, ","), when(k.ExpiresAt), when(k.RevokedAt))
	}
	return tw.Flush()
}

func keyRevoke(ctx context.Context, a *store.Admin, o options, _ io.Writer, log *slog.Logger) error {
	if err := a.RevokeKey(ctx, o.tenant, o.key); err != nil {
		return err
	}
	log.Info("key revoked", "tenant", o.tenant, "key_id", o.key)
	return nil
}

func userInvite(ctx context.Context, a *store.Admin, o options, _ io.Writer, log *slog.Logger) error {
	if err := o.checkUser(true); err != nil {
		return err
	}
	if u, err := url.Parse(o.issuer); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return errors.New("-issuer must be the sign-in provider's URL")
	}
	if err := a.InviteUser(ctx, o.tenant, o.issuer, o.email, console.Role(o.role)); err != nil {
		return err
	}
	log.Info("user invited", "tenant", o.tenant, "email", o.email, "role", o.role, "issuer", o.issuer)
	return nil
}

func userRemove(ctx context.Context, a *store.Admin, o options, _ io.Writer, log *slog.Logger) error {
	if err := o.checkUser(false); err != nil {
		return err
	}
	if err := a.RemoveUser(ctx, o.tenant, o.email); err != nil {
		return err
	}
	log.Info("user removed", "tenant", o.tenant, "email", o.email)
	return nil
}

func userRole(ctx context.Context, a *store.Admin, o options, _ io.Writer, log *slog.Logger) error {
	if err := o.checkUser(true); err != nil {
		return err
	}
	if err := a.SetUserRole(ctx, o.tenant, o.email, console.Role(o.role)); err != nil {
		return err
	}
	log.Info("user role set", "tenant", o.tenant, "email", o.email, "role", o.role)
	return nil
}

func (o options) checkUser(needRole bool) error {
	if a, err := mail.ParseAddress(o.email); err != nil || a.Address != o.email {
		return errors.New("-email is missing or not valid")
	}
	if r := console.Role(o.role); needRole && r != console.Admin && r != console.Viewer {
		return errors.New("-role must be admin or viewer")
	}
	return nil
}

func when(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

func actor() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return "unknown"
}
