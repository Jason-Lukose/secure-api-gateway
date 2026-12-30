package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apikey"
	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/gateway"
	"github.com/Jason-Lukose/secure-api-gateway/internal/netguard"
	"github.com/Jason-Lukose/secure-api-gateway/internal/platform"
	"github.com/Jason-Lukose/secure-api-gateway/internal/proxy"
	"github.com/Jason-Lukose/secure-api-gateway/internal/ratelimit"
	"github.com/Jason-Lukose/secure-api-gateway/internal/store"
	"github.com/Jason-Lukose/secure-api-gateway/internal/token"
	"github.com/Jason-Lukose/secure-api-gateway/internal/traffic"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

const (
	reloadEvery    = 5 * time.Second
	keyCacheFor    = 10 * time.Second // longest time a revoked key keeps working (T-10)
	redisTimeout   = 250 * time.Millisecond
	keyListTimeout = 5 * time.Second
	maxKeyList     = 256 << 10
)

// source is where routes come from, with the services they need.
type source struct {
	snap  *config.Snapshot
	deps  gateway.Deps
	load  func(context.Context) (*config.Snapshot, error) // nil when routes come from a file
	sink  traffic.Sink                                    // nil when there is no database
	close func()
}

// count starts counting requests, if there is somewhere to save the counts. The
// function it returns saves what is left; call it after the last request.
func (s *source) count(log *slog.Logger) (rec *traffic.Recorder, stop func()) {
	if s.sink == nil {
		return nil, func() {}
	}
	rec = traffic.NewRecorder(s.sink, log)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); rec.Run(ctx) }()
	return rec, func() { cancel(); <-done }
}

// openSource uses Postgres and Redis when DATABASE_URL is set. Otherwise it reads
// the route file, which can hold only public routes.
func openSource(ctx context.Context, path string, getenv func(string) string, log *slog.Logger) (*source, error) {
	allowed, err := netguard.ParseAllowList(getenv("GATEWAY_ALLOW_PRIVATE"))
	if err != nil {
		return nil, fmt.Errorf("GATEWAY_ALLOW_PRIVATE: %w", err)
	}
	if len(allowed) > 0 {
		log.Warn("tenant URLs may reach these private addresses", "ranges", allowed)
	}
	guard := netguard.New(allowed)
	deps := gateway.Deps{Dialer: guard.Dialer, Log: log}
	if deps.CloudRun, err = yes(getenv, "CLOUD_RUN"); err != nil {
		return nil, err
	}
	listen := getenv("GATEWAY_LISTEN")
	if deps.CloudRun && listen == "" && getenv("PORT") != "" {
		listen = ":" + getenv("PORT")
	}
	if file := getenv("BACKEND_TLS_FILE"); file != "" {
		certs, err := proxy.LoadBackendTLS(file, log)
		if err != nil {
			return nil, fmt.Errorf("BACKEND_TLS_FILE: %w", err)
		}
		go certs.Watch(ctx)
		deps.BackendTLS = certs
	}

	dbURL := getenv("DATABASE_URL")
	if dbURL == "" {
		snap, err := config.Load(path)
		if err != nil {
			return nil, err
		}
		if deps.CloudRun && listen != "" { // the file can only name a loopback address
			if err := config.CheckAnyListen(listen); err != nil {
				return nil, fmt.Errorf("GATEWAY_LISTEN or PORT: %w", err)
			}
			snap.Listen = listen
		}
		if err := connectionCaps(getenv, deps.CloudRun, &snap.Limits); err != nil {
			return nil, err
		}
		deps.Limiter = ratelimit.New(nil, 0)
		return &source{snap: snap, deps: deps, close: func() {}}, nil
	}

	// Without Redis each instance would quietly allow the full limit.
	redisAddr := getenv("REDIS_ADDR")
	if redisAddr == "" {
		return nil, errors.New("REDIS_ADDR is required with DATABASE_URL")
	}
	roots, err := extraRoots(getenv("GATEWAY_EXTRA_CA_FILE"))
	if err != nil {
		return nil, fmt.Errorf("GATEWAY_EXTRA_CA_FILE: %w", err)
	}
	check := config.CheckListen
	if deps.CloudRun {
		check = config.CheckAnyListen
	}
	if err := check(listen); err != nil {
		return nil, fmt.Errorf("GATEWAY_LISTEN: %w", err)
	}
	limits := config.DefaultLimits()
	if err := connectionCaps(getenv, deps.CloudRun, &limits); err != nil {
		return nil, err
	}
	sealer, allowHTTP, err := webhookSettings(getenv, log)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		return nil, err
	}
	valid := &usable{log: log}
	load := func(ctx context.Context) (*config.Snapshot, error) {
		ctx, cancel := context.WithTimeout(ctx, reloadEvery)
		defer cancel()
		snap, err := st.Snapshot(ctx)
		if err != nil {
			return nil, err
		}
		snap.Listen, snap.Limits = listen, limits
		return valid.filter(snap), nil
	}
	snap, err := load(ctx)
	if err != nil {
		st.Close()
		return nil, err
	}
	// The limiter reports outages itself, once, in our own format.
	redis.SetLogger(quiet{})
	rdb := redis.NewClient(&redis.Options{Addr: redisAddr, Password: getenv("REDIS_PASSWORD"), ContextTimeoutEnabled: true, MaxRetries: -1})
	tokens := token.NewVerifier(guard.HTTPClient(keyListTimeout, maxKeyList, roots), log)
	deps.Limiter = ratelimit.New(rdb, redisTimeout)
	deps.Keys = apikey.NewVerifier(st.APIKey, keyCacheFor)
	deps.Tokens = tokens
	deps.Platform = platform.New(st.Webhooks(), sealer, allowHTTP, log)
	return &source{snap: snap, deps: deps, load: load, sink: st, close: func() {
		tokens.Close()
		_ = rdb.Close()
		st.Close()
	}}, nil
}

// connectionCaps applies the settings for open connections. Behind Cloud Run every
// connection comes from Google, so a cap for each address would hit everyone.
func connectionCaps(getenv func(string) string, cloudRun bool, l *config.Limits) error {
	for name, limit := range map[string]*int{
		"GATEWAY_MAX_CONNECTIONS": &l.MaxConnections, "GATEWAY_MAX_CONNECTIONS_PER_ADDRESS": &l.MaxPerAddress,
	} {
		if v := getenv(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return fmt.Errorf("%s must be a whole number greater than zero", name)
			}
			*limit = n
		}
	}
	if cloudRun {
		l.MaxPerAddress = 0
	}
	return nil
}

// yes reads a setting that is true or false. Anything else is an error, because a
// guess could weaken a protection.
func yes(getenv func(string) string, name string) (bool, error) {
	switch getenv(name) {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	}
	return false, fmt.Errorf("%s must be true or false", name)
}

// webhookSettings reads what the webhook API needs. Its errors never quote the key.
func webhookSettings(getenv func(string) string, log *slog.Logger) (*webhook.Sealer, bool, error) {
	keys := getenv("WEBHOOK_SEALING_KEY")
	if keys == "" {
		return nil, false, errors.New("WEBHOOK_SEALING_KEY is required with DATABASE_URL: base64 of 32 random bytes (openssl rand -base64 32)")
	}
	sealer, err := webhook.ParseSealer(keys)
	if err != nil {
		return nil, false, fmt.Errorf("WEBHOOK_SEALING_KEY: %w", err)
	}
	allowHTTP, err := yes(getenv, "WEBHOOK_ALLOW_HTTP")
	if err != nil {
		return nil, false, err
	}
	if allowHTTP {
		log.Warn("WEBHOOK_ALLOW_HTTP is on: partners may register plain http endpoints. For local use only")
	}
	return sealer, allowHTTP, nil
}

type quiet struct{}

func (quiet) Printf(context.Context, string, ...any) {}

// reload looks for changed routes until ctx ends. While Postgres is down, or if
// the new routes are unusable, the current ones keep working.
func reload(ctx context.Context, every time.Duration, current *config.Snapshot,
	load func(context.Context) (*config.Snapshot, error), apply func(*config.Snapshot) error, log *slog.Logger,
) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		next, err := load(ctx)
		changed := err == nil && !reflect.DeepEqual(next, current)
		if changed {
			err = apply(next)
		}
		switch {
		case ctx.Err() != nil:
			return
		case err != nil && !failing:
			log.Error("cannot reload routes; keeping the current ones", "error", err.Error())
		case err == nil && changed:
			current = next
			log.Info("routes reloaded", "routes", len(next.Routes))
			if len(next.Routes) == 0 {
				log.Warn("there are no routes: every request gets 404")
			}
		case err == nil && failing:
			log.Info("route reload works again")
		}
		failing = err != nil
	}
}

// extraRoots adds the certificates in file to the system's trusted ones. It is
// for an issuer with a private certificate authority, such as the local sample.
func extraRoots(file string) (*x509.CertPool, error) {
	if file == "" {
		return nil, nil // the system's own
	}
	pem, err := os.ReadFile(file) //nolint:gosec // the operator chooses the file
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("no certificate found")
	}
	return pool, nil
}
