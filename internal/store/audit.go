package store

import (
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

// entry is one line of the audit log, still without who and when. Its details must
// never hold a key, a hash, a token, or a whole webhook URL (T-45).
type entry struct {
	action, target string
	details        map[string]any
}

func (e entry) json() ([]byte, error) {
	if e.details == nil {
		return []byte("{}"), nil
	}
	b, err := json.Marshal(e.details)
	if err != nil {
		return nil, fmt.Errorf("audit details: %w", err)
	}
	return b, nil
}

func keyDetails(client string, scopes []string, expires time.Time) map[string]any {
	d := map[string]any{"client_id": client, "scopes": orEmpty(scopes), "expires_at": nil}
	if !expires.IsZero() {
		d["expires_at"] = expires.UTC().Format(time.RFC3339)
	}
	return d
}

func switchEntry(client string, enabled bool) *entry {
	if enabled {
		return &entry{action: "client.enable", target: client}
	}
	return &entry{action: "client.disable", target: client}
}

// routeFields names a route's settings as the admin API does.
func routeFields(r config.Route) map[string]any {
	ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
	backend := ""
	if r.Backend != nil {
		backend = r.Backend.Redacted() // config refuses passwords; this is a second guard
	}
	return map[string]any{
		"host": r.Host, "path_prefix": r.PathPrefix, "policy": string(r.Policy), "scopes": orEmpty(r.Scopes),
		"rate_per_minute": r.RateLimit.PerMinute, "rate_burst": r.RateLimit.Burst, "redis_down": string(r.RedisDown),
		"backend": backend, "health_path": r.HealthPath, "max_body_bytes": r.MaxBodyBytes,
		"connect_timeout_ms": ms(r.Timeouts.Connect), "first_byte_timeout_ms": ms(r.Timeouts.FirstByte),
		"response_idle_timeout_ms": ms(r.Timeouts.ResponseIdle), "total_timeout_ms": ms(r.Timeouts.Total),
	}
}

// diffRoutes returns the settings that differ, as they were and as they are now.
func diffRoutes(was, now config.Route) (before, after map[string]any) {
	before, after = routeFields(was), routeFields(now)
	for k, v := range before {
		if reflect.DeepEqual(v, after[k]) {
			delete(before, k)
			delete(after, k)
		}
	}
	return before, after
}
