package console

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

// routeView is a route on the wire.
type routeView struct {
	ID             string           `json:"id"`
	Host           string           `json:"host"`
	PathPrefix     string           `json:"path_prefix"`
	Policy         config.Policy    `json:"policy"`
	Scopes         []string         `json:"scopes"`
	PerMinute      int              `json:"rate_per_minute"`
	Burst          int              `json:"rate_burst"`
	RedisDown      config.RedisDown `json:"redis_down"`
	Backend        string           `json:"backend"`
	HealthPath     string           `json:"health_path"`
	MaxBodyBytes   int64            `json:"max_body_bytes"`
	ConnectMS      int64            `json:"connect_timeout_ms"`
	FirstByteMS    int64            `json:"first_byte_timeout_ms"`
	ResponseIdleMS int64            `json:"response_idle_timeout_ms"`
	TotalMS        int64            `json:"total_timeout_ms"`
}

func viewRoute(r config.Route) routeView {
	v := routeView{
		ID: r.ID, Host: r.Host, PathPrefix: r.PathPrefix, Policy: r.Policy, Scopes: append([]string{}, r.Scopes...),
		PerMinute: r.RateLimit.PerMinute, Burst: r.RateLimit.Burst, RedisDown: r.RedisDown, HealthPath: r.HealthPath,
		MaxBodyBytes: r.MaxBodyBytes, ConnectMS: r.Timeouts.Connect.Milliseconds(), FirstByteMS: r.Timeouts.FirstByte.Milliseconds(),
		ResponseIdleMS: r.Timeouts.ResponseIdle.Milliseconds(), TotalMS: r.Timeouts.Total.Milliseconds(),
	}
	if r.Backend != nil {
		v.Backend = r.Backend.String()
	}
	return v
}

// routeInput has pointers where a field may be left out.
type routeInput struct {
	ID             string   `json:"id"`
	Host           string   `json:"host"`
	PathPrefix     string   `json:"path_prefix"`
	Policy         string   `json:"policy"`
	Scopes         []string `json:"scopes"`
	PerMinute      *int64   `json:"rate_per_minute"`
	Burst          *int64   `json:"rate_burst"`
	RedisDown      string   `json:"redis_down"`
	Backend        string   `json:"backend"`
	HealthPath     string   `json:"health_path"`
	MaxBodyBytes   *int64   `json:"max_body_bytes"`
	ConnectMS      *int64   `json:"connect_timeout_ms"`
	FirstByteMS    *int64   `json:"first_byte_timeout_ms"`
	ResponseIdleMS *int64   `json:"response_idle_timeout_ms"`
	TotalMS        *int64   `json:"total_timeout_ms"`
}

// parseRoute turns the body into a route file with one route and lets
// internal/config read it, so defaults and rules exist in one place.
func parseRoute(tenant string, body []byte) (config.Route, error) {
	var in routeInput
	if err := decode(body, &in); err != nil {
		return config.Route{}, err
	}
	if len(in.ID) > maxID {
		return config.Route{}, invalid("id is too long.")
	}
	r := map[string]any{
		"id": in.ID, "tenant": tenant, "host": in.Host, "path_prefix": in.PathPrefix, "policy": in.Policy, "backend": in.Backend,
	}
	set := func(m map[string]any, name string, v *int64, unit string) {
		if v != nil {
			m[name] = fmt.Sprintf("%d%s", *v, unit)
		}
	}
	limit, timeouts := map[string]any{}, map[string]any{}
	set(limit, "per_minute", in.PerMinute, "")
	set(limit, "burst", in.Burst, "")
	set(r, "max_body_bytes", in.MaxBodyBytes, "")
	set(timeouts, "connect", in.ConnectMS, "ms")
	set(timeouts, "first_byte", in.FirstByteMS, "ms")
	set(timeouts, "response_idle", in.ResponseIdleMS, "ms")
	set(timeouts, "total", in.TotalMS, "ms")
	r["rate_limit"], r["timeouts"] = limit, timeouts
	if len(in.Scopes) > 0 {
		r["scopes"] = in.Scopes
	}
	if in.RedisDown != "" {
		r["redis_down"] = in.RedisDown
	}
	if in.HealthPath != "" {
		r["health_path"] = in.HealthPath
	}
	file, err := yaml.Marshal(map[string]any{"listen": "127.0.0.1:0", "routes": []any{r}}) // listen is a stand-in
	if err != nil {
		return config.Route{}, fmt.Errorf("encode route: %w", err)
	}
	snap, err := config.Parse(file)
	if err != nil {
		return config.Route{}, invalid(wireNames(err.Error()))
	}
	return snap.Routes[0], nil
}

// The rules speak of the route file's fields; the API has flat names.
var fileNames = strings.NewReplacer(
	"rate_limit.per_minute", "rate_per_minute", "rate_limit.burst", "rate_burst",
	"timeouts.connect", "connect_timeout_ms", "timeouts.first_byte", "first_byte_timeout_ms",
	"timeouts.response_idle", "response_idle_timeout_ms", "timeouts.total", "total_timeout_ms",
	"\n", "; ",
)

func wireNames(message string) string { return fileNames.Replace(message) }

func (s *app) listRoutes(ctx context.Context, c call) (any, error) {
	list, err := s.store.Routes(ctx, c.who.Tenant)
	return items(list, viewRoute), err
}

func (s *app) createRoute(ctx context.Context, c call) (any, error) {
	r, err := parseRoute(c.who.Tenant, c.body)
	if err != nil {
		return nil, err
	}
	return viewRoute(r), s.store.CreateRoute(ctx, c.change(), r)
}

func (s *app) updateRoute(ctx context.Context, c call) (any, error) {
	r, err := parseRoute(c.who.Tenant, c.body)
	if err != nil {
		return nil, err
	}
	if r.ID != c.id {
		return nil, invalid("id must match the route in the path.")
	}
	return viewRoute(r), s.store.UpdateRoute(ctx, c.change(), r)
}

func (s *app) deleteRoute(ctx context.Context, c call) (any, error) {
	return nil, s.store.DeleteRoute(ctx, c.change(), c.id)
}

// optional turns the zero time into null.
func optional(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}
