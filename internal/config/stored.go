package config

import "strconv"

// CheckTenant applies the route file's rules to one tenant read from the
// database, whose own checks are looser. It returns the routes as those rules
// would have loaded them, or an error listing every problem.
func CheckTenant(t Tenant, routes []Route) ([]Route, error) {
	ft := fileTenant{ID: t.ID}
	if i := t.Issuer; i != nil {
		ft.Issuer = &fileIssuer{
			URL: i.URL, JWKSURL: i.JWKSURL, Audience: i.Audience, Algorithms: i.Algorithms, AllowPlainJWTType: i.AllowPlainJWTType,
		}
	}
	file := fileConfig{Listen: "127.0.0.1:0", Tenants: []fileTenant{ft}} // a stand-in: listen is not stored
	for _, r := range routes {
		backend := ""
		if r.Backend != nil {
			backend = r.Backend.String()
		}
		number := func(n int64) *string { s := strconv.FormatInt(n, 10); return &s }
		text := func(s string) *string { return &s }
		file.Routes = append(file.Routes, fileRoute{
			ID: r.ID, Tenant: r.Tenant, Host: r.Host, PathPrefix: r.PathPrefix, Policy: string(r.Policy), Scopes: r.Scopes,
			RateLimit: fileRateLimit{PerMinute: number(int64(r.RateLimit.PerMinute)), Burst: number(int64(r.RateLimit.Burst))},
			RedisDown: string(r.RedisDown), Backend: backend, HealthPath: r.HealthPath, MaxBodyBytes: number(r.MaxBodyBytes),
			Timeouts: fileTimeouts{
				Connect: text(r.Timeouts.Connect.String()), FirstByte: text(r.Timeouts.FirstByte.String()),
				ResponseIdle: text(r.Timeouts.ResponseIdle.String()), Total: text(r.Timeouts.Total.String()),
			},
		})
	}
	var p problems
	snap := p.build(file)
	if err := p.err(); err != nil {
		return nil, err
	}
	return snap.Routes, nil
}
