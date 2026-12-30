package main

import (
	"errors"
	"log/slog"
	"slices"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/router"
)

// usable drops every tenant whose stored settings break the rules, so that one
// tenant's mistake cannot stop route changes for the others. A dropped tenant's
// hosts answer 404 until it is corrected: keeping its old routes could leave open
// something that was meant to be closed.
type usable struct {
	log  *slog.Logger
	last map[string]string // problem last logged for each dropped tenant
}

func (u *usable) filter(in *config.Snapshot) *config.Snapshot {
	byTenant := map[string][]config.Route{}
	for _, r := range in.Routes {
		byTenant[r.Tenant] = append(byTenant[r.Tenant], r)
	}
	out := &config.Snapshot{Listen: in.Listen, Limits: in.Limits, Tenants: map[string]config.Tenant{}}
	problems := map[string]string{}
	ids := make([]string, 0, len(byTenant)) // sorted, so that equal data gives equal snapshots
	for id := range byTenant {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		tenant, known := in.Tenants[id]
		routes, err := config.CheckTenant(tenant, byTenant[id])
		if !known {
			err = errors.New("tenant does not exist")
		}
		if err == nil {
			_, err = router.New(routes)
		}
		if err != nil {
			problems[id] = err.Error()
			if u.last[id] != err.Error() {
				u.log.Error("tenant dropped: its stored settings are not valid", "tenant", id, "error", err.Error())
			}
			continue
		}
		out.Tenants[id] = tenant
		out.Routes = append(out.Routes, routes...)
	}
	for id := range u.last {
		if problems[id] == "" {
			u.log.Info("tenant is valid again, or gone", "tenant", id)
		}
	}
	u.last = problems
	return out
}
