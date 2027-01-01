package proxy

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

const (
	healthEvery   = 10 * time.Second
	healthTimeout = 2 * time.Second
	healthLimit   = 3 // failures in a row before the route answers 503
)

// healthCheck asks one address of a backend regularly. Routes with the same
// tenant, backend, and path share one.
type healthCheck struct {
	at   target
	url  string
	next http.RoundTripper
	log  *slog.Logger

	down atomic.Bool

	mu   sync.Mutex
	halt context.CancelFunc // set while running
	done chan struct{}
}

func newHealthCheck(at target, r config.Route, opt Options) *healthCheck {
	r.Timeouts = config.Timeouts{Connect: healthTimeout, FirstByte: healthTimeout}
	next := newTransport(r, opt)
	next.oneShot = true
	u := url.URL{Scheme: r.Backend.Scheme, Host: r.Backend.Host, Path: r.HealthPath}
	return &healthCheck{at: at, url: u.String(), next: next, log: opt.Log}
}

func (c *healthCheck) start() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.halt != nil {
		return
	}
	ctx, halt := context.WithCancel(context.Background())
	c.halt, c.done = halt, make(chan struct{})
	go func() {
		defer close(c.done)
		c.run(ctx)
	}()
}

func (c *healthCheck) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.halt != nil {
		c.halt()
		<-c.done
		c.halt = nil
	}
}

func (c *healthCheck) run(ctx context.Context) {
	ticker := time.NewTicker(healthEvery)
	defer ticker.Stop()
	failures := 0
	for {
		err := c.ask(ctx)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			failures = 0
			if c.down.CompareAndSwap(true, false) {
				c.log.Info("backend passes its health check again", "tenant", c.at.tenant, "backend", c.at.backend, "path", c.at.path)
			}
		} else if failures++; failures >= healthLimit && c.down.CompareAndSwap(false, true) {
			c.log.Warn("backend failed its health check; its routes answer 503", "tenant", c.at.tenant, "backend", c.at.backend, "path", c.at.path, "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ask succeeds on any 2xx. RoundTrip follows no redirects, and the body is not
// read at all.
func (c *healthCheck) ask(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return err
	}
	req.Header.Set(hopHeader, "1")
	req.Header.Set("User-Agent", "secure-api-gateway-health")
	res, err := c.next.RoundTrip(req)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("status %d", res.StatusCode)
	}
	return nil
}
