package main

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

// One address may not take every connection. Behind Cloud Run all connections come
// from Google, so there the caller's address is read from its header instead.
func TestS02_ConsoleCapsEachAddress(t *testing.T) {
	limit := config.DefaultLimits().MaxPerAddress
	for _, cloud := range []string{"false", "true"} {
		env := goodEnv()
		env["CLOUD_RUN"] = cloud
		ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
		_, logs, err := startWith(ctx, env, nil, func(addr net.Addr) {
			go func() {
				defer stop()
				var last net.Conn
				for range limit + 1 {
					c, err := net.Dial("tcp", addr.String())
					if err != nil {
						t.Error(err)
						return
					}
					defer c.Close()
					last = c
				}
				_ = last.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = io.WriteString(last, "GET /healthz HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: 6.6.6.6, 198.51.100.7\r\nConnection: close\r\n\r\n")
				answer, _ := io.ReadAll(last)
				if got := strings.HasPrefix(string(answer), "HTTP/1.1 200"); got != (cloud == "true") {
					t.Errorf("Cloud Run %s: connection %d served: %v", cloud, limit+1, got)
				}
			}()
		})
		stop()
		if err != nil {
			t.Errorf("Cloud Run %s: %v", cloud, err)
		}
		if got := strings.Contains(logs, "remote_ip=198.51.100.7"); got != (cloud == "true") {
			t.Errorf("Cloud Run %s: the log has the forwarded address: %v", cloud, got)
		}
	}
}
