package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace/noop"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/gateway"
	"github.com/Jason-Lukose/secure-api-gateway/internal/proxy"
	"github.com/Jason-Lukose/secure-api-gateway/internal/ratelimit"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// startTLS runs the mutual TLS listener with new certificates in a new directory.
// Without h2 it speaks HTTP/1.1 only, which manages connections differently.
func startTLS(t *testing.T, h http.Handler, h2 bool) (dir, backend string) {
	t.Helper()
	dir = t.TempDir()
	if err := ensureCerts(dir, false); err != nil {
		t.Fatal(err)
	}
	srv := newServer(newHandler())
	srv.Handler = h
	var err error
	if srv.TLSConfig, err = mutualTLS(dir, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if !h2 {
		get := srv.TLSConfig.GetConfigForClient
		srv.TLSConfig.GetConfigForClient = func(i *tls.ClientHelloInfo) (*tls.Config, error) {
			c, err := get(i)
			c = c.Clone()
			c.NextProtos = []string{"http/1.1"}
			return c, err
		}
	}
	srv.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, srv, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	return dir, "https://" + ln.Addr().String()
}

// listFile writes a BACKEND_TLS_FILE that gives tenant the certificates in dir.
func listFile(t *testing.T, tenant, backend, dir string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "backend-tls.yaml")
	text := fmt.Sprintf("backends:\n  - tenant: %s\n    backend: %s\n    ca_file: %s\n    cert_file: %s\n    key_file: %s\n",
		tenant, backend, filepath.Join(dir, caFile), filepath.Join(dir, clientFile), filepath.Join(dir, clientKeyFile))
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// startGateway serves <tenant>.test from backend for each tenant.
func startGateway(t *testing.T, certs proxy.BackendTLS, backend string, log *slog.Logger, tenants ...string) func(tenant, method string) (int, string) {
	t.Helper()
	u, err := url.Parse(backend)
	if err != nil {
		t.Fatal(err)
	}
	snap := &config.Snapshot{Limits: config.DefaultLimits(), Tenants: map[string]config.Tenant{}}
	for _, tenant := range tenants {
		snap.Tenants[tenant] = config.Tenant{ID: tenant}
		snap.Routes = append(snap.Routes, config.Route{
			ID: tenant, Tenant: tenant, Host: tenant + ".test", PathPrefix: "/", Policy: config.PolicyPublic, RedisDown: config.RedisDownLocal,
			Backend: u, MaxBodyBytes: 1000, RateLimit: config.RateLimit{PerMinute: 100_000_000, Burst: 1_000_000},
			Timeouts: config.Timeouts{Connect: 2 * time.Second, FirstByte: 5 * time.Second, ResponseIdle: 5 * time.Second, Total: 10 * time.Second},
		})
	}
	gw, err := gateway.New(snap, gateway.Deps{
		Limiter: ratelimit.New(nil, 0), Log: log, Tracer: noop.NewTracerProvider(), BackendTLS: certs,
		Dialer: func(d time.Duration) *net.Dialer { return &net.Dialer{Timeout: d} },
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gw)
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 100}, Timeout: 15 * time.Second}
	t.Cleanup(func() { client.CloseIdleConnections(); srv.Close(); gw.Close() })
	return func(tenant, method string) (int, string) {
		var body io.Reader
		if method == "POST" {
			body = strings.NewReader("hello")
		}
		req, _ := http.NewRequest(method, srv.URL+"/echo", body)
		req.Host = tenant + ".test"
		res, err := client.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
}

func loadCerts(t *testing.T, path string, log *slog.Logger) *proxy.CertStore {
	t.Helper()
	certs, err := proxy.LoadBackendTLS(path, log)
	if err != nil {
		t.Fatal(err)
	}
	return certs
}

func TestS07_BackendAcceptsOnlyTheGateway(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	var served atomic.Int32
	h := newHandler()
	dir, backend := startTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { served.Add(1); h.ServeHTTP(w, r) }), true)
	call := startGateway(t, loadCerts(t, listFile(t, "acme", backend, dir), log), backend, log, "acme")
	if status, body := call("acme", "GET"); status != 200 || !strings.Contains(body, `"X-Forwarded-Host":["acme.test"]`) {
		t.Fatalf("through the gateway: %d %s", status, body)
	}
	served.Store(0)

	// Directly, with made-up gateway headers.
	other := t.TempDir()
	if err := ensureCerts(other, false); err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(filepath.Join(dir, caFile))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	pair := func(dir, cert, key string) []tls.Certificate {
		p, err := tls.LoadX509KeyPair(filepath.Join(dir, cert), filepath.Join(dir, key))
		if err != nil {
			t.Fatal(err)
		}
		return []tls.Certificate{p}
	}
	for name, certs := range map[string][]tls.Certificate{
		"no certificate":           nil,
		"another authority":        pair(other, clientFile, clientKeyFile),
		"the server's certificate": pair(dir, serverFile, serverKeyFile),
	} {
		cfg := &tls.Config{RootCAs: roots, GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if certs == nil {
				return &tls.Certificate{}, nil
			}
			return &certs[0], nil // even if the server says it will not accept it
		}}
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}
		req, _ := http.NewRequest("GET", backend+"/echo", nil)
		req.Header.Set("X-Gateway-Client", "partner-1")
		if res, err := client.Do(req); err == nil {
			res.Body.Close()
			t.Errorf("%s: status %d", name, res.StatusCode)
		} else if !strings.Contains(err.Error(), "remote error: tls") {
			t.Errorf("%s: failed for another reason: %v", name, err)
		}
	}
	if n := served.Load(); n != 0 {
		t.Errorf("the backend served %d direct requests", n)
	}
}

func TestS07_CertificateBelongsToOneTenant(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	dir, backend := startTLS(t, newHandler(), true)
	certs := loadCerts(t, listFile(t, "acme", backend, dir), log)
	call := startGateway(t, certs, backend, log, "acme", "globex")
	for range 3 { // acme's open connections must not help either
		if status, body := call("acme", "GET"); status != 200 {
			t.Fatalf("acme: %d %s", status, body)
		}
		if status, body := call("globex", "GET"); status != 502 {
			t.Fatalf("globex reached acme's backend: %d %s", status, body)
		}
	}
	u, _ := url.Parse(strings.Replace(backend, "127.0.0.1", "127.0.0.2", 1))
	if _, ok := certs.For("acme", u); ok {
		t.Error("the certificate applies to another backend of the tenant")
	}
}

func TestS07_UnusableCertificateFailsClosed(t *testing.T) {
	t.Parallel()
	logs := &lockedBuffer{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	var served atomic.Int32
	dir, backend := startTLS(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served.Add(1) }), true)
	mine := t.TempDir() // the gateway's copy, still empty
	certs := loadCerts(t, listFile(t, "acme", backend, mine), log)
	go certs.Watch(t.Context())
	call := startGateway(t, certs, backend, log, "acme")
	if status, body := call("acme", "GET"); status != 503 || !strings.Contains(body, "backend_unavailable") {
		t.Fatalf("without certificate files: %d %s", status, body)
	}
	copyFile := func(name string) {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(mine, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{caFile, clientFile, clientKeyFile} {
		copyFile(f)
	}
	eventually(t, "files appear", func() bool { status, _ := call("acme", "GET"); return status == 200 })

	// A key that does not fit: logged, and the last good certificate stays.
	if err := os.WriteFile(filepath.Join(mine, clientKeyFile), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a log line", func() bool { return strings.Contains(logs.String(), "keeping_last_good=true") })
	if status, body := call("acme", "GET"); status != 200 {
		t.Fatalf("after a broken update: %d %s", status, body)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("waited too long for: %s", what)
}

func TestS07_RotationLosesNoRequest(t *testing.T) {
	t.Parallel()
	for name, h2 := range map[string]bool{"HTTP/2": true, "HTTP/1.1": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			log := slog.New(slog.DiscardHandler)
			var mu sync.Mutex
			seen := map[string]int{} // requests by the serial of the client certificate
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if (r.ProtoMajor == 2) != h2 {
					t.Errorf("protocol %s", r.Proto)
				}
				mu.Lock()
				seen[r.TLS.PeerCertificates[0].SerialNumber.String()]++
				mu.Unlock()
				time.Sleep(time.Millisecond) // requests overlap the change
				_, _ = io.Copy(w, r.Body)
			})
			dir, backend := startTLS(t, h, h2)
			certs := loadCerts(t, listFile(t, "acme", backend, dir), log)
			go certs.Watch(t.Context())
			call := startGateway(t, certs, backend, log, "acme")

			stop := make(chan struct{})
			var wg sync.WaitGroup
			var total atomic.Int32
			for i := range 8 {
				method := []string{"GET", "POST"}[i%2] // a POST is never retried, so it cannot hide a failure
				wg.Go(func() {
					for {
						select {
						case <-stop:
							return
						default:
						}
						if status, body := call("acme", method); status != 200 {
							t.Errorf("%s: %d %s", method, status, body)
							return
						}
						total.Add(1)
					}
				})
			}
			for range 2 {
				before := serverSerial(t, dir, backend)
				if err := ensureCerts(dir, true); err != nil {
					t.Fatal(err)
				}
				c, err := readCert(dir, clientFile)
				if err != nil {
					t.Fatal(err)
				}
				current := c.SerialNumber.String()
				eventually(t, "the new client certificate", func() bool { mu.Lock(); defer mu.Unlock(); return seen[current] > 0 })
				if serverSerial(t, dir, backend) == before {
					t.Error("new connections still get the old server certificate")
				}
				time.Sleep(200 * time.Millisecond) // requests that had started on old connections
				mu.Lock()
				clear(seen)
				mu.Unlock()
				time.Sleep(200 * time.Millisecond)
				mu.Lock()
				if len(seen) != 1 || seen[current] == 0 {
					t.Errorf("after the change, requests used certificates %v, want only %s", seen, current)
				}
				mu.Unlock()
			}
			close(stop)
			wg.Wait()
			t.Logf("%d requests during two rotations", total.Load())
		})
	}
}

// serverSerial makes a new connection and returns the certificate it was shown.
func serverSerial(t *testing.T, dir, backend string) string {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, clientFile), filepath.Join(dir, clientKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.Dial("tcp", strings.TrimPrefix(backend, "https://"), &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{pair}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.ConnectionState().PeerCertificates[0].SerialNumber.String()
}

func TestS07_ThrowawayCertificates(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "new")
	if err := ensureCerts(dir, false); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 6 {
		t.Fatalf("%d files, %v", len(files), err)
	}
	for _, f := range files {
		if info, err := f.Info(); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, %v", f.Name(), info.Mode(), err)
		}
	}
	serial := func(name string) string {
		c, err := readCert(dir, name)
		if err != nil {
			t.Fatal(err)
		}
		return c.SerialNumber.String()
	}
	ca, server := serial(caFile), serial(serverFile)
	if err := ensureCerts(dir, false); err != nil || serial(serverFile) != server {
		t.Errorf("a second start replaced the certificates: %v", err)
	}
	if err := ensureCerts(dir, true); err != nil || serial(serverFile) == server || serial(caFile) != ca {
		t.Errorf("re-issue must replace the certificates and keep the authority: %v", err)
	}

	// Files from someone else are never touched.
	if err := os.Remove(filepath.Join(dir, caKeyFile)); err != nil {
		t.Fatal(err)
	}
	server = serial(serverFile)
	if err := ensureCerts(dir, false); err != nil || serial(serverFile) != server {
		t.Errorf("changed files it did not make: %v", err)
	}
	if err := ensureCerts(dir, true); err == nil {
		t.Error("re-issued certificates without the authority's key")
	}
}
