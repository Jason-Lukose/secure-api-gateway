package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"sync/atomic"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

const certPoll = 3 * time.Second // a few small files, so reading them costs nothing

// BackendTLS says which client certificate a tenant's backend needs (S-07). It is
// asked before every request to an https backend.
type BackendTLS interface {
	// For reports false when the backend is not listed. A listed backend whose
	// files cannot be used gives nil and true. The pointer changes only when the
	// certificate does, and callers must not modify what it points to.
	For(tenant string, backend *url.URL) (*tls.Config, bool)
}

// CertStore holds the certificates named in a BACKEND_TLS_FILE.
type CertStore struct {
	path    string
	log     *slog.Logger
	current atomic.Pointer[map[target]*backendCert]
	problem string // last one logged about the list itself; used only by reload
}

// backendCert is one entry of the file. It never changes.
type backendCert struct {
	sum     [sha256.Size]byte // of the files last looked at
	tls     *tls.Config       // nil until the files can be used
	problem string            // why the files last looked at cannot be used
}

// LoadBackendTLS reads the list at path and the files it names. A broken list is
// an error. Unusable certificate files are not: that backend answers 503 until
// they are corrected, and the others work.
func LoadBackendTLS(path string, log *slog.Logger) (*CertStore, error) {
	s := &CertStore{path: path, log: log}
	s.current.Store(&map[target]*backendCert{})
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// For implements BackendTLS. An entry of another tenant never applies (T-77).
func (s *CertStore) For(tenant string, backend *url.URL) (*tls.Config, bool) {
	c, ok := (*s.current.Load())[target{tenant: tenant, backend: backendKey(backend)}]
	if !ok {
		return nil, false
	}
	return c.tls, true
}

// Watch re-reads the files until ctx ends. Only one Watch may run.
func (s *CertStore) Watch(ctx context.Context) {
	ticker := time.NewTicker(certPoll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.reload()
		}
	}
}

func (s *CertStore) reload() {
	problem := ""
	if err := s.load(); err != nil {
		problem = err.Error()
	}
	if problem != "" && problem != s.problem {
		s.log.Error("cannot re-read the backend certificate list; keeping the last good one", "error", problem)
	}
	s.problem = problem
}

func (s *CertStore) load() error {
	data, err := os.ReadFile(s.path) //nolint:gosec // the operator chooses the file
	if err != nil {
		return err
	}
	entries, err := config.ParseBackendTLS(data)
	if err != nil {
		return err
	}
	old, next := *s.current.Load(), make(map[target]*backendCert, len(entries))
	for _, e := range entries {
		at := target{tenant: e.Tenant, backend: backendKey(e.Backend)}
		if next[at] != nil {
			return fmt.Errorf("tenant %q lists %s twice", at.tenant, at.backend)
		}
		next[at] = s.refresh(e, old[at])
	}
	s.current.Store(&next)
	return nil
}

// refresh returns old when nothing changed. When the files cannot be used, it
// keeps the last certificate that could, so a rotation may write them in any order.
func (s *CertStore) refresh(e config.BackendTLS, old *backendCert) *backendCert {
	next := &backendCert{}
	ca, cert, key, err := readCertFiles(e)
	if err == nil {
		next.sum = sumOf(e.ServerName, ca, cert, key)
		if old != nil && old.sum == next.sum && old.problem == "" {
			return old
		}
		next.tls, err = clientConfig(e.ServerName, ca, cert, key)
	}
	log := s.log.With("tenant", e.Tenant, "backend", backendKey(e.Backend))
	if err != nil {
		next.problem = err.Error()
		if old != nil {
			next.tls = old.tls
		}
		if old == nil || old.problem != next.problem {
			log.Error("backend certificate files cannot be used", "error", next.problem, "keeping_last_good", next.tls != nil)
		}
		return next
	}
	log.Info("backend certificate loaded", "expires", next.tls.Certificates[0].Leaf.NotAfter)
	return next
}

func readCertFiles(e config.BackendTLS) (ca, cert, key []byte, err error) {
	if ca, err = os.ReadFile(e.CAFile); err != nil {
		return nil, nil, nil, err
	}
	if cert, err = os.ReadFile(e.CertFile); err != nil {
		return nil, nil, nil, err
	}
	key, err = os.ReadFile(e.KeyFile)
	return ca, cert, key, err
}

func sumOf(name string, files ...[]byte) [sha256.Size]byte {
	all := []byte(name)
	for _, f := range files {
		one := sha256.Sum256(f)
		all = append(all, one[:]...)
	}
	return sha256.Sum256(all)
}

func clientConfig(serverName string, ca, cert, key []byte) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("no certificate in ca_file")
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	if time.Now().After(pair.Leaf.NotAfter) {
		return nil, fmt.Errorf("the client certificate expired at %s", pair.Leaf.NotAfter)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: pool, Certificates: []tls.Certificate{pair}, ServerName: serverName,
	}, nil
}
