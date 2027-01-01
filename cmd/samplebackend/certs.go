package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Files in BACKEND_TLS_DIR. The gateway uses ca.pem, client.pem, and client-key.pem.
// ca-key.pem exists only when this program made the authority itself.
const (
	caFile, caKeyFile         = "ca.pem", "ca-key.pem"
	serverFile, serverKeyFile = "server.pem", "server-key.pem"
	clientFile, clientKeyFile = "client.pem", "client-key.pem"

	caLife    = 30 * 24 * time.Hour
	certLife  = 7 * 24 * time.Hour
	renewLeft = 24 * time.Hour // renew at start when less than this is left
)

// mutualTLS demands a client certificate from the authority in dir. It reads the
// files again for every new connection, so they can be replaced at any time.
func mutualTLS(dir string, log *slog.Logger) (*tls.Config, error) {
	last, err := readServerTLS(dir)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			defer mu.Unlock()
			if cfg, err := readServerTLS(dir); err == nil {
				last = cfg
			} else { // perhaps halfway through a rotation
				log.Warn("cannot use the new certificate files; keeping the last good ones", "error", err)
			}
			return last, nil
		},
	}, nil
}

func readServerTLS(dir string) (*tls.Config, error) {
	ca, err := os.ReadFile(filepath.Join(dir, caFile)) //nolint:gosec // the operator chooses the directory
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("no certificate in " + caFile)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, serverFile), filepath.Join(dir, serverKeyFile))
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, NextProtos: []string{"h2", "http/1.1"},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		// A resumed session would skip the check against a changed authority.
		SessionTicketsDisabled: true,
	}, nil
}

// ensureCerts makes a throwaway authority and certificates for the local demo in
// an empty dir, and renews them when they are about to end. It never touches
// files that someone else put there. With reissue, it replaces both certificates.
func ensureCerts(dir string, reissue bool) error {
	ca, err := readCert(dir, caFile)
	missing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing {
		return err
	}
	_, keyErr := os.Stat(filepath.Join(dir, caKeyFile)) //nolint:gosec // the operator chooses the directory
	if !missing && keyErr != nil {
		if reissue {
			return fmt.Errorf("cannot re-issue: %s was not made by this program", caFile)
		}
		return nil
	}
	if missing || time.Until(ca.NotAfter) < renewLeft {
		if err := os.MkdirAll(dir, 0o700); err != nil { //nolint:gosec // the same
			return err
		}
		if err := issue(dir, caFile, caKeyFile, nil, nil); err != nil {
			return err
		}
		reissue = true
	}
	if !reissue {
		server, err1 := readCert(dir, serverFile)
		client, err2 := readCert(dir, clientFile)
		if err1 == nil && err2 == nil && time.Until(server.NotAfter) > renewLeft && time.Until(client.NotAfter) > renewLeft {
			return nil
		}
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, caFile), filepath.Join(dir, caKeyFile))
	if err != nil {
		return err
	}
	return errors.Join(
		issue(dir, serverFile, serverKeyFile, &pair, &x509.Certificate{
			Subject:     pkix.Name{CommonName: "sample-backend"},
			DNSNames:    []string{"localhost"},
			IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}),
		issue(dir, clientFile, clientKeyFile, &pair, &x509.Certificate{
			Subject:     pkix.Name{CommonName: "gateway"},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}),
	)
}

func readCert(dir, name string) (*x509.Certificate, error) {
	data, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // the operator chooses the directory
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no certificate in " + name)
	}
	return x509.ParseCertificate(block.Bytes)
}

// issue writes a new certificate and key. A nil signer makes an authority.
func issue(dir, certName, keyName string, signer *tls.Certificate, tmpl *x509.Certificate) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	life := certLife
	var parent *x509.Certificate
	var parentKey any = key
	if signer == nil {
		life = caLife
		tmpl = &x509.Certificate{
			Subject: pkix.Name{CommonName: "local throwaway authority"},
			IsCA:    true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
		}
		parent = tmpl
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		parent, parentKey = signer.Leaf, signer.PrivateKey
	}
	if tmpl.SerialNumber, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120)); err != nil {
		return err
	}
	tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Minute), time.Now().Add(life)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := replaceFile(filepath.Join(dir, keyName), "PRIVATE KEY", keyDER); err != nil {
		return err
	}
	return replaceFile(filepath.Join(dir, certName), "CERTIFICATE", der)
}

// replaceFile never leaves a half-written file for a reader to find.
func replaceFile(path, kind string, der []byte) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil { //nolint:gosec // the operator chooses the directory
		return err
	}
	return os.Rename(tmp, path) //nolint:gosec // the same
}
