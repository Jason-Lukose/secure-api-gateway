package netguard

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"time"
)

const (
	defaultTimeout = 10 * time.Second // used when the caller passes no timeout
	stageTimeout   = 5 * time.Second  // connect, TLS handshake, response headers
	maxHeaderBytes = 16 << 10
)

var (
	errRedirect     = errors.New("netguard: redirects are not followed")
	errBodyTooLarge = errors.New("netguard: response body is too large")
)

// HTTPClient returns a client for tenant-supplied URLs. It connects only to
// permitted addresses, follows no redirects, and ignores proxy settings.
// timeout covers the whole exchange, including reading the body. Reading more
// than maxBody bytes of a response is an error. roots says which certificate
// authorities to trust; nil means the system's.
func (g *Guard) HTTPClient(timeout time.Duration, maxBody int64, roots *x509.CertPool) *http.Client {
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	stage := min(timeout, stageTimeout)
	transport := &http.Transport{
		// A proxy would do its own DNS lookup and connect, skipping our check.
		Proxy:                  nil,
		DialContext:            g.Dialer(stage).DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:    stage,
		ResponseHeaderTimeout:  stage,
		IdleConnTimeout:        30 * time.Second,
		MaxResponseHeaderBytes: maxHeaderBytes,
		// Never decompress, so a small compressed body cannot expand past maxBody.
		DisableCompression: true,
	}
	return &http.Client{
		Transport:     cappedTransport{next: transport, maxBody: max(maxBody, 0)},
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
	}
}

// cappedTransport limits how much of each response body can be read.
type cappedTransport struct {
	next    *http.Transport
	maxBody int64
}

func (t cappedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	resp.Body = &cappedBody{ReadCloser: resp.Body, left: t.maxBody}
	return resp, nil
}

// CloseIdleConnections lets http.Client.CloseIdleConnections reach the transport.
func (t cappedTransport) CloseIdleConnections() { t.next.CloseIdleConnections() }

// cappedBody fails, rather than ending early, when the body is over the limit.
type cappedBody struct {
	io.ReadCloser
	left int64 // bytes still allowed; -1 once the limit has been passed
}

func (b *cappedBody) Read(p []byte) (int, error) {
	if b.left < 0 {
		return 0, errBodyTooLarge
	}
	n, err := b.ReadCloser.Read(p)
	if int64(n) > b.left {
		n, b.left = int(b.left), -1
		return n, errBodyTooLarge
	}
	b.left -= int64(n)
	return n, err
}
