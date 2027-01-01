package netguard

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// loopbackClient may reach local test servers, so the other protections can be
// tested on their own.
func loopbackClient(timeout time.Duration, maxBody int64) *http.Client {
	return New([]Allowed{{Prefix: netip.MustParsePrefix("127.0.0.1/32")}}).HTTPClient(timeout, maxBody, nil)
}

func fetch(t *testing.T, c *http.Client, url string) (*http.Response, []byte, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return resp, body, err
}

func TestS20_KeyServerCannotReachPrivateAddressesByRedirect(t *testing.T) {
	internal := newInternalServer(t, nil)
	for _, target := range []string{internal.URL, "http://169.254.169.254/", "http://[::1]/"} {
		for _, status := range []int{301, 302, 303, 307, 308} {
			keys := newInternalServer(t, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target, status)
			})
			err := get(t, loopbackClient(2*time.Second, 1<<10), keys.URL)
			if !errors.Is(err, errRedirect) {
				t.Errorf("%d to %s: got %v, want a refused redirect", status, target, err)
			}
		}
	}
	if n := internal.conns.Load(); n != 0 {
		t.Errorf("redirect target accepted %d connections", n)
	}
}

func TestS20_ResponseBodyIsCapped(t *testing.T) {
	for _, tc := range []struct {
		name    string
		size    int
		chunked bool
		wantErr bool
	}{
		{"under", 99, false, false},
		{"exactly at the limit", 100, false, false},
		{"one over", 101, false, true},
		{"far over, chunked", 1 << 20, true, true},
	} {
		srv := newInternalServer(t, func(w http.ResponseWriter, _ *http.Request) {
			if tc.chunked {
				w.(http.Flusher).Flush()
			}
			_, _ = w.Write(bytes.Repeat([]byte("a"), tc.size))
		})
		_, body, err := fetch(t, loopbackClient(2*time.Second, 100), srv.URL)
		if tc.wantErr != errors.Is(err, errBodyTooLarge) || (!tc.wantErr && err != nil) {
			t.Errorf("%s: err = %v", tc.name, err)
		}
		if want := min(tc.size, 100); len(body) != want {
			t.Errorf("%s: read %d bytes, want %d", tc.name, len(body), want)
		}
	}
}

func TestS20_CappedBodyKeepsFailing(t *testing.T) {
	b := &cappedBody{ReadCloser: io.NopCloser(strings.NewReader("abcdef")), left: 3}
	_, _ = io.ReadAll(b)
	if _, err := b.Read(make([]byte, 8)); !errors.Is(err, errBodyTooLarge) {
		t.Errorf("read after the limit: %v", err)
	}
}

func TestS20_CompressedBodyIsNotExpanded(t *testing.T) {
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	_, _ = zw.Write(make([]byte, 1<<20))
	_ = zw.Close()
	var asked string
	srv := newInternalServer(t, func(w http.ResponseWriter, r *http.Request) {
		asked = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(packed.Bytes())
	})
	_, body, err := fetch(t, loopbackClient(2*time.Second, 64<<10), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if asked != "" {
		t.Errorf("asked for compression: %q", asked)
	}
	if !bytes.Equal(body, packed.Bytes()) {
		t.Errorf("got %d bytes, want the %d compressed bytes unchanged", len(body), packed.Len())
	}
}

func TestS20_ResponseHeadersAreCapped(t *testing.T) {
	srv := newInternalServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Big", strings.Repeat("a", 64<<10))
	})
	if _, _, err := fetch(t, loopbackClient(2*time.Second, 1<<10), srv.URL); err == nil {
		t.Error("64 KiB of response headers was accepted")
	}
}

func TestS20_SlowServerTimesOut(t *testing.T) {
	release := make(chan struct{})
	for name, h := range map[string]http.HandlerFunc{
		"no headers": func(http.ResponseWriter, *http.Request) { <-release },
		"stalled body": func(w http.ResponseWriter, _ *http.Request) {
			w.(http.Flusher).Flush()
			<-release
		},
	} {
		srv := newInternalServer(t, h)
		start := time.Now()
		_, _, err := fetch(t, loopbackClient(200*time.Millisecond, 1<<10), srv.URL)
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Errorf("%s: got %v, want a timeout", name, err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: took %s", name, d)
		}
	}
	// Runs before the servers' Close cleanups, which wait for the handlers.
	close(release)
}

func TestS20_ClientSettings(t *testing.T) {
	c := New(nil).HTTPClient(0, 1, nil)
	tr := c.Transport.(cappedTransport).next
	if tr.Proxy != nil {
		t.Error("a proxy would bypass the address check")
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 || tr.TLSClientConfig.InsecureSkipVerify {
		t.Error("TLS settings are weak")
	}
	if c.Timeout <= 0 || tr.TLSHandshakeTimeout <= 0 || tr.ResponseHeaderTimeout <= 0 {
		t.Error("a timeout is missing")
	}
}
