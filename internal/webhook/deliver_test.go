package webhook

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/netguard"
)

type received struct {
	method, proto string
	header        http.Header
	body          []byte
}

type receiver struct {
	*httptest.Server
	conns, open atomic.Int32
	mu          sync.Mutex
	got         []received
}

// newReceiver is a partner's endpoint on loopback. h may be nil.
func newReceiver(t *testing.T, useTLS bool, h http.HandlerFunc) *receiver {
	t.Helper()
	rc := &receiver{}
	rc.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rc.mu.Lock()
		rc.got = append(rc.got, received{r.Method, r.Proto, r.Header.Clone(), body})
		rc.mu.Unlock()
		if h != nil {
			h(w, r)
		}
	}))
	rc.Config.ErrorLog = log.New(io.Discard, "", 0)
	rc.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			rc.conns.Add(1)
			rc.open.Add(1)
		case http.StateClosed, http.StateHijacked:
			rc.open.Add(-1)
		}
	}
	if useTLS {
		rc.EnableHTTP2 = true
		rc.StartTLS()
	} else {
		rc.Start()
	}
	t.Cleanup(rc.Close)
	return rc
}

func (rc *receiver) requests() []received {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]received(nil), rc.got...)
}

func (rc *receiver) waitClosed(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); rc.open.Load() != 0; {
		if time.Now().After(deadline) {
			t.Fatalf("%d connections are still open", rc.open.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func trust(w *Worker, rc *receiver) {
	pool := x509.NewCertPool()
	pool.AddCert(rc.Certificate())
	w.rt.(*http.Transport).TLSClientConfig.RootCAs = pool
}

func TestS19_EveryActiveSecretSignsEachAttempt(t *testing.T) {
	newSecret, oldSecret := "whsec_"+testKey(5), vectorSecret
	rc := newReceiver(t, false, nil)
	w, _ := newTestWorker(t, &fakeQueue{})
	j := testJob(t, rc.URL+"/hooks?k=v", newSecret, oldSecret)

	start := time.Now().Unix()
	if r := deliver(t, w, j); r.Outcome != "" || r.StatusCode != 200 || r.Retry != 0 || r.Disable != "" {
		t.Fatalf("result %+v", r)
	}
	time.Sleep(1100 * time.Millisecond)
	deliver(t, w, j)

	got := rc.requests()
	if len(got) != 2 {
		t.Fatalf("%d requests", len(got))
	}
	for _, req := range got {
		id, ts := req.header.Get(HeaderID), req.header.Get(HeaderTimestamp)
		if unix, err := strconv.ParseInt(ts, 10, 64); err != nil || unix < start || unix > time.Now().Unix() {
			t.Errorf("timestamp %q", ts)
		}
		want := expectedSignature(newSecret, j.EventID, ts, j.Body) + " " + expectedSignature(oldSecret, j.EventID, ts, j.Body)
		if sig := req.header.Get(HeaderSignature); id != j.EventID || sig != want {
			t.Errorf("id %q, signature %q, want %q", id, sig, want)
		}
		if req.method != http.MethodPost || string(req.body) != string(j.Body) ||
			req.header.Get("Content-Type") != "application/json" ||
			req.header.Get("User-Agent") != "secure-api-gateway-webhooks/1" {
			t.Errorf("request: %s %v %q", req.method, req.header, req.body)
		}
	}
	if got[0].header.Get(HeaderTimestamp) == got[1].header.Get(HeaderTimestamp) {
		t.Error("the second attempt reused the timestamp")
	}
}

func TestAnswersBecomeOutcomes(t *testing.T) {
	status := 0
	location := ""
	rc := newReceiver(t, false, func(w http.ResponseWriter, _ *http.Request) {
		if location != "" {
			w.Header().Set("Location", location)
		}
		w.WriteHeader(status)
	})
	w, _ := newTestWorker(t, &fakeQueue{})
	for _, tc := range []struct {
		status   int
		location string
		want     Outcome
		retry    bool
		disable  DisabledReason
	}{
		{200, "", "", false, ""},
		{202, "", "", false, ""},
		{204, "", "", false, ""},
		{299, "", "", false, ""},
		{300, "", OutcomeRedirect, true, ""},
		{301, "", OutcomeRedirect, true, ""},
		{302, "://not a url", OutcomeRedirect, true, ""},
		{307, "/again", OutcomeRedirect, true, ""},
		{399, "", OutcomeRedirect, true, ""},
		{400, "", OutcomeStatus, true, ""},
		{404, "", OutcomeStatus, true, ""},
		{410, "", OutcomeStatus, false, DisabledGone},
		{429, "", OutcomeStatus, true, ""},
		{500, "", OutcomeStatus, true, ""},
		{503, "", OutcomeStatus, true, ""},
	} {
		status, location = tc.status, tc.location
		r := deliver(t, w, testJob(t, rc.URL))
		if r.Outcome != tc.want || r.StatusCode != tc.status || (r.Retry > 0) != tc.retry || r.Disable != tc.disable {
			t.Errorf("%d: %+v", tc.status, r)
		}
	}
}

func TestS20_WebhookRedirectIsNotFollowed(t *testing.T) {
	target := newReceiver(t, false, nil)
	for _, status := range []int{301, 302, 303, 307, 308} {
		rc := newReceiver(t, false, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, status)
		})
		w, _ := newTestWorker(t, &fakeQueue{})
		if r := deliver(t, w, testJob(t, rc.URL)); r.Outcome != OutcomeRedirect || r.StatusCode != status {
			t.Errorf("%d: %+v", status, r)
		}
		if n := len(rc.requests()); n != 1 {
			t.Errorf("%d: %d requests", status, n)
		}
	}
	if n := target.conns.Load(); n != 0 {
		t.Errorf("the redirect target got %d connections", n)
	}
}

func TestS20_WebhookCannotReachPrivateAddresses(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	defer func() { _ = ln.Close() }()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	w, logs := newTestWorker(t, &fakeQueue{})
	// The real guard with nothing allowed, as in production.
	guarded := NewWorker(w.q, w.sealer, netguard.New(nil).Dialer, w.log)
	guarded.AllowHTTP = true
	for _, url := range []string{
		"http://127.0.0.1:" + port, "https://127.0.0.1:" + port, "http://localhost:" + port,
		"http://[::ffff:127.0.0.1]:" + port, "http://[::1]:" + port, "http://0.0.0.0:" + port,
		"http://169.254.169.254/latest/meta-data", "http://10.0.0.1/",
	} {
		r := deliver(t, guarded, testJob(t, url))
		want := OutcomeBlocked
		if strings.Contains(url, "localhost") {
			// A blocked name must look like one that does not exist, or the attempt
			// log would show partners which names our network knows (T-53).
			want = OutcomeConnection
		}
		if r.Outcome != want || r.StatusCode != 0 || r.Retry == 0 {
			t.Errorf("%s: %+v", url, r)
		}
	}
	if !strings.Contains(logs.String(), "the name leads to a blocked address") {
		t.Error("our own log should hold the reason")
	}
	// A proxy would connect for us, out of the guard's sight.
	if guarded.rt.(*http.Transport).Proxy != nil {
		t.Error("the transport uses a proxy")
	}
	time.Sleep(50 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Errorf("%d connections reached the private listener; logs:\n%s", n, logs)
	}
}

func TestPlainHTTPNeedsLocalUse(t *testing.T) {
	rc := newReceiver(t, false, nil)
	w, _ := newTestWorker(t, &fakeQueue{})
	w.AllowHTTP = false
	if r := deliver(t, w, testJob(t, rc.URL)); r.Outcome != OutcomeBlocked || r.Retry == 0 {
		t.Errorf("result %+v", r)
	}
	if rc.conns.Load() != 0 {
		t.Error("the event was sent over http")
	}
}

func TestS18_AttemptLogHoldsNoReceiverText(t *testing.T) {
	const marker = "receiver-marker"
	raw := func(response string) string {
		return newReceiver(t, false, func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			_, _ = io.WriteString(conn, response)
			_ = conn.Close()
		}).URL
	}
	urls := []string{
		raw("HTTP/1.1 500 " + marker + "\r\nX-Note: " + marker + "\r\nContent-Length: 15\r\n\r\n" + marker),
		raw("HTTP/1.1 " + marker + "\r\n\r\n"),
		raw(marker + "\r\n\r\n"),
		raw("HTTP/1.1 302 Found\r\nLocation: http://" + marker + "/\r\nContent-Length: 0\r\n\r\n"),
		"http://127.0.0.1:1",
	}
	q := &fakeQueue{}
	w, logs := newTestWorker(t, q)
	for _, url := range urls {
		j := testJob(t, url+"/hook?token=query-marker")
		r := deliver(t, w, j)
		switch r.Outcome {
		case OutcomeStatus, OutcomeRedirect, OutcomeConnection:
		default:
			t.Errorf("outcome %q", r.Outcome)
		}
	}
	for _, secret := range []string{marker, "query-marker", "body-marker", vectorSecret[6:], "127.0.0.1", "v1,"} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("the log holds %q:\n%s", secret, logs)
		}
	}
	for _, want := range []string{`"tenant":"acme"`, `"delivery":"dlv_`, `"endpoint":"ep_1"`, `"attempt":3`, `"outcome":"bad_status"`, `"status":500`, `"duration":`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the log misses %s:\n%s", want, logs)
		}
	}
}

type spyBody struct{ reads atomic.Int32 }

func (b *spyBody) Read([]byte) (int, error) { b.reads.Add(1); return 0, io.EOF }
func (*spyBody) Close() error               { return nil }

func TestS18_ResponseBodyIsNotRead(t *testing.T) {
	body := &spyBody{}
	w, _ := newTestWorker(t, &fakeQueue{})
	var closeAsked bool
	w.rt = roundTrip(func(r *http.Request) (*http.Response, error) {
		closeAsked = r.Close
		return &http.Response{StatusCode: 200, Body: body}, nil
	})
	deliver(t, w, testJob(t, "http://partner.test"))
	// Without Close the transport reads up to 256 KiB when the body is closed.
	if body.reads.Load() != 0 || !closeAsked {
		t.Errorf("reads = %d, close = %v", body.reads.Load(), closeAsked)
	}

	// An endless body ends with the connection, over both protocols.
	for _, useTLS := range []bool{false, true} {
		stopped := make(chan struct{})
		rc := newReceiver(t, useTLS, func(rw http.ResponseWriter, r *http.Request) {
			defer close(stopped)
			chunk := make([]byte, 32<<10)
			for r.Context().Err() == nil {
				if _, err := rw.Write(chunk); err != nil {
					return
				}
				rw.(http.Flusher).Flush()
			}
		})
		real, _ := newTestWorker(t, &fakeQueue{})
		if useTLS {
			trust(real, rc)
		}
		if r := deliver(t, real, testJob(t, rc.URL)); r.Outcome != "" || r.Duration > 3*time.Second {
			t.Errorf("tls %v: %+v", useTLS, r)
		}
		select {
		case <-stopped:
		case <-time.After(3 * time.Second):
			t.Fatalf("tls %v: the receiver is still being read", useTLS)
		}
		rc.waitClosed(t)
	}
}

// Every attempt must connect afresh, so that the address is checked afresh.
func TestEachAttemptUsesItsOwnConnection(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		release := make(chan struct{})
		var arrived atomic.Int32
		rc := newReceiver(t, useTLS, func(http.ResponseWriter, *http.Request) {
			if arrived.Add(1) > 3 {
				<-release
			}
		})
		w, _ := newTestWorker(t, &fakeQueue{running: map[string]int{}})
		if useTLS {
			trust(w, rc)
		}
		for range 3 {
			if r := deliver(t, w, testJob(t, rc.URL)); r.Outcome != "" {
				t.Fatalf("tls %v: %+v", useTLS, r)
			}
		}
		rc.waitClosed(t)
		// At the same time too: HTTP/2 must not put them on one connection.
		var wg sync.WaitGroup
		for range 4 {
			j := testJob(t, rc.URL)
			wg.Go(func() { w.handle(t.Context(), j) })
		}
		for deadline := time.Now().Add(3 * time.Second); arrived.Load() < 7 && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		close(release)
		wg.Wait()
		// HTTP/2 may dial a spare one, but never carries two attempts on one.
		if n := rc.conns.Load(); n < 7 {
			t.Errorf("tls %v: only %d connections for 7 attempts", useTLS, n)
		}
		rc.waitClosed(t)
		if proto := rc.requests()[0].proto; useTLS && proto != "HTTP/2.0" {
			t.Errorf("protocol %s", proto)
		}
	}
}

func TestSlowHeadersTimeOut(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		rc := newReceiver(t, useTLS, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
		w, _ := newTestWorker(t, &fakeQueue{})
		if useTLS {
			trust(w, rc)
		}
		w.timeout = 200 * time.Millisecond
		r := deliver(t, w, testJob(t, rc.URL))
		if r.Outcome != OutcomeTimeout || r.StatusCode != 0 || r.Retry == 0 || r.Duration > 3*time.Second {
			t.Errorf("tls %v: %+v", useTLS, r)
		}
		rc.waitClosed(t)
	}
}

// A header that trickles in does not buy more time.
func TestTrickledHeadersTimeOut(t *testing.T) {
	rc := newReceiver(t, false, func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		out := bufio.NewWriter(buf)
		_, _ = out.WriteString("HTTP/1.1 200 OK\r\nX-Slow: ")
		for range 100 {
			_, _ = out.WriteString("a")
			if out.Flush() != nil || buf.Flush() != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	w, _ := newTestWorker(t, &fakeQueue{})
	w.timeout = 200 * time.Millisecond
	if r := deliver(t, w, testJob(t, rc.URL)); r.Outcome != OutcomeTimeout || r.Duration > time.Second {
		t.Errorf("%+v", r)
	}
}

func TestTLSProblemsAreConnectionFailures(t *testing.T) {
	rc := newReceiver(t, true, nil)
	w, _ := newTestWorker(t, &fakeQueue{})
	// The certificate is not trusted.
	if r := deliver(t, w, testJob(t, rc.URL)); r.Outcome != OutcomeConnection || r.Retry == 0 {
		t.Errorf("untrusted: %+v", r)
	}
	// The server speaks an old protocol.
	old := httptest.NewUnstartedServer(http.NotFoundHandler())
	old.TLS = &tls.Config{MaxVersion: tls.VersionTLS11, MinVersion: tls.VersionTLS10} //nolint:gosec // on purpose
	old.Config.ErrorLog = log.New(io.Discard, "", 0)
	old.StartTLS()
	defer old.Close()
	trust(w, &receiver{Server: old})
	if r := deliver(t, w, testJob(t, old.URL)); r.Outcome != OutcomeConnection {
		t.Errorf("TLS 1.1: %+v", r)
	}
	if len(rc.requests()) != 0 {
		t.Error("the event was sent over an untrusted connection")
	}
}

func TestSilentTLSHandshakeTimesOut(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	w, _ := newTestWorker(t, &fakeQueue{})
	w.timeout = 200 * time.Millisecond
	if r := deliver(t, w, testJob(t, "https://"+ln.Addr().String())); r.Outcome != OutcomeTimeout || r.Duration > 3*time.Second {
		t.Errorf("%+v", r)
	}
}

func TestHugeResponseHeadersAreRefused(t *testing.T) {
	rc := newReceiver(t, false, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Big", strings.Repeat("a", 64<<10))
	})
	w, _ := newTestWorker(t, &fakeQueue{})
	if r := deliver(t, w, testJob(t, rc.URL)); r.Outcome != OutcomeConnection {
		t.Errorf("%+v", r)
	}
}

func TestUnreadableSecretIsOurFaultAndRetried(t *testing.T) {
	rc := newReceiver(t, false, nil)
	for name, spoil := range map[string]func(*Job){
		"no secret":       func(j *Job) { j.Sealed = nil },
		"damaged":         func(j *Job) { j.Sealed[0].Sealed[5] ^= 1 },
		"second damaged":  func(j *Job) { j.Sealed[1].Sealed[5] ^= 1 },
		"another row's":   func(j *Job) { j.EndpointID = "ep_2" },
		"not a whsec one": func(j *Job) { *j = testJob(t, rc.URL, "plain-marker") },
	} {
		w, logs := newTestWorker(t, &fakeQueue{})
		j := testJob(t, rc.URL, vectorSecret, vectorSecret)
		spoil(&j)
		if r := deliver(t, w, j); r.Outcome != OutcomeInternal || r.Retry == 0 || r.Disable != "" {
			t.Errorf("%s: %+v", name, r)
		}
		out := logs.String()
		if strings.Count(out, "\n") != 1 || !strings.Contains(out, `"level":"ERROR"`) || !strings.Contains(out, `"reason":`) {
			t.Errorf("%s: want one error line with a reason:\n%s", name, out)
		}
		if strings.Contains(out, vectorSecret[6:]) || strings.Contains(out, "plain-marker") {
			t.Errorf("%s: the log holds a secret:\n%s", name, out)
		}
	}
	if rc.conns.Load() != 0 {
		t.Error("an event was sent without all its signatures")
	}
}
