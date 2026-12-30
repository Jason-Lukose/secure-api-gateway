package server

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
)

const (
	short = 300 * time.Millisecond // the timeout under test
	long  = 10 * time.Second       // a timeout that must not fire
)

func limits() config.Limits {
	return config.Limits{
		ReadHeaderTimeout: long,
		IdleTimeout:       long,
		BodyIdleTimeout:   long,
		MaxHeaderBytes:    16384,
		MaxHeaderCount:    100,
	}
}

// start serves h on a real TCP port and returns its address.
func start(t *testing.T, l config.Limits, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serve(t, New(ln.Addr().String(), l, h), ln)
	return ln.Addr().String()
}

// serve runs srv on ln until the test ends.
func serve(t *testing.T, srv *http.Server, ln net.Listener) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve: %v", err)
		}
	})
}

type client struct {
	t *testing.T
	net.Conn
	r *bufio.Reader
}

func dial(t *testing.T, addr string) *client {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(long / 2)); err != nil {
		t.Fatal(err)
	}
	return &client{t: t, Conn: c, r: bufio.NewReader(c)}
}

func (c *client) send(s string) {
	c.t.Helper()
	if _, err := io.WriteString(c, s); err != nil {
		c.t.Fatal(err)
	}
}

type reply struct {
	status int
	close  bool
	body   string
}

func (c *client) response() reply {
	c.t.Helper()
	res, err := http.ReadResponse(c.r, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	return reply{res.StatusCode, res.Close, string(b)}
}

// closed fails unless the server closes the connection. The client's own
// deadline is much longer than any timeout under test.
func (c *client) closed() {
	c.t.Helper()
	_, err := c.r.ReadByte()
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		c.t.Fatalf("connection still open: %v", err)
	}
}

func post(body string) string {
	return fmt.Sprintf("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

func chunk(s string) string { return fmt.Sprintf("%x\r\n%s\r\n", len(s), s) }

const chunkedHead = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"

// echo returns the body, and reports the read error on errs.
func echo(errs chan<- error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if errs != nil {
			errs <- err
		}
		if err != nil {
			apierr.Write(w, http.StatusBadRequest, apierr.CodeInternal, "read failed")
			return
		}
		_, _ = w.Write(b)
	})
}

func ok() http.Handler {
	return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
}

func TestS02_NewSetsLimits(t *testing.T) {
	t.Parallel()
	l := limits()
	s := New("127.0.0.1:1", l, ok())
	if s.ReadHeaderTimeout != l.ReadHeaderTimeout || s.IdleTimeout != l.IdleTimeout ||
		s.MaxHeaderBytes != l.MaxHeaderBytes || s.MaxHeaderValueCount != l.MaxHeaderCount {
		t.Fatalf("limits not applied: %+v", s)
	}
	if s.ReadTimeout != 0 || s.WriteTimeout != 0 {
		t.Fatal("ReadTimeout and WriteTimeout must stay unset")
	}
}

func TestS02_SlowHeadersDisconnected(t *testing.T) {
	t.Parallel()
	l := limits()
	l.ReadHeaderTimeout = short
	c := dial(t, start(t, l, ok()))
	c.send("GET / HTTP/1.1\r\nHost: x\r\n")
	c.closed()
}

func TestS02_IdleConnectionClosed(t *testing.T) {
	t.Parallel()
	l := limits()
	l.IdleTimeout = short
	c := dial(t, start(t, l, ok()))
	c.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	c.response()
	c.closed()
}

func TestS02_HeaderBytesLimit(t *testing.T) {
	t.Parallel()
	l := limits()
	l.MaxHeaderBytes = 1024
	addr := start(t, l, ok())
	limit := l.MaxHeaderBytes + 4096 // net/http's slack

	for size, want := range map[int]int{limit: 200, limit + 1: 431} {
		const head, tail = "GET / HTTP/1.1\r\nHost: x\r\nX-Pad: ", "\r\n\r\n"
		c := dial(t, addr)
		c.send(head + strings.Repeat("a", size-len(head)-len(tail)) + tail)
		if got := c.response().status; got != want {
			t.Errorf("%d header bytes: status %d, want %d", size, got, want)
		}
	}
}

func TestS02_HeaderCountLimit(t *testing.T) {
	t.Parallel()
	l := limits()
	l.MaxHeaderCount = 10
	addr := start(t, l, ok())

	// Host is one of the counted lines.
	for lines, want := range map[int]int{10: 200, 11: 431} {
		c := dial(t, addr)
		c.send("GET / HTTP/1.1\r\nHost: x\r\n" + strings.Repeat("X-A: 1\r\n", lines-1) + "\r\n")
		if got := c.response().status; got != want {
			t.Errorf("%d header lines: status %d, want %d", lines, got, want)
		}
	}
}

func TestS02_DeclaredBodyTooLarge(t *testing.T) {
	t.Parallel()
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("next ran") })
	c := dial(t, start(t, limits(), LimitBody(4, long, next)))
	c.send(post("12345"))
	res := c.response()

	var got struct {
		Error struct{ Code string }
	}
	if err := json.Unmarshal([]byte(res.body), &got); err != nil {
		t.Fatal(err)
	}
	if res.status != 413 || got.Error.Code != apierr.CodeBodyTooLarge || !res.close {
		t.Fatalf("reply=%+v", res)
	}
	c.closed()
}

func TestS02_BodySizeBoundary(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		request string
		tooBig  bool
	}{
		"declared exactly max": {post("1234"), false},
		"chunked exactly max":  {chunkedHead + chunk("12") + chunk("34") + chunk(""), false},
		"chunked over max":     {chunkedHead + chunk("12") + chunk("345") + chunk(""), true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			errs := make(chan error, 1)
			c := dial(t, start(t, limits(), LimitBody(4, long, echo(errs))))
			c.send(tc.request)
			body := c.response().body
			err := <-errs
			var mbe *http.MaxBytesError
			if tc.tooBig != errors.As(err, &mbe) || (!tc.tooBig && (err != nil || body != "1234")) {
				t.Fatalf("err=%v body=%q", err, body)
			}
		})
	}
}

func TestS02_StalledBody(t *testing.T) {
	t.Parallel()
	for name, request := range map[string]string{
		"declared": "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nab",
		"chunked":  chunkedHead + chunk("ab"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			errs := make(chan error, 1)
			// The server's own first deadline is long, so only LimitBody can fire.
			c := dial(t, start(t, limits(), LimitBody(100, short, echo(errs))))
			c.send(request)
			select {
			case err := <-errs:
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("err=%v", err)
				}
			case <-time.After(long / 2):
				t.Fatal("stalled read never failed")
			}
		})
	}
}

// A handler that rejects a request never reads its body. The connection must
// still be released when the client does not send it.
func TestS02_UnreadStalledBodyReleased(t *testing.T) {
	t.Parallel()
	l := limits()
	l.BodyIdleTimeout = short
	reject := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	for name, h := range map[string]http.Handler{
		"rejected":           reject,
		"declared too large": LimitBody(4, long, ok()),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := dial(t, start(t, l, h))
			c.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n")
			c.response()
			c.closed()
		})
	}
}

func TestS02_SteadySlowBodySucceeds(t *testing.T) {
	t.Parallel()
	const idle = 600 * time.Millisecond
	l := limits()
	l.BodyIdleTimeout = idle
	c := dial(t, start(t, l, LimitBody(100, idle, echo(nil))))
	c.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n")
	for range 10 { // 1s in total, 100ms between bytes
		time.Sleep(100 * time.Millisecond)
		c.send("a")
	}
	if res := c.response(); res.status != 200 || res.body != "aaaaaaaaaa" {
		t.Fatalf("reply=%+v", res)
	}
}

// One byte now and then beats the idle limit, but not the limit on the whole upload.
func TestS02_TrickledUploadIsCutOff(t *testing.T) {
	t.Parallel()
	const idle, total = 2 * time.Second, 500 * time.Millisecond
	l := limits()
	l.BodyIdleTimeout = idle
	errs := make(chan error, 1)
	c := dial(t, start(t, l, LimitUpload(1000, idle, total, echo(errs))))
	begin := time.Now()
	c.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n")
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				_, _ = c.Write([]byte("a"))
			}
		}
	}()
	select {
	case err := <-errs:
		if took := time.Since(begin); !errors.Is(err, os.ErrDeadlineExceeded) || took < total || took > idle {
			t.Errorf("after %v: %v", took, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the upload is still open")
	}
}

// A backend that is slower than the idle timeout must not lose the request
// context once the body has been read, or when there is no body.
func TestS02_SlowHandlerKeepsContext(t *testing.T) {
	t.Parallel()
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			t.Error(err)
		}
		// The proxy's transport reads once more after the end of the body.
		if _, err := r.Body.Read(make([]byte, 1)); r.Body != http.NoBody && !errors.Is(err, io.EOF) {
			t.Errorf("read after end: %v", err)
		}
		select {
		case <-r.Context().Done():
			w.WriteHeader(http.StatusInternalServerError)
		case <-time.After(3 * short):
		}
	})
	l := limits()
	l.BodyIdleTimeout = short
	for name, request := range map[string]string{
		"declared": post("abc"),
		"chunked":  chunkedHead + chunk("abc") + chunk(""),
		"no body":  "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := dial(t, start(t, l, LimitBody(100, short, slow)))
			c.send(request)
			if got := c.response().status; got != 200 {
				t.Fatalf("request context was cancelled: status %d", got)
			}
		})
	}
}

func TestS02_KeepAliveAfterBody(t *testing.T) {
	t.Parallel()
	l := limits()
	l.BodyIdleTimeout = short
	c := dial(t, start(t, l, LimitBody(100, short, echo(nil))))
	for _, request := range []string{post("one"), chunkedHead + chunk("two") + chunk(""), post("end")} {
		c.send(request)
		if res := c.response(); res.status != 200 || len(res.body) != 3 || res.close {
			t.Fatalf("reply=%+v", res)
		}
		time.Sleep(2 * short) // a leftover body deadline would have expired
	}
}

// A writer that cannot set deadlines must not silently drop the protection.
func TestS02_NoDeadlineSupportFailsRead(t *testing.T) {
	t.Parallel()
	errs := make(chan error, 1)
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("abc"))
	LimitBody(100, short, echo(errs)).ServeHTTP(httptest.NewRecorder(), r)
	if err := <-errs; !errors.Is(err, http.ErrNotSupported) {
		t.Fatalf("err=%v", err)
	}
}
