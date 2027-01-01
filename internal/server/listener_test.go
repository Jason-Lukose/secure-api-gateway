package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"
)

// quiet is how long something that must not happen is given to happen.
const quiet = 200 * time.Millisecond

type accepted struct {
	conn net.Conn
	err  error
}

func acceptAsync(ln net.Listener) <-chan accepted {
	ch := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		ch <- accepted{c, err}
	}()
	return ch
}

func blocked(t *testing.T, ch <-chan accepted) {
	t.Helper()
	select {
	case a := <-ch:
		t.Fatalf("Accept returned at the cap: %v", a.err)
	case <-time.After(quiet):
	}
}

func wait(t *testing.T, ch <-chan accepted) accepted {
	t.Helper()
	select {
	case a := <-ch:
		if a.conn != nil {
			t.Cleanup(func() { _ = a.conn.Close() })
		}
		return a
	case <-time.After(long / 2):
		t.Fatal("Accept never returned")
		return accepted{}
	}
}

func listen(t *testing.T, max int) (net.Listener, string) {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := LimitListener(tcp, max, 0, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { _ = ln.Close() })
	return ln, tcp.Addr().String()
}

func TestS02_ConnectionCap(t *testing.T) {
	t.Parallel()

	t.Run("release and double close", func(t *testing.T) {
		t.Parallel()
		ln, addr := listen(t, 2)
		for range 4 {
			dial(t, addr) // the kernel completes these without Accept
		}
		first := wait(t, acceptAsync(ln))
		wait(t, acceptAsync(ln))

		third := acceptAsync(ln)
		blocked(t, third)
		_ = first.conn.Close()
		if a := wait(t, third); a.err != nil {
			t.Fatal(a.err)
		}

		// Closing again must not free a second slot.
		_ = first.conn.Close()
		blocked(t, acceptAsync(ln))
	})

	t.Run("a failed Accept returns its slot", func(t *testing.T) {
		t.Parallel()
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ln := LimitListener(tcp, 1, 0, slog.New(slog.DiscardHandler))
		_ = tcp.Close() // the wrapper does not know, so it still takes a slot
		for range 3 {
			if a := wait(t, acceptAsync(ln)); !errors.Is(a.err, net.ErrClosed) {
				t.Fatalf("err = %v", a.err)
			}
		}
	})

	t.Run("Close unblocks Accept", func(t *testing.T) {
		t.Parallel()
		ln, addr := listen(t, 1)
		dial(t, addr)
		wait(t, acceptAsync(ln))

		second := acceptAsync(ln)
		blocked(t, second)
		if err := ln.Close(); err != nil {
			t.Fatal(err)
		}
		if a := wait(t, second); !errors.Is(a.err, net.ErrClosed) {
			t.Fatalf("err = %v", a.err)
		}
		_ = ln.Close() // must not panic
	})

	t.Run("half close is kept", func(t *testing.T) {
		t.Parallel()
		ln, addr := listen(t, 1)
		c := dial(t, addr)
		a := wait(t, acceptAsync(ln))
		half, ok := a.conn.(interface{ CloseWrite() error })
		if !ok {
			t.Fatal("no CloseWrite")
		}
		if err := half.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		c.closed()
	})

	// Every way a client can sit on a connection without progress must end.
	t.Run("stuck clients are freed", func(t *testing.T) {
		t.Parallel()
		for name, send := range map[string]string{
			"sends nothing":      "",
			"partial headers":    "GET / HTTP/1.1\r\nHost: x\r\n",
			"idle keep-alive":    "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
			"unsent unread body": "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n",
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				l := limits()
				l.ReadHeaderTimeout, l.IdleTimeout, l.BodyIdleTimeout = short, short, short
				ln, addr := listen(t, 1)
				serve(t, New(addr, l, ok()), ln)

				dial(t, addr).send(send) // holds the only slot and then goes silent
				next := dial(t, addr)
				next.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
				if got := next.response().status; got != 200 {
					t.Fatalf("status %d", got)
				}
			})
		}
	})

	t.Run("Shutdown at the cap", func(t *testing.T) {
		t.Parallel()
		ln, addr := listen(t, 1)
		entered, release := make(chan struct{}), make(chan struct{})
		srv := New(addr, limits(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			close(entered)
			<-release
		}))
		done := make(chan error, 1)
		go func() { done <- srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		busy := dial(t, addr)
		busy.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		<-entered
		dial(t, addr) // waits in the backlog
		time.Sleep(quiet)

		ctx, cancel := context.WithTimeout(context.Background(), long/2)
		defer cancel()
		stopped := make(chan error, 1)
		go func() { stopped <- srv.Shutdown(ctx) }()

		// Serve must return while the only connection is still busy.
		select {
		case err := <-done:
			if !errors.Is(err, http.ErrServerClosed) {
				t.Fatalf("serve: %v", err)
			}
		case <-time.After(long / 2):
			t.Fatal("Serve stayed blocked in Accept")
		}
		close(release)
		if got := busy.response().status; got != 200 {
			t.Fatalf("status %d", got)
		}
		if err := <-stopped; err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	})
}
