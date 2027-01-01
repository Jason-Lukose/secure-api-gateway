package server

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"
)

// LimitListener caps the connections from ln that are open at once at max,
// which must be at least 1. While the cap is reached Accept blocks, and new
// clients wait in the kernel's backlog until a connection closes.
//
// perAddress caps the connections of one address, or one IPv6 /64, so that one
// caller cannot take every slot (T-19). One more is closed at once, because
// waiting would hold up everyone else. 0 means no such cap.
//
// The total cap never closes a connection. A slot comes back only when the
// server closes the connection, so it relies on the deadlines set by New, by
// LimitBody, and by the handler that writes the response.
//
// TCP keep-alive needs nothing here: a net.TCPListener has already turned it on
// for each connection it accepts, so dead peers are noticed.
func LimitListener(ln net.Listener, max, perAddress int, log *slog.Logger) net.Listener {
	if max < 1 {
		panic(fmt.Sprintf("server: connection limit %d is not positive", max))
	}
	return &limitListener{
		Listener:   ln,
		slots:      make(chan struct{}, max),
		closed:     make(chan struct{}),
		perAddress: perAddress,
		open:       make(map[string]int),
		log:        log,
	}
}

type limitListener struct {
	net.Listener
	slots     chan struct{} // one value per open connection
	closed    chan struct{} // closed by Close, to wake a waiting Accept
	closeOnce sync.Once

	perAddress int
	log        *slog.Logger
	mu         sync.Mutex
	open       map[string]int // by address; holds only addresses with a connection
	logged     time.Time      // when a refusal was last logged
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.closed:
		return nil, net.ErrClosed
	}
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			<-l.slots
			return nil, err // unwrapped: http.Server inspects it
		}
		addr := ""
		if l.perAddress > 0 {
			addr = CallerGroup(conn.RemoteAddr().String())
		}
		if !l.take(addr) {
			_ = conn.Close()
			continue // with the same slot
		}
		// OnceFunc: a second Close must not free someone else's slot.
		return &limitConn{Conn: conn, release: sync.OnceFunc(func() { l.give(addr); <-l.slots })}, nil
	}
}

// take counts one connection of addr, unless it already has its share.
func (l *limitListener) take(addr string) bool {
	if l.perAddress <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[addr] < l.perAddress {
		l.open[addr]++
		return true
	}
	if time.Since(l.logged) > time.Minute { // a flood must not flood the log
		l.logged = time.Now()
		l.log.Warn("refusing connections: one address has too many open", "address", addr, "limit", l.perAddress)
	}
	return false
}

func (l *limitListener) give(addr string) {
	if l.perAddress <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[addr]--; l.open[addr] <= 0 {
		delete(l.open, addr)
	}
}

func (l *limitListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return l.Listener.Close()
}

type limitConn struct {
	net.Conn
	release func()
}

func (c *limitConn) Close() error {
	// Close first, so the next connection is not accepted while this one is
	// still open.
	defer c.release()
	return c.Conn.Close()
}

// CloseWrite keeps a net/http behaviour that embedding net.Conn would hide:
// before closing after an error such as 431, it half-closes, so the client can
// read the response instead of getting a reset.
func (c *limitConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.ErrUnsupported
}
