package server

import (
	"errors"
	"fmt"
	"net"
	"sync"
)

// LimitListener caps the connections from ln that are open at once at max,
// which must be at least 1. While the cap is reached Accept blocks, and new
// clients wait in the kernel's backlog until a connection closes.
//
// The cap itself never closes a connection. A slot comes back only when the
// server closes the connection, so it relies on the deadlines set by New, by
// LimitBody, and by the handler that writes the response.
//
// TCP keep-alive needs nothing here: a net.TCPListener has already turned it on
// for each connection it accepts, so dead peers are noticed.
func LimitListener(ln net.Listener, max int) net.Listener {
	if max < 1 {
		panic(fmt.Sprintf("server: connection limit %d is not positive", max))
	}
	return &limitListener{
		Listener: ln,
		slots:    make(chan struct{}, max),
		closed:   make(chan struct{}),
	}
}

type limitListener struct {
	net.Listener
	slots     chan struct{} // one value per open connection
	closed    chan struct{} // closed by Close, to wake a waiting Accept
	closeOnce sync.Once
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.closed:
		return nil, net.ErrClosed
	}
	conn, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err // unwrapped: http.Server inspects it
	}
	// OnceFunc: a second Close must not free someone else's slot.
	return &limitConn{Conn: conn, release: sync.OnceFunc(func() { <-l.slots })}, nil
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
