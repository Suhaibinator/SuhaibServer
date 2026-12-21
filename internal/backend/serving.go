package backend

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

// A backend receives connections from the shared SNI listener. ServeTLS wraps
// them after dispatch, so net/http sees a *tls.Conn and handles ALPN itself.
type backendHTTPServer struct {
	server   *http.Server
	listener *connectionListener
	done     chan struct{}
	err      error // readable after done closes
}

func (b *Backend) terminateTLSAndProxyHTTPContext(ctx context.Context, conn net.Conn) error {
	if b.InboundTLSConfig == nil {
		return errors.New("inboundTLSConfig is nil; cannot terminate TLS")
	}

	b.startHTTP.Do(func() {
		s := &backendHTTPServer{
			server: &http.Server{
				Handler:           http.HandlerFunc(b.serveHTTP),
				ConnContext:       connectionContext,
				TLSConfig:         b.InboundTLSConfig.Clone(),
				ReadHeaderTimeout: 10 * time.Second,
			},
			listener: newConnectionListener(conn.LocalAddr()),
			done:     make(chan struct{}),
		}
		if b.AdvertiseHTTP3 {
			_, port, _ := net.SplitHostPort(conn.LocalAddr().String())
			alt := `h3=":` + port + `"; ma=86400`
			s.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Alt-Svc", alt)
				b.serveHTTP(w, r)
			})
		}
		if b.metrics != nil {
			s.server.ConnState = b.metrics.connState
		}
		b.httpServer = s
		go func() {
			// Setup errors can occur before ServeTLS ever calls Accept.
			defer close(s.done)
			defer s.listener.Close()
			s.err = s.server.ServeTLS(s.listener, "", "")
		}()
	})
	s := b.httpServer
	if s == nil {
		return http.ErrServerClosed
	}

	// Keep Handle synchronous for the caller that tracks active connections.
	c := &trackedConn{Conn: conn, ctx: ctx, done: make(chan struct{})}
	// HTTP upgrades can hijack the connection. Force-close it on the caller's
	// hard deadline even after net/http has stopped tracking it.
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	select {
	case s.listener.incoming <- c:
		<-c.done
		return nil
	case <-s.listener.closed:
		<-s.done
		return s.err
	}
}

// Shutdown rejects future TLS handoffs and drains active HTTP requests.
// A cancelled context forces any remaining HTTP connections closed.
func (b *Backend) Shutdown(ctx context.Context) error {
	// Don't start a server on a backend that never received a connection.
	b.startHTTP.Do(func() {})
	s := b.httpServer
	if s == nil {
		return nil
	}
	err := s.server.Shutdown(ctx)
	if err != nil {
		_ = s.server.Close()
	}
	<-s.done
	if !errors.Is(s.err, http.ErrServerClosed) {
		return errors.Join(err, s.err)
	}
	return err
}

// ServeTLS wraps each trackedConn in a *tls.Conn. Preserve the HTTP server
// identity and propagate forced shutdown to the request and its origin. This
// matters after hijacking, when net/http no longer cancels a stalled upgrade.
func connectionContext(base context.Context, conn net.Conn) context.Context {
	raw := conn.(*tls.Conn).NetConn().(*trackedConn)
	return context.WithValue(raw.ctx, http.ServerContextKey, base.Value(http.ServerContextKey))
}

type trackedConn struct {
	net.Conn
	ctx  context.Context
	once sync.Once
	done chan struct{}
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

type connectionListener struct {
	addr     net.Addr
	incoming chan net.Conn
	closed   chan struct{}
	once     sync.Once
}

func newConnectionListener(addr net.Addr) *connectionListener {
	return &connectionListener{addr: addr, incoming: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *connectionListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.incoming:
		return c, nil
	}
}

func (l *connectionListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *connectionListener) Addr() net.Addr { return l.addr }
