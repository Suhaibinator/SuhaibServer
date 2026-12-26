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

type altSvcHandler struct {
	b   *Backend
	val []string
}

func (h altSvcHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header()["Alt-Svc"] = h.val
	h.b.serveHTTP(w, r)
}

type replayTLSStateKey struct{}

type plainHTTPHandler struct {
	next http.Handler
}

// Preserve Request.TLS on HTTP/1.1 fallback connections across Go versions
// where net/http only populates Request.TLS for concrete *tls.Conn values.
func (h plainHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		if st, ok := r.Context().Value(replayTLSStateKey{}).(*tls.ConnectionState); ok {
			r.TLS = st
		}
	}
	h.next.ServeHTTP(w, r)
}

type plainConnTrack struct {
	ctx  context.Context
	done chan struct{}
	once sync.Once
}

func (t *plainConnTrack) finish() {
	t.once.Do(func() { close(t.done) })
}

func (b *Backend) newHTTPHandler(localAddr net.Addr) http.Handler {
	if b.AdvertiseHTTP3 && localAddr != nil {
		_, port, _ := net.SplitHostPort(localAddr.String())
		alt := `h3=":` + port + `"; ma=86400`
		return altSvcHandler{b: b, val: []string{alt}[:1:1]}
	}
	return http.HandlerFunc(b.serveHTTP)
}

func (b *Backend) terminateTLSAndProxyHTTPContext(ctx context.Context, conn net.Conn) error {
	if b.InboundTLSConfig == nil {
		return errors.New("inboundTLSConfig is nil; cannot terminate TLS")
	}

	if b.canServeDirectH1() {
		return b.serveDirectConnection(ctx, conn)
	}

	b.startHTTP.Do(func() {
		s := &backendHTTPServer{
			server: &http.Server{
				Handler:           b.limitStalls(b.newHTTPHandler(conn.LocalAddr()), nil),
				ErrorLog:          HTTPErrorLog,
				ConnContext:       connectionContext,
				TLSConfig:         b.InboundTLSConfig.Clone(),
				ReadHeaderTimeout: 10 * time.Second,
				WriteTimeout:      noWriteTimeout,
				IdleTimeout:       b.ClientIdleTimeout,
				ConnState:         b.connState,
			},
			listener: newConnectionListener(conn.LocalAddr()),
			done:     make(chan struct{}),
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

// handoffToPlainHTTP passes an already-handshaked TLS connection (an HTTP/1.1
// connection that sent a complex request, or any connection without a usable
// remote address) to net/http.Server.Serve.
func (b *Backend) handoffToPlainHTTP(ctx context.Context, tlsConn *tls.Conn, state tls.ConnectionState, prefix []byte) error {
	b.startPlainHTTP.Do(func() {
		s := &backendHTTPServer{
			// HTTP/2 gets here only without a remote address, which TCP always
			// has. So limitStalls, which does nothing for HTTP/1.1, is left out.
			server: &http.Server{
				Handler:           plainHTTPHandler{next: b.newHTTPHandler(tlsConn.LocalAddr())},
				ErrorLog:          HTTPErrorLog,
				ConnContext:       b.plainConnectionContext,
				ConnState:         b.plainConnState,
				ReadHeaderTimeout: 10 * time.Second,
				IdleTimeout:       b.ClientIdleTimeout,
			},
			listener: newConnectionListener(tlsConn.LocalAddr()),
			done:     make(chan struct{}),
		}
		b.plainHTTPServer = s
		go func() {
			defer close(s.done)
			defer s.listener.Close()
			s.err = s.server.Serve(s.listener)
		}()
	})
	s := b.plainHTTPServer
	if s == nil {
		_ = tlsConn.Close()
		return http.ErrServerClosed
	}

	// Pass concrete *tls.Conn for ALPN "h2" so net/http dispatches HTTP/2 on
	// both Go 1.26 (concrete *tls.Conn assertion) and Go 1.27+ without wrapper overhead.
	if state.NegotiatedProtocol == "h2" && len(prefix) == 0 {
		track := &plainConnTrack{ctx: ctx, done: make(chan struct{})}
		b.plainConnsMu.Lock()
		if b.plainConns == nil {
			b.plainConns = make(map[*tls.Conn]*plainConnTrack)
		}
		b.plainConns[tlsConn] = track
		b.plainConnsMu.Unlock()

		stop := context.AfterFunc(ctx, func() { _ = tlsConn.Close() })
		defer stop()
		select {
		case s.listener.incoming <- tlsConn:
			<-track.done
			return nil
		case <-s.listener.closed:
			b.finishPlainConn(tlsConn)
			_ = tlsConn.Close()
			<-s.done
			if errors.Is(s.err, http.ErrServerClosed) {
				return nil
			}
			return s.err
		}
	}

	c := &replayTLSConn{
		Conn:    tlsConn,
		tlsConn: tlsConn,
		peeked:  prefix,
		state:   state,
		ctx:     ctx,
		done:    make(chan struct{}),
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	select {
	case s.listener.incoming <- c:
		<-c.done
		return nil
	case <-s.listener.closed:
		_ = tlsConn.Close()
		<-s.done
		if errors.Is(s.err, http.ErrServerClosed) {
			return nil
		}
		return s.err
	}
}

func (b *Backend) plainConnectionContext(base context.Context, conn net.Conn) context.Context {
	if raw, ok := conn.(*replayTLSConn); ok {
		ctx := context.WithValue(raw.ctx, http.ServerContextKey, base.Value(http.ServerContextKey))
		return context.WithValue(ctx, replayTLSStateKey{}, &raw.state)
	}
	if tc, ok := conn.(*tls.Conn); ok {
		b.plainConnsMu.Lock()
		track := b.plainConns[tc]
		b.plainConnsMu.Unlock()
		if track != nil {
			return context.WithValue(track.ctx, http.ServerContextKey, base.Value(http.ServerContextKey))
		}
	}
	return base
}

func (b *Backend) plainConnState(conn net.Conn, state http.ConnState) {
	if state != http.StateClosed {
		return
	}
	if tc, ok := conn.(*tls.Conn); ok {
		b.finishPlainConn(tc)
	}
}

func (b *Backend) finishPlainConn(tc *tls.Conn) {
	b.plainConnsMu.Lock()
	track := b.plainConns[tc]
	delete(b.plainConns, tc)
	b.plainConnsMu.Unlock()
	if track != nil {
		track.finish()
	}
}

// Shutdown rejects future TLS handoffs and drains active HTTP requests.
// A cancelled context forces any remaining HTTP connections closed.
func (b *Backend) Shutdown(ctx context.Context) error {
	// Requests that wait for their hooks can hold up a shutdown, and one can start
	// after the end of it, so no hook may last longer, whatever is waited for.
	if end, ok := ctx.Deadline(); ok && len(b.hookPlan.Completion) != 0 {
		time.AfterFunc(time.Until(end), b.cancelHooks)
	}

	// Reject new direct connections and wake idle ones immediately.
	b.directMu.Lock()
	b.draining.Store(true)
	for h := range b.directConns {
		if h.idle.Load() {
			_ = h.tlsConn.Close()
		}
	}
	h2conns := make([]*directH2Conn, 0, len(b.directH2Conns))
	for c := range b.directH2Conns {
		h2conns = append(h2conns, c)
	}
	b.directMu.Unlock()
	// Send GOAWAY outside directMu: it may block on a slow client.
	for _, c := range h2conns {
		go c.startGracefulShutdown()
	}

	// Don't start servers on a backend that never received a connection.
	b.startHTTP.Do(func() {})
	b.startPlainHTTP.Do(func() {})

	var err error
	if s := b.httpServer; s != nil {
		err = errors.Join(err, shutdownHTTPServer(ctx, s))
	}
	if s := b.plainHTTPServer; s != nil {
		err = errors.Join(err, shutdownHTTPServer(ctx, s))
	}

	done := make(chan struct{})
	go func() {
		b.directWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		err = errors.Join(err, ctx.Err())
		b.directMu.Lock()
		for h := range b.directConns {
			h.forceClose()
		}
		for c := range b.directH2Conns {
			c.forceClose()
		}
		b.directMu.Unlock()
		<-done
	}
	b.directMu.Lock()
	if b.directMonStop != nil {
		close(b.directMonStop)
		b.directMonStop = nil
	}
	b.directMu.Unlock()
	return err
}

func shutdownHTTPServer(ctx context.Context, s *backendHTTPServer) error {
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
	ctx := context.WithValue(raw.ctx, connActivityKey{}, new(connActivity))
	return context.WithValue(ctx, http.ServerContextKey, base.Value(http.ServerContextKey))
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

func (b *Backend) connState(conn net.Conn, state http.ConnState) {
	if state != http.StateClosed {
		return
	}
	if tc, ok := conn.(*tls.Conn); ok && !tc.ConnectionState().HandshakeComplete {
		if c, ok := tc.NetConn().(*trackedConn); ok {
			closeAfterHandshakeError(c.Conn)
		}
		if b.metrics != nil {
			b.metrics.handshakeErrors.Add(1)
		}
	}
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
