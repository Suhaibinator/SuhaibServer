package backend

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/internal/proxy_router"
	"go.uber.org/zap"
)

// Proxy wraps a sniffer, a map of backends, and an optional default backend.
type Proxy struct {
	metrics    *Metrics
	sniffer    proxy_router.SniSniffer
	backends   map[string]*Backend
	defaultBck *Backend // optional fallback
}

// NewProxy builds an immutable lookup table from validated backend names. The
// backends use it as well, so each can belong to only one Proxy.
func NewProxy(sniffer proxy_router.SniSniffer, backends map[string]*Backend, defaultBackend *Backend) *Proxy {
	routes := make(map[string]*Backend, len(backends))
	for pattern, backend := range backends {
		name, err := config.NormalizeBackendHostname(pattern)
		if err == nil {
			routes[name] = backend
		}
	}
	p := &Proxy{
		sniffer:    sniffer,
		backends:   routes,
		defaultBck: defaultBackend,
	}
	for _, backend := range routes {
		backend.proxy = p
	}
	if defaultBackend != nil {
		defaultBackend.proxy = p
	}
	return p
}

func (p *Proxy) HandleConnection(conn net.Conn) {
	p.HandleConnectionContext(context.Background(), conn)
}

// HandleConnectionContext routes a connection. Cancel ctx to interrupt a stalled
// handshake or force a connection to close after the shutdown grace period.
func (p *Proxy) HandleConnectionContext(ctx context.Context, conn net.Conn) {
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		zap.L().Error("Setting handshake deadline", zap.Error(err))
		conn.Close()
		return
	}

	stop := context.AfterFunc(ctx, func() { conn.Close() })
	sni, peekedData, err := p.sniffer.SniffSNI(conn)
	stop()
	if ctx.Err() != nil {
		conn.Close()
		return
	}
	if err != nil {
		if p.metrics != nil {
			p.metrics.sniffErrors.Add(1)
		}
		// Port checks and scans connect and leave, which is no news.
		level := zap.InfoLevel
		var ne net.Error
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &ne) {
			level = zap.DebugLevel
		}
		zap.L().Log(level, "No TLS ClientHello", zap.Stringer("remoteAddr", conn.RemoteAddr()), zap.Error(err))
		conn.Close()
		return
	}

	// Constant messages let zap sample entries that clients cause at will.
	fields := []zap.Field{
		zap.Stringer("remoteAddr", conn.RemoteAddr()),
		zap.String("sni", clip(sni, config.MaxHostnameLen)),
	}
	zap.L().Info("New connection", fields...)

	// Look up the matching backend
	chosenBackend := p.LookupSNI(sni)
	if chosenBackend == nil {
		if p.defaultBck != nil {
			chosenBackend = p.defaultBck
			zap.L().Info("No direct match for SNI, using default backend", fields...)
		} else {
			zap.L().Warn("No route for SNI; closing connection", fields...)
			conn.Close()
			return
		}
	}

	pconn := chosenBackend.replayConn(conn, peekedData)
	// A terminating backend still needs the handshake deadline. A tunnel
	// must outlive both the read deadline from SniffSNI and the write deadline.
	if !chosenBackend.TerminateTLS {
		if err := pconn.SetDeadline(time.Time{}); err != nil {
			zap.L().Error("Clearing handshake deadlines", zap.Error(err))
			pconn.Close()
			return
		}
	}

	if err := chosenBackend.HandleContext(ctx, pconn, sni); err != nil {
		if isDialError(err) && ctx.Err() == nil {
			chosenBackend.logOriginFailure("Connection to the origin failed", err, fields...)
		} else {
			zap.L().Info("Connection ended with an error", append(fields, zap.Error(err))...)
		}
		pconn.Close()
	}
	if client := stallConnOf(pconn); client != nil {
		client.finish(ctx)
	}
}

func (b *Backend) replayConn(conn net.Conn, prefix []byte) net.Conn {
	if b.TerminateTLS && b.ClientStallTimeout > 0 {
		conn = &stallConn{Conn: conn, limit: b.ClientStallTimeout}
	}
	pc := proxy_router.NewPeekedConn(conn, prefix)
	if b.TCPSplice && !b.TerminateTLS {
		return pc.WithSplice()
	}
	return pc
}

// GetBackend resolves an HTTP host, which may include an explicit port.
func (p *Proxy) GetBackend(host string) *Backend {
	return p.lookupHost([]byte(host))
}

func (p *Proxy) lookupHost(host []byte) *Backend {
	name, port, hasPort := bytes.Cut(host, []byte(":"))
	if hasPort {
		if _, err := strconv.ParseUint(string(port), 10, 16); err != nil {
			return nil
		}
	}
	return p.lookup(name)
}

// LookupSNI matches SNI and HTTP using the same DNS rules. Only the
// leftmost label can be replaced, so there is at most one wildcard candidate.
func (p *Proxy) LookupSNI(host string) *Backend {
	return p.lookup([]byte(host))
}

// lookup does not allocate, because the direct path calls it for each request.
func (p *Proxy) lookup(host []byte) *Backend {
	var buf [config.MaxHostnameLen]byte
	name, ok := config.AppendHostname(buf[:0], host)
	if !ok {
		return nil
	}
	if exact := p.backends[string(name)]; exact != nil {
		return exact
	}
	if dot := bytes.IndexByte(name, '.'); dot > 0 {
		name[dot-1] = '*' // turns www.example.com into ww*.example.com
		return p.backends[string(name[dot-1:])]
	}
	return nil
}

// servesHost reports whether a request for host belongs on a connection to b.
// TLS SNI chose b, and with it the client certificate policy and the hooks,
// but an origin may serve several hosts and go by the request's. The backends
// are compared instead of the names, because a client may use one connection
// for all hosts of a wildcard backend.
func (b *Backend) servesHost(host []byte) bool {
	if b.proxy == nil {
		// Only tests serve requests without NewProxy. There is no other
		// backend that the request could be for.
		return true
	}
	owner := b.proxy.lookupHost(host)
	if owner == nil {
		owner = b.proxy.defaultBck
	}
	return owner == b
}

// servesHostString is servesHost for a string, without the allocation that
// converting a long one takes. It is not inlined, because serveHTTP needs a
// small stack frame.
//
//go:noinline
func (b *Backend) servesHostString(host string) bool {
	var buf [config.MaxHostnameLen + len(".:65535")]byte
	return b.servesHost(append(buf[:0], host...))
}
