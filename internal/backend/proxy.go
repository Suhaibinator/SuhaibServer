package backend

import (
	"context"
	"net"
	"strconv"
	"strings"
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

// NewProxy builds an immutable lookup table from validated backend names.
func NewProxy(sniffer proxy_router.SniSniffer, backends map[string]*Backend, defaultBackend *Backend) *Proxy {
	routes := make(map[string]*Backend, len(backends))
	for pattern, backend := range backends {
		name, err := config.NormalizeBackendHostname(pattern)
		if err == nil {
			routes[name] = backend
		}
	}
	return &Proxy{
		sniffer:    sniffer,
		backends:   routes,
		defaultBck: defaultBackend,
	}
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
		zap.S().Errorf("Error sniffing SNI from %s: %v", conn.RemoteAddr(), err)
		conn.Close()
		return
	}

	zap.S().Infof("Connection from %s with SNI=%q", conn.RemoteAddr(), sni)

	// Look up the matching backend
	chosenBackend := p.LookupSNI(sni)
	if chosenBackend == nil {
		if p.defaultBck != nil {
			chosenBackend = p.defaultBck
			zap.S().Infof("No direct match for SNI=%q, using default backend", sni)
		} else {
			zap.S().Warnf("No route for SNI=%q; closing connection.", sni)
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
		zap.S().Errorf("Error handling backend for SNI=%q: %v", sni, err)
		pconn.Close()
	}
}

func (b *Backend) replayConn(conn net.Conn, prefix []byte) net.Conn {
	pc := proxy_router.NewPeekedConn(conn, prefix)
	if b.TCPSplice && !b.TerminateTLS {
		return pc.WithSplice()
	}
	return pc
}

// GetBackend resolves an HTTP host, which may include an explicit port.
func (p *Proxy) GetBackend(host string) *Backend {
	name, port, hasPort := strings.Cut(host, ":")
	if hasPort {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return nil
		}
	}
	return p.LookupSNI(name)
}

// LookupSNI matches SNI and HTTP using the same DNS rules. Only the
// leftmost label can be replaced, so there is at most one wildcard candidate.
func (p *Proxy) LookupSNI(host string) *Backend {
	name, ok := config.NormalizeHostname(host)
	if !ok {
		return nil
	}
	if exact := p.backends[name]; exact != nil {
		return exact
	}
	if _, suffix, found := strings.Cut(name, "."); found {
		return p.backends["*."+suffix]
	}
	return nil
}
