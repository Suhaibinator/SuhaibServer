package backend

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/proxy_router"
	"go.uber.org/zap"
)

// Proxy wraps a sniffer, a map of backends, and an optional default backend.
type Proxy struct {
	sniffer    proxy_router.SniSniffer
	mu         sync.RWMutex
	backends   map[string]*Backend
	defaultBck *Backend // optional fallback
}

func NewProxy(sniffer proxy_router.SniSniffer, backends map[string]*Backend, defaultBackend *Backend) *Proxy {
	return &Proxy{
		sniffer:    sniffer,
		backends:   backends,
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
		zap.S().Errorf("Error sniffing SNI from %s: %v", conn.RemoteAddr(), err)
		conn.Close()
		return
	}

	zap.S().Infof("Connection from %s with SNI=%q", conn.RemoteAddr(), sni)

	// Create a PeekedConn so further reads see the same initial bytes
	pconn := proxy_router.NewPeekedConn(conn, peekedData)

	// Look up the matching backend
	p.mu.RLock()
	chosenBackend, ok := p.backends[sni]
	p.mu.RUnlock()

	// If no match, maybe fallback
	if !ok {
		if p.defaultBck != nil {
			chosenBackend = p.defaultBck
			zap.S().Infof("No direct match for SNI=%q, using default backend", sni)
		} else {
			zap.S().Warnf("No route for SNI=%q; closing connection.", sni)
			pconn.Close()
			return
		}
	}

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

func (p *Proxy) GetBackend(host string) *Backend {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.backends[host]
}
