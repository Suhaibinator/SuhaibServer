package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/backend"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type http3Service struct {
	transport *quic.Transport
	listener  *quic.Listener
	server    *http3.Server
}

type quicRoutesKey struct{}
type quicHandlerKey struct{}

func listenHTTP3(addr string, routes routing) (*http3Service, error) {
	initial := routes.acquire()
	if initial == nil {
		return nil, http.ErrServerClosed
	}
	defer routes.release(initial)
	if !initial.http3 {
		return nil, nil
	}
	var lc net.ListenConfig
	if initial.reusePort {
		lc = reusePortConfig()
	}
	socket, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		return nil, err
	}
	transport := &quic.Transport{
		Conn: socket,
		// Pin one generation before selecting a certificate. TLS callbacks
		// and every HTTP/3 stream inherit this same context across reloads.
		ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
			snapshot := routes.acquire()
			if snapshot == nil {
				return nil, http.ErrServerClosed
			}
			context.AfterFunc(ctx, func() { routes.release(snapshot) })
			return context.WithValue(ctx, quicRoutesKey{}, snapshot), nil
		},
	}
	tlsConfig := http3.ConfigureTLSConfig(&tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			snapshot := hello.Context().Value(quicRoutesKey{}).(*staticRoutes)
			b := snapshot.LookupSNI(hello.ServerName)
			if b == nil || !b.TerminateTLS {
				return nil, errors.New("no HTTP/3 backend for this server name")
			}
			// Require a fresh certificate exchange for each connection, even
			// if a client reconnects to the same name after a policy reload.
			cfg := b.InboundTLSConfig.Clone()
			cfg.SessionTicketsDisabled = true
			return cfg, nil
		},
	})
	// Listen waits for handshake completion before accepting any streams.
	listener, err := transport.Listen(tlsConfig, nil)
	if err != nil {
		_ = transport.Close()
		_ = socket.Close()
		return nil, err
	}
	// ReverseProxy uses http.ServerContextKey to decide whether to abort a
	// truncated response. Supply the standard HTTP handler context as well
	// as quic-go's own server key so a copy error resets the QUIC stream.
	handler := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Context().Value(quicHandlerKey{}).(http.Handler).ServeHTTP(w, r)
	})}
	srv := &http3.Server{
		Handler:           handler.Handler,
		Logger:            backend.HTTP3ErrorLog,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       time.Minute,
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			// The cause of quic-go's context says how the connection ended. Go's
			// transport returns this cause when a client leaves during a response,
			// which then looks like an error of the origin. Drop the cause, so that
			// it returns context.Canceled as it does for other protocols.
			quicCtx := ctx
			ctx, cancel := context.WithCancel(context.WithoutCancel(quicCtx))
			context.AfterFunc(quicCtx, cancel)
			snapshot := ctx.Value(quicRoutesKey{}).(*staticRoutes)
			b := snapshot.LookupSNI(c.ConnectionState().TLS.ServerName)
			ctx = context.WithValue(ctx, http.ServerContextKey, handler)
			return context.WithValue(ctx, quicHandlerKey{}, b.HTTP3Handler(ctx))
		},
	}
	return &http3Service{transport: transport, listener: listener, server: srv}, nil
}

// ServeListener leaves the caller-owned QUIC transport and UDP socket open.
func (s *http3Service) close() {
	_ = s.transport.Close()
	_ = s.transport.Conn.Close()
}
