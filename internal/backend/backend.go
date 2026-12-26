package backend

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"go.uber.org/zap"
)

type Backend struct {
	proxy          *Proxy // set by NewProxy
	metrics        *Metrics
	TerminateTLS   bool
	TCPSplice      bool
	AdvertiseHTTP3 bool
	TrustedProxies []netip.Prefix

	// Limits on clients that keep a connection without using it. Zero means none.
	ClientIdleTimeout  time.Duration // without a request
	ClientStallTimeout time.Duration // without taking data that is ready for it

	UseMTLS func(*url.URL) bool

	TLSCertFile string
	TLSKeyFile  string
	RootCAFile  string

	// Scheme to use when connecting to the origin (http or https).
	OriginScheme string

	OriginServer string
	OriginPort   string

	InboundTLSConfig *tls.Config
	ticketKeys       *tls.Config // see setTicketKeys
	mtlsPolicy       *config.MTLSPolicy
	ReverseProxy     *httputil.ReverseProxy

	directMaxIdle          int
	direct                 *directTransport
	defaultDirectorPtr     uintptr
	defaultErrorHandlerPtr uintptr
	defaultErrorLog        *log.Logger
	origins                *originRouter
	acme                   *acmeTransport
	hookPlan               config.BackendHookPlan
	hookSlots              chan struct{} // held by completion hooks in the background
	unfinished             requestCount  // requests that have or will have completion hooks
	hookCtx                context.Context
	cancelHooks            context.CancelFunc
	failures               failureLog

	startHTTP       sync.Once
	httpServer      *backendHTTPServer
	startPlainHTTP  sync.Once
	plainHTTPServer *backendHTTPServer
	plainConnsMu    sync.Mutex
	plainConns      map[*tls.Conn]*plainConnTrack

	directTLSOnce sync.Once
	directTLS     *tls.Config
	directTLSErr  error
	draining      atomic.Bool
	directMu      sync.Mutex
	directConns   map[*directH1Conn]struct{}
	directH2Conns map[*directH2Conn]struct{}
	directMonStop chan struct{}
	directWG      sync.WaitGroup

	directMonQuiet atomic.Bool   // the monitor's last scan found nothing to do
	directMonWake  chan struct{} // see wakeDirectMonitor
}

func NewBackendFromConfig(bcfg config.BackendConfig, plan config.BackendHookPlan) (*Backend, error) {
	zap.L().Debug("Entering NewBackendFromConfig", zap.Any("backendConfig", bcfg))
	if err := bcfg.ValidateACME(); err != nil {
		return nil, err
	}

	// Build the UseMTLS function according to MTLSEnabled and MTLSPolicy.
	zap.L().Debug("Calling buildMTLSLogic...")
	useMTLS := buildMTLSLogic(bcfg)

	// Give the standard single-host director a valid initial target. When
	// pooling, the transport selects the actual destination on each request.
	if bcfg.DirectHTTPMaxIdle != 0 || bcfg.Origins != nil || len(bcfg.Routes) > 0 {
		if err := bcfg.ValidateOrigins(); err != nil {
			return nil, err
		}
	}
	if len(bcfg.Origins) > 0 {
		first := bcfg.Origins[0]
		bcfg.OriginServer, bcfg.OriginPort, bcfg.OriginScheme = first.OriginServer, first.OriginPort, first.OriginScheme
	}
	scheme := bcfg.OriginScheme
	if scheme == "" {
		scheme = "http"
	}
	b := &Backend{
		TerminateTLS:  bcfg.TerminateTLS,
		TCPSplice:     bcfg.TCPSplice,
		directMaxIdle: bcfg.DirectHTTPMaxIdle,
		UseMTLS:       useMTLS,
		TLSCertFile:   bcfg.TLSCertFile,
		TLSKeyFile:    bcfg.TLSKeyFile,
		RootCAFile:    bcfg.RootCAFile,
		OriginScheme:  scheme,
		OriginServer:  bcfg.OriginServer,
		OriginPort:    bcfg.OriginPort,
		hookPlan:      plan,
		hookSlots:     make(chan struct{}, completionSlots),
	}
	b.hookCtx, b.cancelHooks = context.WithCancel(context.Background())

	zap.L().Debug("Created Backend struct",
		zap.Bool("TerminateTLS", b.TerminateTLS),
		zap.String("TLSCertFile", b.TLSCertFile),
		zap.String("TLSKeyFile", b.TLSKeyFile),
		zap.String("RootCAFile", b.RootCAFile),
		zap.String("OriginScheme", b.OriginScheme),
		zap.String("OriginServer", b.OriginServer),
		zap.String("OriginPort", b.OriginPort),
	)

	// If we’re terminating TLS, build the inbound TLS config.
	if b.TerminateTLS {
		zap.L().Debug("TerminateTLS is true; building inbound TLS config",
			zap.Bool("mTLS", bcfg.MTLSEnabled),
		)
		var tlsCfg *tls.Config
		var err error
		if bcfg.ACME != nil {
			if err := checkACMECache(bcfg); err != nil {
				return nil, fmt.Errorf("ACME.CacheDir: %w", config.ExplainPermission(err, config.NeedsOwnership))
			}
			b.acme = newACMETransport()
			tlsCfg = newACMEManager(bcfg, b.acme).TLSConfig()
			tlsCfg.GetCertificate = b.acme.endHandshakes(tlsCfg.GetCertificate)
			err = b.configureClientAuth(tlsCfg, bcfg.MTLSEnabled)
		} else {
			tlsCfg, err = b.buildInboundTLSConfig(bcfg.MTLSEnabled)
		}
		if err != nil {
			return nil, fmt.Errorf("buildInboundTLSConfig error: %w", err)
		}
		b.InboundTLSConfig = tlsCfg
		b.mtlsPolicy = bcfg.MTLSPolicy
		b.setTicketKeys(&tls.Config{})
		zap.L().Debug("Inbound TLS config successfully built.")
	} else {
		zap.L().Debug("TerminateTLS is false; no TLS config will be built.")
	}

	// Build the reverse proxy to the origin server.
	zap.L().Debug("Building reverse proxy to origin",
		zap.String("OriginScheme", b.OriginScheme),
		zap.String("OriginServer", b.OriginServer),
		zap.String("OriginPort", b.OriginPort),
	)
	rp, err := b.buildReverseProxy()
	if err != nil {
		return nil, fmt.Errorf("buildReverseProxy error: %w", err)
	}
	if len(bcfg.Origins) > 0 || len(bcfg.Routes) > 0 {
		b.origins = newOriginRouter(bcfg)
		rp.Transport = b.origins
	}
	b.ReverseProxy = rp
	zap.L().Debug("Reverse proxy successfully built.")

	zap.L().Debug("Exiting NewBackendFromConfig with success.")
	return b, nil
}

// Handle processes an incoming connection using this backend’s config.
// If TerminateTLS==true, we locally terminate TLS and reverse-proxy HTTP.
// If TerminateTLS==false, we do a raw TCP tunnel to the origin server/port.
func (b *Backend) Handle(conn net.Conn, sni string) error {
	return b.HandleContext(context.Background(), conn, sni)
}

// HandleContext is Handle with cancellation for forced shutdown.
func (b *Backend) HandleContext(ctx context.Context, conn net.Conn, sni string) error {
	zap.L().Debug("Entering Backend.Handle",
		zap.String("remoteAddr", conn.RemoteAddr().String()),
		zap.String("sni", sni),
		zap.Bool("terminateTLS", b.TerminateTLS),
	)

	if b.metrics != nil {
		active := &b.metrics.activeTCP
		if b.TerminateTLS {
			active = &b.metrics.activeHTTP
		}
		active.Add(1)
		defer active.Add(-1)
	}
	if b.TerminateTLS {
		zap.L().Debug("TerminateTLS => will terminate TLS locally and proxy via HTTP")
		err := b.terminateTLSAndProxyHTTPContext(ctx, conn)
		zap.L().Debug("Exiting Backend.Handle", zap.Error(err))
		return err
	} else {
		zap.L().Debug("TerminateTLS=false => tunnel raw TCP directly to origin")
		err := b.tunnel(ctx, conn)
		if isDialError(err) && ctx.Err() == nil && b.metrics != nil {
			b.metrics.tcpErrors.Add(1)
		}
		zap.L().Debug("Exiting Backend.Handle", zap.Error(err))
		return err
	}
}

// isDialError reports whether a tunnel failed because no origin accepted it.
func isDialError(err error) bool {
	var op *net.OpError
	return errors.Is(err, errNoHealthyOrigins) || errors.As(err, &op) && op.Op == "dial"
}
