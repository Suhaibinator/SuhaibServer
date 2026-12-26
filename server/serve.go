package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/backend"
	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/internal/proxy_router"
	"go.uber.org/zap"
)

type routing interface {
	acquire() *staticRoutes
	release(*staticRoutes)
	GetBackend(string) *backend.Backend
	HandleConnectionContext(context.Context, net.Conn)
	shutdown(context.Context, <-chan struct{}) error
}

type staticRoutes struct {
	*backend.Proxy
	cfg       *Config
	backends  map[string]*backend.Backend
	transport *http.Transport
	http3     bool
	reusePort bool
}

func newStaticRoutes(cfg *Config, backends map[string]*backend.Backend) *staticRoutes {
	sniffer := proxy_router.SniSniffer{
		MaxReadSize: cfg.SniSniffer.MaxReadSize,
		Timeout:     cfg.SniSniffer.Timeout.Duration,
	}
	routes := &staticRoutes{
		Proxy:     backend.NewProxy(sniffer, backends, nil),
		cfg:       cfg,
		backends:  backends,
		http3:     cfg.HTTP3,
		reusePort: cfg.ReusePort,
	}
	trusted, _ := cfg.TrustedProxyPrefixes() // Prepared has checked them.
	// Clone the standard transport to retain its dial and HTTP/2 settings. A
	// custom RoundTripper installed by an embedder stays caller-owned.
	base, _ := http.DefaultTransport.(*http.Transport)
	for _, b := range backends {
		b.AdvertiseHTTP3 = cfg.HTTP3 && b.TerminateTLS
		b.TrustedProxies = trusted
		b.ClientIdleTimeout = cfg.ClientIdleTimeout.Duration
		b.ClientStallTimeout = cfg.ClientStallTimeout.Duration
		b.HTTP2UploadWindow = cfg.HTTP2UploadWindow
		if base == nil || !b.TerminateTLS || b.ReverseProxy == nil {
			continue
		}
		if routes.transport == nil {
			routes.transport = base.Clone()
			routes.transport.MaxIdleConns = cfg.MaxIdleConns
			routes.transport.MaxIdleConnsPerHost = cfg.MaxIdleConnsPerHost
			routes.transport.Proxy = backend.OriginProxy(base.Proxy)
			// By default, Transport asks for gzip if the client did not and
			// unpacks the response. That costs both ends CPU time and hides
			// the length of the response from the client.
			routes.transport.DisableCompression = true
			// Without the option, keep a timeout that an embedder has set.
			if d := cfg.OriginResponseTimeout.Duration; d > 0 {
				routes.transport.ResponseHeaderTimeout = d
			}
		}
		b.SetOriginTransport(routes.transport)
	}
	return routes
}

func (r *staticRoutes) acquire() *staticRoutes { return r }
func (r *staticRoutes) release(*staticRoutes)  {}

func (r *staticRoutes) shutdown(ctx context.Context, http3Done <-chan struct{}) error {
	// Start draining every backend immediately, sharing one deadline.
	var wg sync.WaitGroup
	errs := make(chan error, len(r.backends))
	for host, b := range r.backends {
		wg.Go(func() {
			if err := b.Shutdown(ctx); err != nil {
				errs <- fmt.Errorf("shutdown backend %s: %w", host, err)
			}
		})
	}
	wg.Wait()
	// Both listeners use this pool. A draining QUIC stream may still
	// issue an origin request after the last TCP connection has closed.
	if http3Done != nil {
		<-http3Done
	}
	var result error
	for host, b := range r.backends {
		if err := b.FinishHooks(ctx); err != nil {
			result = errors.Join(result, fmt.Errorf("shutdown backend %s: %w", host, err))
		}
		b.StopHealthChecks()
		b.CloseDirectConnections()
	}
	if r.transport != nil {
		r.transport.CloseIdleConnections()
	}
	close(errs)
	for err := range errs {
		result = errors.Join(result, err)
	}
	return result
}

func redirectHandler(routes routing, httpsPort string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The target is appended to the host below. One that does not start
		// with a slash, such as "x:.other.test/", would change the host.
		if !backend.ValidRequestTarget(r) {
			http.Error(w, "Invalid request target", http.StatusBadRequest)
			return
		}
		host := strings.ToLower((&url.URL{Host: r.Host}).Hostname())
		if routes.GetBackend(r.Host) == nil {
			http.Error(w, "No such host", http.StatusNotFound)
			return
		}
		// Plain HTTP has no TLS handshake to forward. Both terminated
		// and pass-through hosts need a fresh connection on the TLS port.
		if httpsPort != "443" {
			host = net.JoinHostPort(host, httpsPort)
		} else if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
}

// Nothing but short redirects is served over plain HTTP, so all of it is limited.
func newRedirectServer(routes routing, httpsPort string) *http.Server {
	return &http.Server{
		Handler:           redirectHandler(routes, httpsPort),
		ErrorLog:          backend.HTTPErrorLog,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
}

// serve owns all listeners and waits for all connection handlers to exit. It
// calls atGraceEnd when they have to.
func serve(ctx context.Context, httpLn, httpsLn net.Listener, routes routing, gracePeriod time.Duration, atGraceEnd ...func()) error {
	_, httpsPort, err := net.SplitHostPort(httpsLn.Addr().String())
	if err != nil {
		_ = httpLn.Close()
		_ = httpsLn.Close()
		return fmt.Errorf("HTTPS listener address: %w", err)
	}
	redirects := newRedirectServer(routes, httpsPort)
	zap.S().Infof("Listening for HTTP on %s and HTTPS on %s", httpLn.Addr(), httpsLn.Addr())

	// Existing tunnels remain usable until their grace period expires.
	connections, forceClose := context.WithCancel(context.WithoutCancel(ctx))
	defer forceClose()
	var workers sync.WaitGroup
	stopped := make(chan error, 3)
	h3, err := listenHTTP3(httpsLn.Addr().String(), routes)
	if err != nil {
		_ = httpLn.Close()
		_ = httpsLn.Close()
		return fmt.Errorf("listen HTTP/3 on UDP port %s: %w", httpsPort, config.ExplainPermission(err, config.NeedsPort))
	}
	if h3 != nil {
		defer h3.close()
		workers.Go(func() {
			stopped <- fmt.Errorf("serve HTTP/3: %w", h3.server.ServeListener(h3.listener))
		})
	}
	workers.Go(func() {
		stopped <- fmt.Errorf("serve HTTP: %w", redirects.Serve(httpLn))
	})
	workers.Go(func() {
		var delay time.Duration
		for {
			conn, err := httpsLn.Accept()
			// Running out of file descriptors must not end the connections
			// that hold them. Retry as http.Server does for plain HTTP.
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				delay = min(max(2*delay, 5*time.Millisecond), time.Second)
				zap.S().Warnf("Accepting HTTPS connections: %v; retrying in %v", err, delay)
				select {
				case <-time.After(delay):
					continue
				case <-ctx.Done():
				}
			}
			if err != nil {
				stopped <- fmt.Errorf("accept HTTPS: %w", err)
				return
			}
			delay = 0
			workers.Go(func() {
				routes.HandleConnectionContext(connections, conn)
			})
		}
	})

	var cause error
	select {
	case <-ctx.Done():
		cause = ctx.Err()
	case cause = <-stopped:
	}

	_ = httpsLn.Close()
	grace, cancel := context.WithTimeout(context.Background(), gracePeriod)
	defer cancel()
	for _, f := range append(atGraceEnd, forceClose) {
		context.AfterFunc(grace, f)
	}
	var http3Done chan struct{}
	if h3 != nil {
		http3Done = make(chan struct{})
		workers.Go(func() {
			defer close(http3Done)
			// When the grace period ends, quic-go closes all connections and then
			// waits for their handlers. That is quick, unless a hook ignores its
			// context.
			limit := time.After(gracePeriod + time.Second)
			_ = h3.listener.Close() // This waits for handshakes.
			done := make(chan error, 1)
			go func() { done <- h3.server.Shutdown(grace) }()
			var err error
			select {
			case err = <-done:
			case <-limit:
				err = errors.New("requests still running")
			}
			if err != nil {
				zap.S().Warnf("Closing HTTP/3 connections: %v", err)
			}
		})
	}
	workers.Go(func() {
		if err := redirects.Shutdown(grace); err != nil {
			_ = redirects.Close()
			zap.S().Warnf("Closing HTTP redirect connections: %v", err)
		}
	})
	if err := routes.shutdown(grace, http3Done); err != nil {
		zap.S().Warnf("Shutdown: %v", err)
	}
	workers.Wait()
	return cause
}
