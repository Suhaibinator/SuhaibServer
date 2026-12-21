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
	"github.com/Suhaibinator/SuhaibServer/internal/proxy_router"
	"go.uber.org/zap"
)

type routing interface {
	GetBackend(string) *backend.Backend
	HandleConnectionContext(context.Context, net.Conn)
	Shutdown(context.Context) error
}

type staticRoutes struct {
	*backend.Proxy
	backends  map[string]*backend.Backend
	transport *http.Transport
}

func newStaticRoutes(cfg *Config, backends map[string]*backend.Backend) *staticRoutes {
	sniffer := proxy_router.SniSniffer{
		MaxReadSize: cfg.SniSniffer.MaxReadSize,
		Timeout:     cfg.SniSniffer.Timeout.Duration,
	}
	routes := &staticRoutes{Proxy: backend.NewProxy(sniffer, backends, nil), backends: backends}
	// Clone the standard transport to retain its dial, proxy and HTTP/2
	// settings. A custom RoundTripper installed by an embedder stays caller-owned.
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		for _, b := range backends {
			if !b.TerminateTLS || b.ReverseProxy == nil {
				continue
			}
			if routes.transport == nil {
				routes.transport = base.Clone()
				routes.transport.MaxIdleConns = cfg.MaxIdleConns
				routes.transport.MaxIdleConnsPerHost = cfg.MaxIdleConnsPerHost
			}
			b.SetOriginTransport(routes.transport)
		}
	}
	return routes
}

func (r *staticRoutes) Shutdown(ctx context.Context) error {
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
	if r.transport != nil {
		r.transport.CloseIdleConnections()
	}
	close(errs)
	var result error
	for err := range errs {
		result = errors.Join(result, err)
	}
	return result
}

func redirectHandler(routes routing, httpsPort string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

// serve owns both listeners and waits for all connection handlers to exit.
func serve(ctx context.Context, httpLn, httpsLn net.Listener, routes routing, gracePeriod time.Duration) error {
	_, httpsPort, err := net.SplitHostPort(httpsLn.Addr().String())
	if err != nil {
		_ = httpLn.Close()
		_ = httpsLn.Close()
		return fmt.Errorf("HTTPS listener address: %w", err)
	}
	redirects := &http.Server{Handler: redirectHandler(routes, httpsPort)}
	zap.S().Infof("Listening for HTTP on %s and HTTPS on %s", httpLn.Addr(), httpsLn.Addr())

	// Existing tunnels remain usable until their grace period expires.
	connections, forceClose := context.WithCancel(context.WithoutCancel(ctx))
	defer forceClose()
	var workers sync.WaitGroup
	stopped := make(chan error, 2)
	workers.Go(func() {
		stopped <- fmt.Errorf("serve HTTP: %w", redirects.Serve(httpLn))
	})
	workers.Go(func() {
		for {
			conn, err := httpsLn.Accept()
			if err != nil {
				stopped <- fmt.Errorf("accept HTTPS: %w", err)
				return
			}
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
	context.AfterFunc(grace, forceClose)
	workers.Go(func() {
		if err := redirects.Shutdown(grace); err != nil {
			_ = redirects.Close()
			zap.S().Warnf("Closing HTTP redirect connections: %v", err)
		}
	})
	if err := routes.Shutdown(grace); err != nil {
		zap.S().Warnf("Shutdown: %v", err)
	}
	workers.Wait()
	return cause
}
