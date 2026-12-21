package backend

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"go.uber.org/zap"
)

func (b *Backend) serveHTTP(w http.ResponseWriter, r *http.Request) {
	zap.L().Debug("mTLS check details",
		zap.Bool("hasMTLSFunc", b.UseMTLS != nil),
		zap.String("url", r.URL.String()),
	)

	if b.UseMTLS != nil {
		requiresMTLS := b.UseMTLS(r.URL)
		zap.L().Debug("mTLS requirement check",
			zap.Bool("requiresMTLS", requiresMTLS),
			zap.Bool("hasTLSInfo", r.TLS != nil),
			zap.Int("numPeerCerts", len(r.TLS.PeerCertificates)),
		)

		if requiresMTLS && len(r.TLS.PeerCertificates) == 0 {
			zap.L().Warn("No client cert provided; returning 401",
				zap.String("remoteAddr", r.RemoteAddr),
				zap.String("url", r.URL.String()),
			)
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
	}

	remoteIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	reqCtx := b.buildRequestContext(r, remoteIP, r.TLS.PeerCertificates)

	start := time.Now()

	if err := b.runRequestHooks(r.Context(), reqCtx); err != nil {
		zap.L().Warn("request hook blocked request", zap.Error(err))
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	r.Header.Set("X-Original-Remote-IP", remoteIP)
	r.Header.Set("X-Forwarded-Proto", "https")

	b.serveProxy(w, r, reqCtx, start)
}

// buildReverseProxy constructs an httputil.ReverseProxy for the origin server.
func (b *Backend) buildReverseProxy() (*httputil.ReverseProxy, error) {
	zap.L().Debug("Entering buildReverseProxy",
		zap.String("OriginScheme", b.OriginScheme),
		zap.String("OriginServer", b.OriginServer),
		zap.String("OriginPort", b.OriginPort),
	)

	rawURL := fmt.Sprintf("%s://%s", b.OriginScheme, net.JoinHostPort(b.OriginServer, b.OriginPort))
	zap.L().Debug("Constructed raw origin URL", zap.String("rawURL", rawURL))

	parsed, err := url.Parse(rawURL)
	if err != nil {
		zap.L().Error("Failed to parse origin URL",
			zap.String("rawURL", rawURL),
			zap.Error(err),
		)
		return nil, fmt.Errorf("failed to parse origin URL %q: %w", rawURL, err)
	}

	zap.L().Debug("Creating httputil.NewSingleHostReverseProxy", zap.String("parsedURL", parsed.String()))
	proxy := httputil.NewSingleHostReverseProxy(parsed)
	proxy.BufferPool = &responseBuffers
	zap.L().Debug("Exiting buildReverseProxy with success.")
	return proxy, nil
}
