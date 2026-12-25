package backend

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"go.uber.org/zap"
)

// ValidRequestTarget reports whether r asks for a path, for an http or https
// URL, or for "*" with OPTIONS. Go also accepts other targets. It parses
// "x:http://host/admin" into an empty Path, so that policies, hooks and routes
// would test nothing while the origin is asked for http://host/admin.
func ValidRequestTarget(r *http.Request) bool {
	u := r.URL
	if u.Opaque != "" {
		return false
	}
	switch u.Scheme {
	case "":
		return u.Host == "" && (strings.HasPrefix(u.Path, "/") || u.Path == "*" && r.Method == http.MethodOptions)
	case "http", "https":
		return u.Host != "" && (u.Path == "" || u.Path[0] == '/')
	}
	return false
}

func (b *Backend) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if !ValidRequestTarget(r) {
		http.Error(w, "invalid request target", http.StatusBadRequest)
		return
	}
	if r.URL.Path == "" {
		r.URL.Path = "/" // What "https://host" means and what the origin gets.
	}
	// HTTP/1.0 permits requests without Host. Use the concrete SNI name
	// that selected this backend for both hook matching and forwarding.
	if r.ProtoMajor == 1 && r.ProtoMinor == 0 && r.Host == "" && r.TLS != nil {
		r.Host = r.TLS.ServerName
	}
	if !b.servesHost([]byte(r.Host)) {
		refuseMisdirected(w, r)
		return
	}
	if r.ContentLength != 0 {
		r.Body = &clientBody{ReadCloser: r.Body} // tells a broken upload from a failed origin
	}
	// Keep the direct-forwarding fast path's stack frame minimal so HTTP/2
	// stream goroutines avoid growing their initial 2 KiB stacks.
	if b.direct != nil && b.hasNoMTLS() && b.metrics == nil &&
		len(b.hookPlan.Request) == 0 && len(b.hookPlan.Completion) == 0 {
		remoteIP, _, _ := net.SplitHostPort(r.RemoteAddr)
		if b.serveBodyless(w, r, remoteIP) {
			return
		}
		b.setForwardingHeaders(r, remoteIP)
		b.forward(w, r)
		return
	}
	b.serveHTTPFull(w, r)
}

// refuseMisdirected answers a request that does not belong on this connection.
// Browsers cause these when they reuse a connection for another host that the
// certificate covers, and repeat the request on a new connection after a 421.
func refuseMisdirected(w http.ResponseWriter, r *http.Request) {
	zap.L().Info("Request is for a host that this connection does not serve; returning 421",
		zap.String("remoteAddr", r.RemoteAddr),
		zap.String("sni", r.TLS.ServerName),
		zap.String("host", r.Host[:min(len(r.Host), config.MaxHostnameLen)]),
	)
	http.Error(w, "the requested host is not available under this TLS server name", http.StatusMisdirectedRequest)
}

func (b *Backend) serveHTTPFull(w http.ResponseWriter, r *http.Request) {
	if len(b.hookPlan.Completion) != 0 {
		b.unfinished.add()
		defer b.unfinished.done()
	}
	logger := zap.L()
	if ce := logger.Check(zap.DebugLevel, "mTLS check details"); ce != nil {
		ce.Write(zap.Bool("hasMTLSFunc", b.UseMTLS != nil), zap.String("url", logTarget(r.URL.RequestURI())))
	}

	if b.UseMTLS != nil {
		requiresMTLS := b.UseMTLS(r.URL)
		if ce := logger.Check(zap.DebugLevel, "mTLS requirement check"); ce != nil {
			ce.Write(
				zap.Bool("requiresMTLS", requiresMTLS),
				zap.Bool("hasTLSInfo", r.TLS != nil),
				zap.Int("numPeerCerts", len(r.TLS.PeerCertificates)),
			)
		}

		if requiresMTLS && len(r.TLS.PeerCertificates) == 0 {
			logger.Warn("No client cert provided; returning 401",
				zap.String("remoteAddr", r.RemoteAddr),
				zap.String("url", logTarget(r.URL.RequestURI())),
			)
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
	}

	remoteIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	observe := b.metrics != nil || len(b.hookPlan.Completion) != 0
	if !observe && len(b.hookPlan.Request) == 0 && b.serveBodyless(w, r, remoteIP) {
		return
	}
	// Hooks come after this, so they do not see forged headers either, and what
	// they set for the origin stays.
	b.setForwardingHeaders(r, remoteIP)

	// Only hooks consume request metadata, including certificate fingerprints.
	var reqCtx hooks.RequestCtx
	if len(b.hookPlan.Request) != 0 || len(b.hookPlan.Completion) != 0 {
		reqCtx = b.buildRequestContext(r, remoteIP, r.TLS.PeerCertificates)
	}

	var start time.Time
	if observe {
		start = time.Now()
	}

	if len(b.hookPlan.Request) != 0 {
		if err := b.runRequestHooks(r.Context(), reqCtx); err != nil {
			logger.Warn("request hook blocked request",
				zap.String("remoteAddr", r.RemoteAddr),
				zap.String("url", logTarget(r.URL.RequestURI())),
				zap.Error(err),
			)
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
	}

	if !observe {
		b.forward(w, r)
		return
	}
	b.serveProxy(w, r, reqCtx, start)
}

// forward passes on a request that nothing observes.
func (b *Backend) forward(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength == 0 {
		b.ReverseProxy.ServeHTTP(w, r)
		return
	}
	proxy := *b.ReverseProxy
	proxy.ModifyResponse = func(resp *http.Response) error {
		watchUpload(r, resp)
		return nil
	}
	proxy.ServeHTTP(w, r)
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
		return nil, fmt.Errorf("failed to parse origin URL %q: %w", rawURL, err)
	}

	zap.L().Debug("Creating httputil.NewSingleHostReverseProxy", zap.String("parsedURL", parsed.String()))
	proxy := httputil.NewSingleHostReverseProxy(parsed)
	proxy.BufferPool = &responseBuffers
	proxy.ErrorHandler = b.writeProxyError
	proxy.ErrorLog = log.New(proxyErrorWriter{b}, "", 0)
	b.defaultDirectorPtr = reflect.ValueOf(proxy.Director).Pointer()
	b.defaultErrorHandlerPtr = reflect.ValueOf(proxy.ErrorHandler).Pointer()
	b.defaultErrorLog = proxy.ErrorLog
	zap.L().Debug("Exiting buildReverseProxy with success.")
	return proxy, nil
}
