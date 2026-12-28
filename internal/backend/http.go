package backend

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"go.uber.org/zap"
	"golang.org/x/net/http/httpguts"
)

// ValidRequestTarget reports whether r asks for a path, for an http or https
// URL, or for "*" with OPTIONS. Go also accepts other targets. It parses
// "x:http://host/admin" into an empty Path, so that policies, hooks and routes
// would test nothing while the origin is asked for http://host/admin. HTTP/2
// and HTTP/3 allow a space in the query, which would end the target in the
// request line that the origin gets.
func ValidRequestTarget(r *http.Request) bool {
	u := r.URL
	if u.Opaque != "" || strings.Contains(u.RawQuery, " ") {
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

// servesDirectly reports whether the direct path may handle requests on its own.
// It checks no client certificates, runs no hooks and records no metrics.
func (b *Backend) servesDirectly() bool {
	return b.direct != nil && b.UseMTLS == nil && b.metrics == nil &&
		len(b.hookPlan.Request) == 0 && len(b.hookPlan.Completion) == 0
}

// canForward reports whether ReverseProxy and Go's transport take the request.
// Their errors would look like failures of the origin. See also refusedRequest.
func canForward(r *http.Request) bool {
	if r.Method == http.MethodConnect || !httpguts.ValidHeaderFieldName(r.Method) {
		return false
	}
	// net/http drops these where they are not allowed, but quic-go does not.
	for _, name := range []string{"", "Content-Length", "Trailer", "Transfer-Encoding"} {
		delete(r.Trailer, name)
	}
	for name := range r.Trailer {
		if !httpguts.ValidHeaderFieldName(name) {
			return false
		}
	}
	if r.ContentLength == 0 {
		r.Trailer = nil // Go's HTTP/2 transport would never end such a request.
	}
	return true
}

func (b *Backend) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 && b.ClientStallTimeout > 0 {
		// This also limits an upload that the proxy refuses and what the hooks read,
		// but not how long they take with it.
		limited, leave := b.limitUpload(w, r)
		defer leave()
		w = limited
	}
	if !ValidRequestTarget(r) {
		http.Error(w, "invalid request target", http.StatusBadRequest)
		return
	}
	if !canForward(r) {
		http.Error(w, "invalid request", http.StatusBadRequest)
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
	if !b.servesHostString(r.Host) {
		refuseMisdirected(w, r)
		return
	}
	if upgradesToHTTP(r.Header["Upgrade"]) {
		// A server may ignore this header, so the client continues with HTTP/1.1.
		delete(r.Header, "Upgrade")
	}
	// Keep the direct-forwarding fast path's stack frame minimal so HTTP/2
	// stream goroutines avoid growing their initial 2 KiB stacks.
	if b.servesDirectly() {
		remoteIP, _, _ := net.SplitHostPort(r.RemoteAddr)
		if b.serveBodyless(w, r, remoteIP) {
			return
		}
		markUpload(r)
		b.setForwardingHeaders(r, remoteIP)
		b.forward(newOriginWriter(w, r), r)
		return
	}
	b.serveHTTPFull(w, r)
}

// upgradesToHTTP reports whether an Upgrade header asks for another form of
// HTTP: HTTP/2 without TLS (h2c) or HTTP over TLS (RFC 2817). If the origin
// agreed, the proxy would only copy bytes from then on, and the client could
// ask for any host and path without a check. Some origins do agree.
func upgradesToHTTP(upgrade []string) bool {
	for _, value := range upgrade {
		for protocol := range strings.SplitSeq(strings.ToLower(value), ",") {
			name, _, _ := strings.Cut(strings.TrimSpace(protocol), "/")
			if name == "tls" || name == "http" || strings.HasPrefix(name, "h2") {
				return true
			}
		}
	}
	return false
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
	var reqCtx, sent hooks.RequestCtx
	if len(b.hookPlan.Request) != 0 || len(b.hookPlan.Completion) != 0 {
		reqCtx = b.buildRequestContext(r, remoteIP, r.TLS.PeerCertificates)
		sent = asSent(reqCtx)
	}

	var start time.Time
	if observe {
		start = time.Now()
	}

	if len(b.hookPlan.Request) != 0 {
		// A hook can parse a form. The HTTP/3 server does not delete its files.
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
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

	markUpload(r) // after the hooks, which can replace the body
	if !observe {
		b.forward(newOriginWriter(w, r), r)
		return
	}
	b.serveProxy(w, r, sent, reqCtx, start)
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
// The direct path does by itself what this proxy does with a simple request, so
// a change to one of them is needed in both.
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
	zap.L().Debug("Exiting buildReverseProxy with success.")
	return proxy, nil
}
