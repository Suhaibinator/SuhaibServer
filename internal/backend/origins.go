package backend

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
)

const (
	healthInterval = 5 * time.Second
	healthTimeout  = 2 * time.Second
)

var errNoHealthyOrigins = errors.New("no healthy origins")

// Each backend owns the pools for its fallback and path-specific routes.
// Nothing runs in the background when a backend is idle or replaced.
type originRouter struct {
	transport http.RoundTripper
	fallback  *originPool
	routes    map[string]*originPool
}

type originPool struct {
	next    atomic.Uint64
	members []*origin
}

type origin struct {
	target     url.URL
	healthPath string

	mu       sync.Mutex
	healthy  bool
	suspect  bool // not healthy, but only because a request failed
	until    time.Time
	checking chan struct{}
}

func newOriginRouter(b config.BackendConfig) *originRouter {
	router := &originRouter{transport: http.DefaultTransport, routes: make(map[string]*originPool)}
	if len(b.Origins) > 0 {
		router.fallback = newOriginPool(b.Origins)
	}
	for _, route := range b.Routes {
		router.routes[route.PathPrefix] = newOriginPool(route.Origins)
	}
	return router
}

func newOriginPool(origins []config.OriginConfig) *originPool {
	pool := &originPool{}
	for _, cfg := range origins {
		scheme := cfg.OriginScheme
		if scheme == "" {
			scheme = "http"
		}
		pool.members = append(pool.members, &origin{
			target:     url.URL{Scheme: scheme, Host: net.JoinHostPort(cfg.OriginServer, cfg.OriginPort)},
			healthPath: cfg.HealthCheckPath,
		})
	}
	return pool
}

// SetOriginTransport wires the generation's shared HTTP transport before serving.
// The router still selects the destination for each request.
func (b *Backend) SetOriginTransport(transport http.RoundTripper) {
	if b.origins != nil {
		b.origins.transport = transport
	} else {
		b.ReverseProxy.Transport = transport
		b.direct = nil
		if t, ok := transport.(*http.Transport); ok && b.directMaxIdle > 0 && supportsIdleCheck {
			addr := net.JoinHostPort(b.OriginServer, b.OriginPort)
			if canConnectDirectly(t, addr) {
				b.direct = &directTransport{base: t, originAddr: addr, maxIdle: b.directMaxIdle, idleTimeout: t.IdleConnTimeout}
			}
		}
	}
}

// A fixed HTTP destination allows Go's environment rule to be checked once.
// A custom proxy selector can inspect the request or change its decision.
// Leave it entirely to Transport, including any error it returns.
func canConnectDirectly(t *http.Transport, addr string) bool {
	if t.DialContext == nil || t.DisableKeepAlives || t.ResponseHeaderTimeout != 0 ||
		t.MaxConnsPerHost != 0 || t.Protocols != nil {
		return false
	}
	if t.Proxy == nil {
		return true
	}
	if reflect.ValueOf(t.Proxy).Pointer() != reflect.ValueOf(http.ProxyFromEnvironment).Pointer() {
		return false
	}
	proxy, err := http.ProxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: "http", Host: addr}})
	return proxy == nil && err == nil
}

// CloseDirectConnections retires a backend's optional dedicated HTTP pool
// once both TCP and QUIC sessions have drained.
func (b *Backend) CloseDirectConnections() {
	if b.direct != nil {
		b.direct.shutdown()
	}
}

// The longest matching segment prefix wins, independent of declaration order.
func (router *originRouter) poolFor(path string) *originPool {
	pool := router.fallback
	longest := 0
	for prefix, candidate := range router.routes {
		if len(prefix) > longest && (prefix == "/" || path == prefix || strings.HasPrefix(path, prefix+"/")) {
			pool, longest = candidate, len(prefix)
		}
	}
	return pool
}

// RoundTrip selects an origin before dispatch. Once a request is handed to the
// transport it is never retried against a different origin, even on failure.
func (router *originRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	pool := router.poolFor(req.URL.Path)
	if pool == nil {
		// Unmatched path with a legacy single-origin fallback.
		return router.transport.RoundTrip(req)
	}
	ctx := req.Context()
	hasBody := req.Body != nil && req.Body != http.NoBody
	start := pool.start()
	// Before giving up, go around once more and check suspect members again.
	for i := range 2 * len(pool.members) {
		o := pool.members[(start+i)%len(pool.members)]
		if !o.available(ctx, router.transport, i >= len(pool.members)) {
			continue
		}
		// ReverseProxy already cloned the client request. Only copy the
		// request and URL if this member changes the destination or there is
		// a body to watch. Headers, trailers and form data are read-only
		// under the RoundTripper contract.
		out := req
		if hasBody || req.URL.Scheme != o.target.Scheme || req.URL.Host != o.target.Host {
			out = req.WithContext(ctx)
			target := *req.URL
			target.Scheme, target.Host = o.target.Scheme, o.target.Host
			out.URL = &target
			if hasBody {
				out.Body = clientBody{req.Body}
			}
		}
		resp, err := router.transport.RoundTrip(out)
		if err != nil {
			var upload clientBodyError
			var op *net.OpError
			if errors.As(err, &upload) {
				err = upload.error // Says nothing about the origin.
			} else if ctx.Err() == nil {
				o.markFailed(errors.As(err, &op) && op.Op == "dial")
			}
		}
		return resp, err
	}
	// A RoundTripper must close the body even if no request was sent.
	if req.Body != nil {
		req.Body.Close()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, errNoHealthyOrigins
}

// clientBody marks errors from reading the client's upload. A transport returns
// them in the same way as errors from the origin.
type clientBody struct{ io.ReadCloser }

type clientBodyError struct{ error }

func (b clientBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		err = clientBodyError{err}
	}
	return n, err
}

func (e clientBodyError) Unwrap() error { return e.error }

func (pool *originPool) start() int {
	return int((pool.next.Add(1) - 1) % uint64(len(pool.members)))
}

// Dial itself is the health check for pass-through, so no probe data is
// introduced into a tunnel. Only pre-relay failures permit trying a peer.
func (pool *originPool) dial(ctx context.Context) (net.Conn, error) {
	dialer := net.Dialer{Timeout: healthTimeout}
	start := pool.start()
	for i := range pool.members {
		o := pool.members[(start+i)%len(pool.members)]
		o.mu.Lock()
		failed := time.Now().Before(o.until) && !o.healthy
		o.mu.Unlock()
		if failed {
			continue
		}
		conn, err := dialer.DialContext(ctx, "tcp", o.target.Host)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		o.markFailed(true)
	}
	return nil, errNoHealthyOrigins
}

// markFailed sets the member aside. It is down if a dial failed. Any other error
// can also come from one broken URL, or from a connection that the origin closed
// while idle, and only makes the member suspect.
func (o *origin) markFailed(down bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !down && !o.healthy {
		return // Already set aside, and this tells nothing new.
	}
	o.healthy, o.suspect = false, !down
	o.until = time.Now().Add(healthInterval)
}

// Share one on-demand check among concurrent requests. A cancelled waiter can
// leave immediately, and cancelling the probe owner does not poison the cache.
// With recheck, a suspect member is checked again before its time is up.
func (o *origin) available(ctx context.Context, transport http.RoundTripper, recheck bool) bool {
	for ctx.Err() == nil {
		o.mu.Lock()
		suspect := recheck && o.suspect
		if time.Now().Before(o.until) && !suspect {
			healthy := o.healthy
			o.mu.Unlock()
			return healthy
		}
		if done := o.checking; done != nil {
			o.mu.Unlock()
			select {
			case <-ctx.Done():
				return false
			case <-done:
				continue
			}
		}
		o.checking = make(chan struct{})
		o.mu.Unlock()

		healthy := o.probe(ctx, transport)

		o.mu.Lock()
		// Keep failures reported by an in-flight request during the probe.
		// A suspect member is set aside already. Only a failed dial counts there.
		if ctx.Err() == nil && (suspect && o.suspect || !time.Now().Before(o.until)) {
			o.healthy, o.suspect = healthy, false
			o.until = time.Now().Add(healthInterval)
		}
		close(o.checking)
		o.checking = nil
		o.mu.Unlock()
	}
	return false
}

func (o *origin) probe(parent context.Context, transport http.RoundTripper) bool {
	ctx, cancel := context.WithTimeout(parent, healthTimeout)
	defer cancel()
	if o.healthPath == "" {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", o.target.Host)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}

	target := o.target
	target.Path = o.healthPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return false
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func (b *Backend) tunnel(ctx context.Context, client net.Conn) error {
	if b.origins == nil {
		return tunnelTCPContext(ctx, client, net.JoinHostPort(b.OriginServer, b.OriginPort))
	}
	server, err := b.origins.fallback.dial(ctx)
	if err != nil {
		client.Close()
		return err
	}
	return relayTCP(ctx, client, server)
}
