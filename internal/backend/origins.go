package backend

import (
	"context"
	"errors"
	"fmt"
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
	"go.uber.org/zap"
)

const (
	healthInterval = 5 * time.Second
	healthTimeout  = 2 * time.Second
)

var errNoHealthyOrigins = errors.New("no healthy origins")

// Each backend owns the pools for its fallback and path-specific routes.
// Only requests start health checks, so nothing runs when a backend is idle.
type originRouter struct {
	transport http.RoundTripper
	checks    *http.Transport // for health checks, or nil if they use transport
	fallback  *originPool
	routes    map[string]*originPool
	longest   int // length of the longest prefix in routes

	// Checks outlive the request that started them, but not the router.
	ctx  context.Context
	stop context.CancelFunc
}

type originPool struct {
	router  *originRouter
	tunnel  bool // for TCP pass-through, where members count as healthy until a dial fails
	next    atomic.Uint64
	members []*origin

	mu      sync.Mutex    // guards the state of the members
	checked chan struct{} // closed and replaced when a check ends
}

type origin struct {
	target     url.URL
	healthPath string

	// Guarded by the pool's mu.
	healthy  bool
	suspect  bool      // not healthy, but only because a request failed
	until    time.Time // when to check again
	checking bool
	reported bool // the log says that it is unavailable
}

func newOriginRouter(b config.BackendConfig) *originRouter {
	router := &originRouter{transport: http.DefaultTransport, routes: make(map[string]*originPool)}
	router.ctx, router.stop = context.WithCancel(context.Background())
	if len(b.Origins) > 0 {
		router.fallback = router.newPool(b.Origins, !b.TerminateTLS)
	}
	for _, route := range b.Routes {
		router.routes[route.PathPrefix] = router.newPool(route.Origins, false)
		router.longest = max(router.longest, len(route.PathPrefix))
	}
	return router
}

func (router *originRouter) newPool(origins []config.OriginConfig, tunnel bool) *originPool {
	pool := &originPool{router: router, tunnel: tunnel, checked: make(chan struct{})}
	for _, cfg := range origins {
		scheme := cfg.OriginScheme
		if scheme == "" {
			scheme = "http"
		}
		pool.members = append(pool.members, &origin{
			target:     url.URL{Scheme: scheme, Host: net.JoinHostPort(cfg.OriginServer, cfg.OriginPort)},
			healthPath: cfg.HealthCheckPath,
			healthy:    tunnel,
		})
	}
	return pool
}

// SetOriginTransport wires the generation's shared HTTP transport before serving.
// The router still selects the destination for each request.
func (b *Backend) SetOriginTransport(transport http.RoundTripper) {
	if b.origins != nil {
		b.origins.transport, b.origins.checks = transport, nil
		if t, ok := transport.(*http.Transport); ok && t.ResponseHeaderTimeout > 0 && t.ResponseHeaderTimeout < healthTimeout {
			// This limit suits the application. A check that takes longer would
			// fail each time and set aside all members, although they work.
			b.origins.checks = t.Clone()
			b.origins.checks.ResponseHeaderTimeout = 0
		}
	} else {
		b.ReverseProxy.Transport = SingleOrigin{transport}
		b.direct = nil
		if t, ok := transport.(*http.Transport); ok && b.directMaxIdle > 0 && supportsIdleCheck {
			addr := net.JoinHostPort(b.OriginServer, b.OriginPort)
			if canConnectDirectly(t) {
				b.direct = &directTransport{base: t, originAddr: addr, maxIdle: b.directMaxIdle, idleTimeout: t.IdleConnTimeout}
			}
		}
	}
}

// OriginProxy returns the proxy selector to use for origins, given the one of
// Go's default transport. For plain HTTP, Go asks a proxy for the request's Host
// and not for the address of the URL. The Host is the client's, so clients would
// choose the destination and the origin would never be asked. For HTTPS, Go asks
// the proxy to connect to the origin. An application's own selector is kept.
func OriginProxy(selector func(*http.Request) (*url.URL, error)) func(*http.Request) (*url.URL, error) {
	if sameFunc(selector, http.ProxyFromEnvironment) {
		return httpsProxyFromEnvironment
	}
	return selector
}

func httpsProxyFromEnvironment(r *http.Request) (*url.URL, error) {
	if r.URL.Scheme != "https" {
		return nil, nil
	}
	return http.ProxyFromEnvironment(r)
}

func sameFunc(a, b func(*http.Request) (*url.URL, error)) bool {
	return reflect.ValueOf(a).Pointer() == reflect.ValueOf(b).Pointer()
}

// A custom proxy selector can inspect the request or change its decision.
// Leave it entirely to Transport, including any error it returns.
func canConnectDirectly(t *http.Transport) bool {
	return t.DialContext != nil && !t.DisableKeepAlives && t.MaxConnsPerHost == 0 && t.Protocols == nil &&
		(t.Proxy == nil || sameFunc(t.Proxy, httpsProxyFromEnvironment))
}

// CloseDirectConnections retires a backend's optional dedicated HTTP pool
// once both TCP and QUIC sessions have drained.
func (b *Backend) CloseDirectConnections() {
	if b.direct != nil {
		b.direct.shutdown()
	}
}

// StopHealthChecks ends the checks that still run once the backend is retired.
func (b *Backend) StopHealthChecks() {
	if b.origins != nil {
		b.origins.stop()
		if b.origins.checks != nil {
			b.origins.checks.CloseIdleConnections()
		}
	}
}

// The longest matching segment prefix wins, independent of declaration order.
func (router *originRouter) poolFor(path string) *originPool {
	// Longer prefixes cannot match. Skipping them bounds the work for a long path.
	if len(path) > router.longest {
		path = path[:strings.LastIndexByte(path[:router.longest+1], '/')+1]
	}
	for path != "" {
		if pool := router.routes[path]; pool != nil {
			return pool
		}
		path = path[:max(0, strings.LastIndexByte(path, '/'))]
	}
	if pool := router.routes["/"]; pool != nil {
		return pool
	}
	return router.fallback
}

// RoundTrip selects an origin before dispatch. Once a request is handed to the
// transport it is never retried against a different origin, even on failure.
func (router *originRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	pool := router.poolFor(req.URL.Path)
	if pool == nil {
		// Unmatched path with a legacy single-origin fallback.
		resp, err := roundTrip(router.transport, req)
		return nameOrigin(req.URL.Host, resp, err)
	}
	ctx := req.Context()
	o, err := pool.pick(ctx, pool.start())
	if err != nil {
		// A RoundTripper must close the body even if no request was sent.
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	// ReverseProxy already cloned the client request. Only copy the
	// request and URL if this member changes the destination. Headers,
	// trailers and form data are read-only under the RoundTripper contract.
	out := req
	if req.URL.Scheme != o.target.Scheme || req.URL.Host != o.target.Host {
		out = req.WithContext(ctx)
		target := *req.URL
		target.Scheme, target.Host = o.target.Scheme, o.target.Host
		out.URL = &target
	}
	resp, err := roundTrip(router.transport, out)
	if err != nil {
		var upload clientBodyError
		var op *net.OpError
		if errors.As(err, &upload) {
			return nil, err // Says nothing about the origin.
		}
		if ctx.Err() == nil && refusedRequest(err) == 0 && err != errOtherCancelled {
			pool.markFailed(o, err, errors.As(err, &op) && op.Op == "dial")
		}
	}
	return nameOrigin(o.target.Host, resp, err)
}

// SingleOrigin is the transport of a backend without origin pools. Requests go to
// the RoundTripper that SetOriginTransport was given, or else to Go's default one.
type SingleOrigin struct{ http.RoundTripper }

func (s SingleOrigin) RoundTrip(req *http.Request) (*http.Response, error) {
	return roundTrip(s.RoundTripper, req)
}

// errOtherCancelled says nothing about the origin or the client of the request.
var errOtherCancelled = errors.New("the connection was closed because an earlier request on it was cancelled")

// maxRepeats is how often roundTrip repeats a request. Once is almost always enough.
const maxRepeats = 3

// roundTrip repeats a request that failed because another one was cancelled.
//
// Go's transport returns the connection of a response without a body to its pool
// shortly before it passes on the response. If the client of that response leaves
// in between, the transport closes the connection. A request that has already been
// sent on it then fails with the cancellation of the other one.
func roundTrip(t http.RoundTripper, req *http.Request) (*http.Response, error) {
	for repeats := 0; ; repeats++ {
		resp, err := t.RoundTrip(req)
		if err != context.Canceled || req.Context().Err() != nil {
			return resp, err
		}
		// The origin may have received it. So this follows Request.isReplayable of net/http.
		if repeats == maxRepeats || req.Body != nil && req.Body != http.NoBody ||
			!repeatable(req.Method) && req.Header["Idempotency-Key"] == nil && req.Header["X-Idempotency-Key"] == nil {
			return nil, errOtherCancelled
		}
	}
}

// repeatable reports whether Go's transport sends a request without a body again
// if a connection that was idle fails.
func repeatable(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

// nameOrigin adds the origin to an error, or to one that comes while reading
// the response. The backend has several, and the log should say which failed.
func nameOrigin(addr string, resp *http.Response, err error) (*http.Response, error) {
	if err != nil {
		return nil, originError{addr, err}
	}
	// A protocol upgrade requires the original bidirectional stream.
	if resp.Body != http.NoBody && resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body = originBody{resp.Body, addr}
	}
	return resp, nil
}

type originError struct {
	addr string
	error
}

func (e originError) Error() string { return "origin " + e.addr + ": " + e.error.Error() }
func (e originError) Unwrap() error { return e.error }

type originBody struct {
	io.ReadCloser
	addr string
}

func (b originBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	// ReverseProxy compares with these two.
	if err != nil && err != io.EOF && err != context.Canceled {
		err = originError{b.addr, err}
	}
	return n, err
}

// clientBody marks errors from reading the client's upload. A transport returns
// them in the same way as errors from the origin.
type clientBody struct {
	io.ReadCloser
	length  int64                           // as in http.Request.ContentLength
	failure atomic.Pointer[clientBodyError] // the last one, or nil
	closed  atomic.Bool

	reading sync.Mutex // held by Read
	read    int64
	ended   bool // by io.EOF
}

type clientBodyError struct{ error }

func (b *clientBody) Read(p []byte) (int, error) {
	b.reading.Lock()
	defer b.reading.Unlock()
	// Go's transport reads once more after the last byte. The origin may have
	// answered by then, and the server closes the body before it sends the answer.
	if b.ended {
		return 0, io.EOF
	}
	if b.closed.Load() {
		if failure := b.failure.Load(); failure != nil {
			return 0, *failure
		}
		return 0, http.ErrBodyReadAfterClose
	}
	n, err := b.ReadCloser.Read(p)
	b.read += int64(n)
	if err == http.ErrBodyReadAfterClose && b.read == b.length {
		err = io.EOF
	}
	if b.length >= 0 {
		// The servers check this, but a request hook can have replaced the body.
		if err == io.EOF && b.read < b.length {
			err = io.ErrUnexpectedEOF
		} else if b.read > b.length {
			err = http.ErrContentLength
		}
	}
	if err == io.EOF {
		b.ended = true
	}
	// A transport also ends a Read by closing the body when the origin fails.
	if err == nil || err == io.EOF || b.closed.Load() && b.failure.Load() == nil {
		return n, err
	}
	failure := clientBodyError{err}
	b.failure.Store(&failure)
	return n, failure
}

func (b *clientBody) Close() error {
	b.closed.Store(true)
	return b.ReadCloser.Close()
}

// end prevents further reads and reports whether the client's request has been read
// to its end. The servers set its trailers during the last Read.
func (b *clientBody) end() bool {
	b.closed.Store(true) // Before Go 1.27, ReverseProxy does not pass on that it closes the body.
	if !b.reading.TryLock() {
		return false
	}
	defer b.reading.Unlock()
	return b.ended
}

func (e clientBodyError) Unwrap() error { return e.error }

// markUpload tells a broken upload from a failed origin. An application's request
// hook can wrap the body, for example to limit its size, and the errors of its
// reader are not the origin's either. So this must come after the hooks.
func markUpload(r *http.Request) {
	if r.ContentLength != 0 && r.Body != nil && r.Body != http.NoBody {
		r.Body = &clientBody{ReadCloser: r.Body, length: r.ContentLength}
	}
}

// watchUpload is for an origin that responds before the client has sent all.
// When the client then breaks off its upload, the transport closes the connection
// to the origin, and reading the response fails, too.
func watchUpload(r *http.Request, resp *http.Response) {
	// A protocol upgrade requires the original bidirectional stream.
	if upload, ok := r.Body.(*clientBody); ok && resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body = uploadResponse{resp.Body, r, upload}
	}
}

type uploadResponse struct {
	io.ReadCloser
	r      *http.Request // the client's
	upload *clientBody
}

func (b uploadResponse) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == nil || err == io.EOF || err == context.Canceled {
		return n, err
	}
	cause := b.r.Context().Err()
	if failure := b.upload.failure.Load(); failure != nil {
		cause = *failure
	}
	if cause == nil {
		return n, err
	}
	logClientFailure(b.r, cause)
	return n, context.Canceled // ReverseProxy does not report this one.
}

func (pool *originPool) start() int {
	return int((pool.next.Add(1) - 1) % uint64(len(pool.members)))
}

// Dial itself is the health check for pass-through, so no probe data is
// introduced into a tunnel. Only pre-relay failures permit trying a peer. After
// a failed dial, a check shows whether the member is back, so that no client
// has to wait for another failure.
func (pool *originPool) dial(ctx context.Context) (net.Conn, error) {
	dialer := net.Dialer{Timeout: healthTimeout}
	start := pool.start()
	for range pool.members {
		o, err := pool.pick(ctx, start)
		if err != nil {
			return nil, err
		}
		conn, err := dialer.DialContext(ctx, "tcp", o.target.Host)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		pool.markFailed(o, err, true)
	}
	return nil, errNoHealthyOrigins
}

// markFailed sets the member aside. It is down if a dial failed. Any other error
// can also come from one broken URL, or from a connection that the origin closed
// while idle, and only makes the member suspect.
func (pool *originPool) markFailed(o *origin, err error, down bool) {
	pool.mu.Lock()
	if !down && !o.healthy {
		pool.mu.Unlock()
		return // Already set aside, and this tells nothing new.
	}
	o.healthy, o.suspect = false, !down
	o.until = time.Now().Add(healthInterval)
	report := down && !o.reported
	o.reported = o.reported || down
	pool.mu.Unlock()
	if report {
		o.log(err)
	}
}

// log reports that the member has become unavailable or, without an error, that
// it is back.
func (o *origin) log(err error) {
	if err != nil {
		zap.L().Warn("Origin is unavailable", zap.String("origin", o.target.Host), originErrorField(err))
	} else {
		zap.L().Info("Origin is available again", zap.String("origin", o.target.Host))
	}
}

// pick returns the first available member, counting from start. A request only
// waits for a health check if no member is known to be healthy. The wait needs a
// limit, because in a larger pool that is down, some check may always be running.
// It allows for two checks, as the first does not count if a request fails on the
// member in the meantime.
func (pool *originPool) pick(ctx context.Context, start int) (*origin, error) {
	var limit <-chan time.Time
	for {
		pool.mu.Lock()
		o, wait := pool.pickLocked(start)
		checked := pool.checked
		pool.mu.Unlock()
		if o != nil {
			return o, nil
		}
		if !wait {
			return nil, errNoHealthyOrigins
		}
		if limit == nil {
			limit = time.After(2 * healthTimeout)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-limit:
			return nil, errNoHealthyOrigins
		case <-checked:
		}
	}
}

// pickLocked returns nil if no member is known to be healthy, and whether to
// wait for a check. It starts a check of each member that it passes and whose
// last result has expired.
func (pool *originPool) pickLocked(start int) (picked *origin, wait bool) {
	now := time.Now()
	for i := range pool.members {
		o := pool.members[(start+i)%len(pool.members)]
		current := now.Before(o.until) || pool.tunnel && o.healthy
		if !current {
			pool.checkLocked(o)
		}
		if o.healthy && current {
			return o, false
		}
		// Prefer the others while it is checked, but do not wait. After a
		// longer pause, the old result says too little.
		if o.healthy && picked == nil && now.Sub(o.until) < healthInterval {
			picked = o
		}
	}
	if picked != nil {
		return picked, false
	}
	// Before giving up, check suspect members again before their time.
	for _, o := range pool.members {
		if o.suspect {
			pool.checkLocked(o)
		}
		wait = wait || o.checking
	}
	return nil, wait
}

// checkLocked starts a check in the background unless one is running.
func (pool *originPool) checkLocked(o *origin) {
	if o.checking {
		return
	}
	o.checking = true
	suspect := o.suspect
	go func() {
		transport := pool.router.transport
		if checks := pool.router.checks; checks != nil {
			transport = checks
		}
		err := o.probe(pool.router.ctx, transport)

		pool.mu.Lock()
		report := false
		// Keep failures reported by an in-flight request during the probe.
		// A suspect member is set aside already. Only a failed dial counts there.
		if suspect && o.suspect || !time.Now().Before(o.until) {
			o.healthy, o.suspect = err == nil, false
			o.until = time.Now().Add(healthInterval)
			// A retired router cancels its checks.
			report = o.reported == o.healthy && pool.router.ctx.Err() == nil
			o.reported = !o.healthy
		}
		o.checking = false
		close(pool.checked)
		pool.checked = make(chan struct{})
		pool.mu.Unlock()
		if report {
			o.log(err)
		}
	}()
}

// probe returns why the member cannot be used, if so.
func (o *origin) probe(parent context.Context, transport http.RoundTripper) (err error) {
	// If a client's request shares the connection of the check when the time is up, it
	// has to see the same as if another request was cancelled: see roundTrip.
	ctx, cancel := context.WithTimeoutCause(parent, healthTimeout, context.Canceled)
	defer cancel()
	// An embedding application's transport can panic. During a request, net/http
	// recovers from this. Here it would end the process.
	defer func() {
		if e := recover(); e != nil {
			zap.L().Error("Health check panicked", zap.String("origin", o.target.Host), zap.Any("panic", e), zap.Stack("stack"))
			err = fmt.Errorf("health check panicked: %v", e)
		}
	}()
	if o.healthPath == "" {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", o.target.Host)
		if err != nil {
			return err
		}
		conn.Close()
		return nil
	}

	target := o.target
	target.Path = o.healthPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return err
	}
	resp, err := roundTrip(transport, req)
	if err != nil {
		if err == context.Canceled {
			return ctx.Err() // not the cause from above
		}
		return err
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("health check got status %d", resp.StatusCode)
	}
	return nil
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
