package backend

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
)

func originAt(t *testing.T, address string) config.OriginConfig {
	t.Helper()
	host, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	return config.OriginConfig{OriginServer: host, OriginPort: port}
}

func localOrigin(t *testing.T, handler http.HandlerFunc) config.OriginConfig {
	t.Helper()
	s := httptest.NewServer(handler)
	t.Cleanup(s.Close)
	return originAt(t, s.Listener.Addr().String())
}

func localHTTPBackend(t *testing.T, cfg config.BackendConfig) *Backend {
	t.Helper()
	cert, key, err := generateSelfSignedCert()
	require.NoError(t, err)
	dir := t.TempDir()
	cfg.TerminateTLS = true
	cfg.TLSCertFile, cfg.TLSKeyFile = dir+"/cert", dir+"/key"
	require.NoError(t, os.WriteFile(cfg.TLSCertFile, cert, 0600))
	require.NoError(t, os.WriteFile(cfg.TLSKeyFile, key, 0600))
	b, err := NewBackendFromConfig(cfg, config.BackendHookPlan{})
	require.NoError(t, err)
	return b
}

func TestOriginPathRoutingKeepAlive(t *testing.T) {
	named := func(name string) config.OriginConfig {
		return localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s %s", name, r.RequestURI)
		})
	}
	fallback := named("default")
	b := localHTTPBackend(t, config.BackendConfig{
		OriginServer: fallback.OriginServer, OriginPort: fallback.OriginPort,
		Routes: []config.RouteConfig{
			{PathPrefix: "/api", Origins: []config.OriginConfig{named("a"), named("b")}},
			{PathPrefix: "/api/v2", Origins: []config.OriginConfig{named("v2")}},
		},
	})
	warmOrigins(b.origins.routes["/api"])
	s := httptest.NewServer(b.ReverseProxy)
	defer s.Close()
	client := s.Client()
	client.Timeout = 3 * time.Second
	var first net.Conn
	for _, test := range []struct{ path, origin string }{
		{"/api", "a"},
		{"/api/v2/items?q=1", "v2"},
		{"/api/a%2Fb?a=1&a=2", "b"},
		{"/apiary", "default"},
		{"/api/next", "a"},
		{"/app", "default"},
	} {
		var current net.Conn
		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { current = info.Conn },
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL+test.path, nil)
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, test.origin+" "+test.path, string(body))
		if first == nil {
			first = current
		}
		require.Same(t, first, current)
	}
}

// Forget earlier results without sleeping or touching a running probe.
func expireOrigins(pool *originPool) {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	for _, o := range pool.members {
		o.until = time.Time{}
	}
}

// warmOrigins makes the rotation start with the first member. Without it, the
// first request takes whichever member passes its check first.
func warmOrigins(pool *originPool) {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	for _, o := range pool.members {
		o.healthy, o.until = true, time.Now().Add(time.Hour)
	}
}

func TestOriginPoolHealthAndRecovery(t *testing.T) {
	var readyA, readyB atomic.Bool
	checked := func(name string, ready *atomic.Bool) config.OriginConfig {
		cfg := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/ready" {
				if !ready.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
				}
				return
			}
			fmt.Fprint(w, name)
		})
		cfg.HealthCheckPath = "/ready"
		return cfg
	}
	b := localHTTPBackend(t, config.BackendConfig{Origins: []config.OriginConfig{
		checked("A", &readyA), checked("B", &readyB),
	}})
	check := func(status int, body string) {
		t.Helper()
		w := httptest.NewRecorder()
		b.ReverseProxy.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		require.Equal(t, status, w.Code)
		if status == http.StatusOK {
			require.Equal(t, body, w.Body.String())
		}
	}
	readyB.Store(true)
	check(200, "B")
	readyB.Store(false)
	expireOrigins(b.origins.fallback)
	check(502, "")
	readyA.Store(true)
	expireOrigins(b.origins.fallback)
	check(200, "A")
}

func TestOriginFailureDoesNotReplayPost(t *testing.T) {
	var writes atomic.Int32
	broken := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		writes.Add(1)
		panic(http.ErrAbortHandler)
	})
	other := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		writes.Add(1)
		w.WriteHeader(http.StatusCreated)
	})
	b := localHTTPBackend(t, config.BackendConfig{Origins: []config.OriginConfig{broken, other}})
	warmOrigins(b.origins.fallback)
	for i, status := range []int{502, 201, 201} {
		w := httptest.NewRecorder()
		b.ReverseProxy.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("data")))
		require.Equal(t, status, w.Code)
		require.Equal(t, int32(i+1), writes.Load())
	}
}

func TestOriginPoolTCPFailoverAndPinning(t *testing.T) {
	listen := func() *net.TCPListener {
		ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	first, second := listen(), listen()
	b, err := NewBackendFromConfig(config.BackendConfig{Origins: []config.OriginConfig{
		originAt(t, first.Addr().String()), originAt(t, second.Addr().String()),
	}}, config.BackendHookPlan{})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	connect := func(ln *net.TCPListener) (net.Conn, net.Conn) {
		client, incoming := net.Pipe()
		t.Cleanup(func() { client.Close() })
		go b.HandleContext(ctx, incoming, "example.com")
		require.NoError(t, ln.SetDeadline(deadline))
		server, err := ln.Accept()
		require.NoError(t, err)
		t.Cleanup(func() { server.Close() })
		require.NoError(t, server.SetDeadline(deadline))
		require.NoError(t, client.SetDeadline(deadline))
		return client, server
	}
	client, pinned := connect(first)
	connect(second)
	first.Close()
	connect(second) // failed dial to first, immediate failover to second
	_, err = client.Write([]byte("alive"))
	require.NoError(t, err)
	body := make([]byte, 5)
	_, err = io.ReadFull(pinned, body)
	require.NoError(t, err)
	require.Equal(t, "alive", string(body))
	second.Close()
	_, err = b.origins.fallback.dial(ctx)
	require.ErrorIs(t, err, errNoHealthyOrigins)
}

func TestOriginSharedProbe(t *testing.T) {
	var checks atomic.Int32
	cfg := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		checks.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	cfg.HealthCheckPath = "/ready"
	router := newOriginRouter(config.BackendConfig{TerminateTLS: true, Origins: []config.OriginConfig{cfg}})
	results := make(chan error, 16)
	for range cap(results) {
		go func() {
			_, err := router.fallback.pick(t.Context(), 0)
			results <- err
		}()
	}
	for range cap(results) {
		require.NoError(t, <-results)
	}
	require.Equal(t, int32(1), checks.Load())
}

// Requests to one URL whose handler crashes must not turn away other clients.
func TestBrokenURLLeavesPoolInService(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			panic(http.ErrAbortHandler)
		}
	}
	b := localHTTPBackend(t, config.BackendConfig{Origins: []config.OriginConfig{
		localOrigin(t, handler), localOrigin(t, handler),
	}})
	get := func(path string) int {
		w := httptest.NewRecorder()
		b.ReverseProxy.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w.Code
	}
	for range 3 {
		require.Equal(t, http.StatusBadGateway, get("/broken"))
		require.Equal(t, http.StatusBadGateway, get("/broken"))
		require.Equal(t, http.StatusOK, get("/"))
		require.Equal(t, http.StatusOK, get("/"))
	}
}

// A real transport must report a refused connection as a failed dial.
func TestDeadOriginIsNotSuspect(t *testing.T) {
	s := httptest.NewServer(http.NotFoundHandler())
	b := localHTTPBackend(t, config.BackendConfig{Origins: []config.OriginConfig{originAt(t, s.Listener.Addr().String())}})
	b.SetOriginTransport(&http.Transport{DisableKeepAlives: true})
	get := func() error {
		resp, err := b.origins.RoundTrip(httptest.NewRequest(http.MethodGet, "http://origin/", nil))
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	require.NoError(t, get())
	s.Close()
	require.ErrorIs(t, get(), syscall.ECONNREFUSED)
	require.False(t, b.origins.fallback.members[0].suspect)
	require.Equal(t, errNoHealthyOrigins, get())
}

// controlledOrigin is a pool with one member. The test decides how it answers.
type controlledOrigin struct {
	*originRouter
	check  func() int // status of the health check
	reply  error      // what a request fails with, if anything
	checks int
}

func newControlledOrigin() *controlledOrigin {
	c := &controlledOrigin{originRouter: newOriginRouter(config.BackendConfig{TerminateTLS: true, Origins: []config.OriginConfig{
		{OriginServer: "origin", OriginPort: "80", HealthCheckPath: "/ready"},
	}})}
	c.check = func() int { return http.StatusOK }
	c.transport = forwardTransport(func(r *http.Request) (*http.Response, error) {
		res := &http.Response{Request: r, Body: http.NoBody, StatusCode: http.StatusOK}
		if r.URL.Path == "/ready" {
			c.checks++
			res.StatusCode = c.check()
		} else if c.reply != nil {
			return nil, c.reply
		}
		return res, nil
	})
	return c
}

func (c *controlledOrigin) get() error {
	_, err := c.RoundTrip(httptest.NewRequest(http.MethodGet, "http://origin/", nil))
	return err
}

func TestOriginFailureRecovery(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("refused")}
	reset := &net.OpError{Op: "read", Net: "tcp", Err: errors.New("reset")}
	for _, tc := range []struct {
		name   string
		reply  error
		status int  // of checks after the failure
		wait   bool // whether the member stays aside
	}{
		{"reset", reset, http.StatusOK, false},
		{"closed", io.EOF, http.StatusOK, false},
		{"reset_then_unhealthy", reset, http.StatusServiceUnavailable, true},
		{"dial", refused, http.StatusOK, true},
		{"dial_wrapped", fmt.Errorf("transport: %w", refused), http.StatusOK, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newControlledOrigin()
				require.NoError(t, c.get())
				require.Equal(t, 1, c.checks)
				c.reply = tc.reply
				require.ErrorIs(t, c.get(), tc.reply)
				c.reply, c.check = nil, func() int { return tc.status }
				if tc.wait {
					require.ErrorIs(t, c.get(), errNoHealthyOrigins)
					checks := c.checks
					c.fallback.markFailed(c.fallback.members[0], io.EOF, false) // an older request ends
					time.Sleep(healthInterval - 1)
					require.ErrorIs(t, c.get(), errNoHealthyOrigins)
					require.Equal(t, checks, c.checks, "checked again before its time")
					time.Sleep(1)
					c.check = func() int { return http.StatusOK }
				}
				checks := c.checks
				require.NoError(t, c.get())
				require.NoError(t, c.get())
				require.Equal(t, checks+1, c.checks)
			})
		})
	}
}

// Every request that finds only a suspect member waits for the same check.
func TestSuspectOriginSharedCheck(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		meanwhile func(*originPool)
		want      error
	}{
		{"healthy", http.StatusOK, func(*originPool) {}, nil},
		{"unhealthy", http.StatusServiceUnavailable, func(*originPool) {}, errNoHealthyOrigins},
		{"older_request_fails", http.StatusOK, func(p *originPool) { p.markFailed(p.members[0], io.EOF, false) }, nil},
		{"dial_fails", http.StatusOK, func(p *originPool) { p.markFailed(p.members[0], net.ErrClosed, true) }, errNoHealthyOrigins},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newControlledOrigin()
				require.NoError(t, c.get())
				c.reply = io.EOF
				require.Error(t, c.get())
				c.reply = nil

				finish := make(chan struct{})
				c.check = func() int { <-finish; return tc.status }
				results := make(chan error, 8)
				for range cap(results) {
					go func() { results <- c.get() }()
				}
				synctest.Wait()
				require.Empty(t, results, "a request did not wait for the check")
				tc.meanwhile(c.fallback)
				close(finish)
				for range cap(results) {
					require.Equal(t, tc.want, <-results)
				}
				require.Equal(t, 2, c.checks)
			})
		})
	}
}

// An upload that the client breaks off or garbles fails in the transport like an
// origin error, but the origin did nothing wrong.
func TestFailedUploadLeavesOriginInService(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		origin := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if want := map[string]int{"http": 1, "https": 2}[scheme]; r.ProtoMajor != want {
				t.Errorf("request to %s origin used %s", scheme, r.Proto)
			}
			io.Copy(io.Discard, r.Body)
		}))
		if scheme == "https" {
			origin.EnableHTTP2 = true
			origin.StartTLS()
		} else {
			origin.Start()
		}
		t.Cleanup(origin.Close)
		cfg := originAt(t, origin.Listener.Addr().String())
		cfg.OriginScheme = scheme
		b := localHTTPBackend(t, config.BackendConfig{Origins: []config.OriginConfig{cfg}})
		b.SetOriginTransport(origin.Client().Transport)
		pool := b.origins.fallback
		tcp, udp, roots := serveLocalBackend(t, b)

		for proto, upload := range map[string]func(t *testing.T) int{
			"h1": func(t *testing.T) int {
				conn := dialDirectH1TLS(t, tcp, roots, "http/1.1")
				_, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: one.test\r\nTransfer-Encoding: chunked\r\n\r\nnot a chunk\r\n")
				require.NoError(t, err)
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				require.NoError(t, err)
				return resp.StatusCode
			},
			"h2": func(t *testing.T) int {
				c := newRawH2Client(t, tcp, roots)
				id := c.send(h2Req("POST", "/", [2]string{"content-length", "100"}), false)
				require.NoError(t, c.fr.WriteData(id, true, []byte("short")))
				return c.wait(id).status
			},
			"h3": func(t *testing.T) int {
				tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "one.test"}}
				defer tr.Close()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+udp, strings.NewReader("short"))
				require.NoError(t, err)
				req.ContentLength = 100
				resp, err := tr.RoundTrip(req)
				require.NoError(t, err)
				defer resp.Body.Close()
				return resp.StatusCode
			},
		} {
			t.Run(proto+"_to_"+scheme, func(t *testing.T) {
				expireOrigins(pool)
				require.Equal(t, http.StatusBadGateway, upload(t))
				pool.mu.Lock()
				defer pool.mu.Unlock()
				require.True(t, pool.members[0].healthy)
			})
		}
	}
}

// serveLocalBackend serves b over TLS on a TCP address and over QUIC on a UDP address.
func serveLocalBackend(t *testing.T, b *Backend) (tcp, udp string, roots *x509.CertPool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { pc.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go b.HandleContext(t.Context(), c, "one.test")
		}
	}()
	s := &http3.Server{Handler: b.HTTP3Handler(t.Context()), TLSConfig: http3.ConfigureTLSConfig(b.InboundTLSConfig.Clone()),
		ConnContext: func(ctx context.Context, _ *quic.Conn) context.Context {
			return context.WithValue(ctx, http.ServerContextKey, b) // as the server package does
		}}
	go s.Serve(pc)
	t.Cleanup(func() { s.Close() })
	pem, err := os.ReadFile(b.TLSCertFile)
	require.NoError(t, err)
	roots = x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(pem))
	return ln.Addr().String(), pc.LocalAddr().String(), roots
}

type uploadBody struct {
	io.Reader
	closed bool
}

func (b *uploadBody) Close() error { b.closed = true; return nil }

// Transports decide by the body's type and length how to frame and retry a
// request, so watching the body for errors must not hide either.
func TestForwardedBody(t *testing.T) {
	var got *http.Request
	b := forwardingBackend(t, func(r *http.Request) (*http.Response, error) {
		got = r
		if r.Body != nil {
			defer r.Body.Close()
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				return nil, err
			}
		}
		return &http.Response{Request: r, Body: http.NoBody, StatusCode: http.StatusOK}, nil
	})
	w := httptest.NewRecorder()
	b.serveHTTP(w, httptest.NewRequest(http.MethodPost, "/", nil))
	require.Equal(t, http.StatusOK, w.Code)
	require.Nil(t, got.Body)
	for _, removed := range []io.ReadCloser{nil, http.NoBody} { // A hook can do this.
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.Body, req.ContentLength = removed, 5
		w := httptest.NewRecorder()
		b.serveHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)
		require.Equal(t, removed, req.Body)
	}
	for _, length := range []int64{-1, 5} {
		body := &uploadBody{Reader: io.MultiReader(strings.NewReader("part"), iotest.ErrReader(io.ErrClosedPipe))}
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.Body, req.ContentLength = body, length
		w := httptest.NewRecorder()
		b.serveHTTP(w, req)
		require.Equal(t, http.StatusBadGateway, w.Code)
		require.Equal(t, length, got.ContentLength)
		// HTTP/2 transports can also return the error later, from the response body.
		_, err := req.Body.Read(make([]byte, 1))
		require.ErrorAs(t, err, new(clientBodyError))
		require.ErrorIs(t, err, io.ErrClosedPipe)
		require.NoError(t, req.Body.Close())
		require.True(t, body.closed)
	}
}

// uploadPaths returns a backend for each way to the origin: with net/http's
// transport, with the backend's own, and to a pool.
func uploadPaths(t *testing.T, origin config.OriginConfig) map[string]*Backend {
	t.Helper()
	backends := make(map[string]*Backend)
	for path, cfg := range map[string]config.BackendConfig{
		"standard": {OriginServer: origin.OriginServer, OriginPort: origin.OriginPort},
		"direct":   {OriginServer: origin.OriginServer, OriginPort: origin.OriginPort, DirectHTTPMaxIdle: 8},
		"pool":     {Origins: []config.OriginConfig{origin}},
	} {
		if path == "direct" && !supportsIdleCheck {
			continue
		}
		b := localHTTPBackend(t, cfg)
		tr := &http.Transport{DialContext: dialLoopback}
		b.SetOriginTransport(tr)
		require.Equal(t, path == "direct", b.direct != nil)
		t.Cleanup(tr.CloseIdleConnections)
		t.Cleanup(b.CloseDirectConnections)
		t.Cleanup(b.StopHealthChecks)
		backends[path] = b
	}
	return backends
}

func observeUploads(b *Backend) <-chan hooks.ResponseCtx {
	results := make(chan hooks.ResponseCtx, 1)
	b.hookPlan.Completion = []hooks.ResolvedHook{{Registration: hooks.Registration{
		Name: "observer", Kind: hooks.OnRequestCompleted,
		Handler: hooks.CompletionHook(func(_ context.Context, result hooks.ResponseCtx) error {
			results <- result
			return nil
		}),
	}}}
	return results
}

// A client's connection can time out during its upload. The origin was not slow
// then, so neither the client nor a completion hook must see a 504.
func TestUploadTimeoutIsNotSlowOrigin(t *testing.T) {
	origin := localOrigin(t, func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) })
	for path, b := range uploadPaths(t, origin) {
		t.Run(path, func(t *testing.T) {
			upload := func() int {
				w := httptest.NewRecorder()
				b.serveHTTP(w, httptest.NewRequest(http.MethodPost, "https://one.test/", iotest.ErrReader(&quic.IdleTimeoutError{})))
				return w.Code
			}
			require.Equal(t, http.StatusBadGateway, upload())
			results := observeUploads(b)
			require.Equal(t, http.StatusBadGateway, upload())
			result := <-results
			require.Equal(t, http.StatusBadGateway, result.Status)
			require.ErrorAs(t, result.Err, new(*quic.IdleTimeoutError))
		})
	}
}

// An application's request hook can put its own reader around the body, for
// example to limit the size or the time of an upload. When that ends the upload,
// the origin did nothing wrong either.
func TestUploadEndedByHook(t *testing.T) {
	origin := localOrigin(t, func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) })
	for _, observed := range []bool{false, true} {
		for path, b := range uploadPaths(t, origin) {
			reasons := make(chan error, 1)
			b.hookPlan.Request = []hooks.ResolvedHook{{Registration: hooks.Registration{
				Name: "limit", Kind: hooks.OnRequestReceived,
				Handler: hooks.RequestHook(func(_ context.Context, rc hooks.RequestCtx) error {
					reason := <-reasons
					end := iotest.ErrReader(reason)
					if reason == http.ErrContentLength {
						end = strings.NewReader("more than before")
					}
					rc.Req.Body = &uploadBody{Reader: io.MultiReader(io.LimitReader(rc.Req.Body, 3), end)}
					return nil
				}),
			}}}
			var results <-chan hooks.ResponseCtx
			if observed {
				results = observeUploads(b)
			}
			tcp, udp, roots := serveLocalBackend(t, b)
			cfg := &tls.Config{RootCAs: roots, ServerName: "one.test"}
			h1, h2 := &http.Transport{TLSClientConfig: cfg.Clone()}, &http.Transport{TLSClientConfig: cfg.Clone(), ForceAttemptHTTP2: true}
			h3 := &http3.Transport{TLSClientConfig: cfg.Clone()}
			t.Cleanup(h1.CloseIdleConnections)
			t.Cleanup(h2.CloseIdleConnections)
			t.Cleanup(func() { h3.Close() })
			for proto, client := range map[string]struct {
				http.RoundTripper
				addr string
			}{"HTTP/1.1": {h1, tcp}, "HTTP/2.0": {h2, tcp}, "HTTP/3.0": {h3, udp}} {
				t.Run(fmt.Sprintf("%s/%s/observed=%t", path, proto, observed), func(t *testing.T) {
					for reason, want := range map[error]error{
						&http.MaxBytesError{Limit: 3}: nil, os.ErrDeadlineExceeded: nil, io.EOF: io.ErrUnexpectedEOF, http.ErrContentLength: nil,
					} {
						if want == nil {
							want = reason
						}
						if b.origins != nil {
							warmOrigins(b.origins.fallback)
						}
						reasons <- reason
						req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+client.addr, strings.NewReader("too long"))
						require.NoError(t, err)
						resp, err := client.RoundTrip(req)
						require.NoError(t, err)
						resp.Body.Close()
						require.Equal(t, proto, resp.Proto)
						// The origin can answer before the proxy notices that the body is too long.
						answered := reason == http.ErrContentLength && resp.StatusCode == http.StatusOK
						if !answered {
							require.Equal(t, http.StatusBadGateway, resp.StatusCode, reason)
						}
						if observed {
							result := <-results
							require.Equal(t, resp.StatusCode, result.Status, reason)
							if !answered {
								require.ErrorIs(t, result.Err, want)
								require.ErrorAs(t, result.Err, new(clientBodyError))
							}
						}
						if b.origins != nil {
							pool := b.origins.fallback
							pool.mu.Lock()
							healthy := pool.members[0].healthy
							pool.mu.Unlock()
							require.True(t, healthy, "%v: the origin is set aside", reason)
						}
					}
				})
			}
		}
	}
}

// Once the completion hooks run, the body belongs to the server again.
func TestClientBodyEnd(t *testing.T) {
	for _, all := range []bool{true, false} {
		inner := &countedBody{Reader: strings.NewReader("body")}
		b := &clientBody{ReadCloser: inner, length: -1}
		want := http.ErrBodyReadAfterClose
		if all {
			_, err := io.ReadAll(b)
			require.NoError(t, err)
			want = io.EOF
		}
		require.Equal(t, all, b.end())
		reads := inner.reads
		_, err := b.Read(make([]byte, 1))
		require.ErrorIs(t, err, want)
		require.Equal(t, reads, inner.reads)
	}
}

type countedBody struct {
	io.Reader
	reads int
}

func (b *countedBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *countedBody) Close() error               { return nil }

// An upload that the server has closed early must not look complete to the origin.
func TestClosedUploadIsIncomplete(t *testing.T) {
	for _, length := range []int64{-1, 10} {
		done := false
		body := readerFunc(func(p []byte) (int, error) {
			if done {
				return 0, http.ErrBodyReadAfterClose
			}
			done = true
			return copy(p, "part"), nil
		})
		got, err := io.ReadAll(&clientBody{ReadCloser: io.NopCloser(body), length: length})
		require.Equal(t, "part", string(got))
		require.ErrorIs(t, err, http.ErrBodyReadAfterClose, "length %d", length)
	}
}

// Go's transport reads once more after the last byte of a body with a known
// length. By then, the origin may have answered and the server closed the body.
func TestUploadClosedAfterLastByte(t *testing.T) {
	for name, last := range map[string]error{"end with data": io.EOF, "end later": nil} {
		t.Run(name, func(t *testing.T) {
			answered, rest := make(chan struct{}), make(chan struct{})
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				_, _ = io.WriteString(w, "first ")
				_ = http.NewResponseController(w).Flush()
				<-rest
				_, _ = io.WriteString(w, "second")
			}))
			defer origin.Close()
			reads := 0
			body := readerFunc(func(p []byte) (int, error) {
				if reads++; reads == 1 {
					return copy(p, "body"), last
				}
				<-answered
				return 0, http.ErrBodyReadAfterClose
			})
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin.URL, &clientBody{ReadCloser: io.NopCloser(body), length: 4})
			require.NoError(t, err)
			req.ContentLength = 4
			resp, err := origin.Client().Transport.RoundTrip(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			close(answered)
			time.Sleep(50 * time.Millisecond) // for the transport to see the error
			close(rest)
			got, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, "first second", string(got))
		})
	}
}
