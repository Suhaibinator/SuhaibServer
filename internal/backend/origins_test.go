package backend

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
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

// Move past the cache interval without sleeping or touching a running probe.
func expireOrigins(pool *originPool) {
	for _, o := range pool.members {
		o.mu.Lock()
		o.until = time.Time{}
		o.mu.Unlock()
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
	o := newOriginPool([]config.OriginConfig{cfg}).members[0]
	results := make(chan bool, 16)
	for range cap(results) {
		go func() { results <- o.available(t.Context(), http.DefaultTransport) }()
	}
	for range cap(results) {
		require.True(t, <-results)
	}
	require.Equal(t, int32(1), checks.Load())
}
