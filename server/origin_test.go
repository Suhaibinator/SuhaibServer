package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/backend"
	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
)

func TestOriginResponseTimeout(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/silent" {
			<-r.Context().Done()
		}
		if r.URL.Path == "/ready" { // The limit is for requests, and checks have their own.
			time.Sleep(600 * time.Millisecond)
		}
	}))
	defer origin.Close()
	host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
	require.NoError(t, err)
	members := []OriginConfig{{OriginServer: host, OriginPort: port}}
	checked := []OriginConfig{{OriginServer: host, OriginPort: port, HealthCheckPath: "/ready"}}
	p := startConfigProxy(t, &Config{
		OriginResponseTimeout: Duration{Duration: 300 * time.Millisecond},
		Backends: []BackendConfig{
			{Hostname: "one.test", OriginServer: host, OriginPort: port},
			{Hostname: "direct.test", OriginServer: host, OriginPort: port, DirectHTTPMaxIdle: 8},
			{Hostname: "pool.test", OriginServer: host, OriginPort: port, Routes: []RouteConfig{{PathPrefix: "/", Origins: members}}},
			{Hostname: "checked.test", OriginServer: host, OriginPort: port, Routes: []RouteConfig{{PathPrefix: "/", Origins: checked}}},
		},
	})
	for _, b := range p.cfg.Backends {
		for _, proto := range []string{"h1", "h2", "h3"} {
			tr := p.transport(t, b.Hostname, proto)
			require.Equal(t, http.StatusOK, p.send(t, tr, b.Hostname, "GET", "/"), "%s %s", b.Hostname, proto)
			require.Equal(t, http.StatusGatewayTimeout, p.send(t, tr, b.Hostname, "GET", "/silent"), "%s %s", b.Hostname, proto)
			// The only member of the pool is suspect now, and still used.
			require.Equal(t, http.StatusOK, p.send(t, tr, b.Hostname, "GET", "/"), "%s %s", b.Hostname, proto)
		}
	}

	// The limit is off by default, and a reload can change it.
	require.Equal(t, 300*time.Millisecond, p.routes.current.transport.ResponseHeaderTimeout)
	cfg := *p.cfg
	cfg.OriginResponseTimeout = Duration{}
	next, built, err := prepareConfig(&cfg)
	require.NoError(t, err)
	require.Zero(t, newStaticRoutes(next, built).transport.ResponseHeaderTimeout)
}

// Plain-HTTP requests that go through a proxy name the client's Host as their
// destination, so the proxy of the environment is only for HTTPS origins.
func TestOriginEnvironmentProxy(t *testing.T) {
	// Go reads the environment once, so this needs a process of its own.
	const marker = "SUHAIBSERVER_TEST_ENVIRONMENT_PROXY"
	if os.Getenv(marker) == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.timeout=60s")
		cmd.Env = append(os.Environ(), marker+"=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		require.Contains(t, string(output), "PASS")
		return
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Host) })
	plain, secure := httptest.NewServer(handler), httptest.NewTLSServer(handler)
	defer plain.Close()
	defer secure.Close()
	origins := map[string]string{
		"app.internal:80":  plain.Listener.Addr().String(),
		"app.internal:443": secure.Listener.Addr().String(),
	}
	var tunnels atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "app.internal:443" {
			t.Errorf("the proxy was asked for %s %s", r.Method, r.RequestURI)
			http.Error(w, "from the proxy", http.StatusTeapot)
			return
		}
		tunnels.Add(1)
		up, err := net.Dial("tcp", origins[r.Host])
		if err != nil {
			t.Error(err)
			return
		}
		defer up.Close()
		w.WriteHeader(http.StatusOK)
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		go func() { _, _ = io.Copy(up, rw); up.Close() }()
		_, _ = io.Copy(conn, up)
	}))
	defer proxy.Close()
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY"} {
		t.Setenv(name, proxy.URL)
		t.Setenv(strings.ToLower(name), proxy.URL)
	}
	for _, name := range []string{"NO_PROXY", "REQUEST_METHOD"} {
		t.Setenv(name, "")
		t.Setenv(strings.ToLower(name), "")
	}

	// Go never uses a proxy for loopback addresses, so give the origins a name.
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "app.internal:443" {
			t.Error("connected to the HTTPS origin without the proxy")
		}
		if to, ok := origins[addr]; ok {
			addr = to
		}
		return new(net.Dialer).DialContext(ctx, network, addr)
	}
	base.TLSClientConfig = &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "example.com"}
	base.TLSClientConfig.RootCAs.AddCert(secure.Certificate())
	http.DefaultTransport = base

	pool := func(port, scheme string) []RouteConfig {
		return []RouteConfig{{PathPrefix: "/", Origins: []OriginConfig{{
			OriginServer: "app.internal", OriginPort: port, OriginScheme: scheme, HealthCheckPath: "/ready",
		}}}}
	}
	p := startConfigProxy(t, &Config{Backends: []BackendConfig{
		{Hostname: "one.test", OriginServer: "app.internal", OriginPort: "80"},
		{Hostname: "direct.test", OriginServer: "app.internal", OriginPort: "80", DirectHTTPMaxIdle: 8},
		{Hostname: "pool.test", OriginServer: "app.internal", OriginPort: "80", Routes: pool("80", "http")},
		{Hostname: "https.test", OriginServer: "app.internal", OriginPort: "443", OriginScheme: "https"},
		{Hostname: "https-pool.test", OriginServer: "app.internal", OriginPort: "443", OriginScheme: "https", Routes: pool("443", "https")},
	}})
	for _, b := range p.cfg.Backends {
		for _, proto := range []string{"h1", "h2", "h3"} {
			require.Equal(t, http.StatusOK, p.send(t, p.transport(t, b.Hostname, proto), b.Hostname, "GET", "/"), "%s %s", b.Hostname, proto)
		}
	}
	require.NotZero(t, tunnels.Load())
}

// A health check that still runs must not outlive the generation it is for.
func TestShutdownStopsHealthChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		checks, ended := make(chan struct{}, 1), make(chan error, 1)
		dir := t.TempDir()
		testIdentity(t, dir, "one.test", x509.ExtKeyUsageServerAuth)
		b, err := backend.NewBackendFromConfig(BackendConfig{
			Hostname: "one.test", TerminateTLS: true,
			TLSCertFile: filepath.Join(dir, "one.test.crt"), TLSKeyFile: filepath.Join(dir, "one.test.key"),
			Origins: []OriginConfig{{OriginServer: "origin", OriginPort: "80", HealthCheckPath: "/ready"}},
		}, config.BackendHookPlan{})
		require.NoError(t, err)
		b.SetOriginTransport(roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			checks <- struct{}{}
			<-r.Context().Done()
			ended <- r.Context().Err()
			return nil, r.Context().Err()
		}))
		ctx, cancel := context.WithCancel(t.Context())
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://one.test/", nil)
		req.URL = &url.URL{Scheme: "http", Host: "origin", Path: "/"}
		go func() { _, _ = b.ReverseProxy.Transport.RoundTrip(req) }()
		<-checks
		cancel() // The check goes on without the request.
		synctest.Wait()
		require.Empty(t, ended)
		routes := &staticRoutes{backends: map[string]*backend.Backend{"one.test": b}}
		start := time.Now()
		require.NoError(t, routes.shutdown(t.Context(), nil))
		require.ErrorIs(t, <-ended, context.Canceled)
		require.Zero(t, time.Since(start))
	})
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
