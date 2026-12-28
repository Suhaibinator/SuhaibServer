package server

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/backend"
	"github.com/stretchr/testify/require"
)

func TestOriginPoolSharedAndRetired(t *testing.T) {
	t.Run("HTTP", func(t *testing.T) { testOriginPool(t, "http", 1) })
	t.Run("HTTPS", func(t *testing.T) { testOriginPool(t, "https", 2) })
}

func testOriginPool(t *testing.T, scheme string, wantProto int) {
	var opened, closed, requests atomic.Int32
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != wantProto {
			t.Errorf("origin protocol = %s, want HTTP/%d", r.Proto, wantProto)
		}
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	origin.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			opened.Add(1)
		case http.StateClosed:
			closed.Add(1)
		}
	}
	if scheme == "https" {
		origin.EnableHTTP2 = true
		origin.StartTLS()
	} else {
		origin.Start()
	}
	defer origin.Close()
	host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
	require.NoError(t, err)
	dir := t.TempDir()
	rotateCertificate(t, dir, 1, x509.NewCertPool())
	single := BackendConfig{
		Hostname: "single.test", OriginServer: host, OriginPort: port, OriginScheme: scheme,
		TerminateTLS: true, TLSCertFile: "cert.pem", TLSKeyFile: "key.pem",
	}
	routed := single
	routed.Hostname = "routed.test"
	routed.Routes = []RouteConfig{{PathPrefix: "/api", Origins: []OriginConfig{{
		OriginServer: host, OriginPort: port, OriginScheme: scheme, HealthCheckPath: "/health",
	}}}}
	cfg, backends, err := prepareConfig(&Config{CertsPath: dir, Backends: []BackendConfig{single, routed}})
	require.NoError(t, err)
	base := http.DefaultTransport.(*http.Transport)
	total, perHost := base.MaxIdleConns, base.MaxIdleConnsPerHost
	http.DefaultTransport = struct{ http.RoundTripper }{base} // as an application may do
	_, custom, err := prepareConfig(cfg)
	if err == nil {
		newStaticRoutes(cfg, custom)
	}
	http.DefaultTransport = base
	require.NoError(t, err)
	require.IsType(t, backend.SingleOrigin{}, custom[single.Hostname].ReverseProxy.Transport)
	initial := newStaticRoutes(cfg, backends)
	require.NotSame(t, base, initial.transport)
	require.Same(t, initial.transport, backends[single.Hostname].ReverseProxy.Transport.(backend.SingleOrigin).RoundTripper)
	require.Equal(t, 256, initial.transport.MaxIdleConns)
	require.Equal(t, 128, initial.transport.MaxIdleConnsPerHost)
	require.Equal(t, base.ForceAttemptHTTP2, initial.transport.ForceAttemptHTTP2)
	routes := newReloadableRoutes(initial)
	// Trust only the local HTTPS fixture on each fresh transport before use.
	trustOrigin := func() {
		if scheme == "https" {
			routes.current.transport.TLSClientConfig = origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		}
	}
	trustOrigin()
	get := func(name, path string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		w := httptest.NewRecorder()
		routes.GetBackend(name).ReverseProxy.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil))
		require.Equal(t, http.StatusNoContent, w.Code)
	}

	// The single host, unmatched fallback, health check and routed request
	// must all reach the origin on one connection.
	get(single.Hostname, "/")
	get(routed.Hostname, "/")
	get(routed.Hostname, "/api")
	require.Equal(t, int32(4), requests.Load())
	require.Equal(t, int32(1), opened.Load())

	path := filepath.Join(dir, "config.yaml")
	data := fmt.Sprintf(`CertsPath: %q
MaxIdleConns: 20
MaxIdleConnsPerHost: 8
Backends:
  - Hostname: single.test
    TerminateTLS: true
    TlsCertFile: cert.pem
    TlsKeyFile: key.pem
    OriginServer: %q
    OriginPort: %q
    OriginScheme: %q
`, dir, host, port, scheme)
	require.NoError(t, os.WriteFile(path, []byte(data), 0600))
	require.NoError(t, routes.reload(cfg, path))
	trustOrigin()
	require.Eventually(t, func() bool { return closed.Load() == 1 }, 3*time.Second, 5*time.Millisecond)
	require.NotSame(t, initial.transport, routes.current.transport)
	require.Equal(t, 20, routes.current.transport.MaxIdleConns)
	require.Equal(t, 8, routes.current.transport.MaxIdleConnsPerHost)
	require.Equal(t, total, base.MaxIdleConns)
	require.Equal(t, perHost, base.MaxIdleConnsPerHost)
	get(single.Hostname, "/")
	require.Equal(t, int32(2), opened.Load())
	require.NoError(t, routes.shutdown(t.Context(), nil))
	require.Eventually(t, func() bool { return closed.Load() == 2 }, 3*time.Second, 5*time.Millisecond)
}
