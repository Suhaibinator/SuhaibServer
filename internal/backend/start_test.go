package backend

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
)

// backendOptions configures startBackend. The zero value is a backend that
// serves its requests directly.
type backendOptions struct {
	standard  bool                    // without DirectHTTPMaxIdle
	http3     bool                    // advertise it
	policy    *directPolicy           // must keep the backend off the direct path
	transport *http.Transport         // to the origin, instead of one that uses dialLoopback
	wrapConn  func(net.Conn) net.Conn // client connections, below TLS
	window    int                     // HTTP2UploadWindow
}

// directPolicy is what the direct path does not implement.
type directPolicy struct {
	mtls       bool
	mtlsPolicy *config.MTLSPolicy
	hooks      config.BackendHookPlan
	metrics    bool
}

// startBackend serves one.test over TLS in front of the origin at host and port.
func startBackend(t *testing.T, host, port string, o backendOptions) (*Backend, string, *x509.CertPool) {
	t.Helper()
	certFile, keyFile, roots := writeTestCert(t)
	cfg := config.BackendConfig{
		Hostname: "one.test", TerminateTLS: true, TLSCertFile: certFile, TLSKeyFile: keyFile,
		OriginServer: host, OriginPort: port,
	}
	if !o.standard {
		if !supportsIdleCheck {
			t.Skip("direct forwarding unavailable")
		}
		cfg.DirectHTTPMaxIdle = 8
	}
	var policy directPolicy
	if o.policy != nil {
		policy = *o.policy
	}
	if policy.mtls {
		cfg.MTLSEnabled, cfg.MTLSPolicy, cfg.RootCAFile = true, policy.mtlsPolicy, certFile
	}
	b, err := NewBackendFromConfig(cfg, policy.hooks)
	require.NoError(t, err)
	routeOneTest(b)
	b.AdvertiseHTTP3 = o.http3
	b.HTTP2UploadWindow = o.window
	tr := o.transport
	if tr == nil {
		tr = &http.Transport{DialContext: dialLoopback}
	}
	tr.DisableCompression = true // like the server's, or nothing is served directly
	b.SetOriginTransport(tr)
	if policy.metrics {
		b.metrics = &Metrics{}
	}
	if o.policy == nil {
		require.Equal(t, !o.standard, b.servesDirectly())
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		_ = ln.Close()
		sctx, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer stop()
		_ = b.Shutdown(sctx)
		cancel()
		tr.CloseIdleConnections()
		b.CloseDirectConnections()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if o.wrapConn != nil {
				c = o.wrapConn(c)
			}
			go func() { _ = b.HandleContext(ctx, c, "one.test") }()
		}
	}()
	return b, ln.Addr().String(), roots
}

// startBackendFor starts a backend together with an origin that runs handler.
func startBackendFor(t *testing.T, handler http.HandlerFunc, o backendOptions) (*Backend, string, *x509.CertPool) {
	t.Helper()
	origin := localOrigin(t, handler)
	return startBackend(t, origin.OriginServer, origin.OriginPort, o)
}

// writeTestCert creates a certificate that roots accept for one.test.
func writeTestCert(t *testing.T) (certFile, keyFile string, roots *x509.CertPool) {
	t.Helper()
	cert, key, err := generateSelfSignedCert()
	require.NoError(t, err)
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "edge.crt"), filepath.Join(dir, "edge.key")
	require.NoError(t, os.WriteFile(certFile, cert, 0o600))
	require.NoError(t, os.WriteFile(keyFile, key, 0o600))
	roots = x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(cert))
	return certFile, keyFile, roots
}
