package server

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReloadPreservesACME(t *testing.T) {
	dir := t.TempDir()
	cfg, backends, err := prepareConfig(&Config{Backends: []BackendConfig{{
		Hostname: "app.example.com", OriginServer: "localhost", OriginPort: "80",
		TerminateTLS: true, ACME: &ACMEConfig{AcceptTerms: true, CacheDir: dir},
	}}})
	require.NoError(t, err)
	original := backends["app.example.com"]
	defer original.StopACME()
	// A sentinel proves subsequent generations delegate to the original manager.
	identity := testIdentity(t, dir, "app.example.com", x509.ExtKeyUsageServerAuth)
	sentinel := &identity
	original.InboundTLSConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return sentinel, nil }
	routes := newReloadableRoutes(newStaticRoutes(cfg, backends))
	defer routes.shutdown(t.Context(), nil)
	path := filepath.Join(dir, "config.yaml")
	writeConfig := func(host, cache string) {
		t.Helper()
		data := fmt.Sprintf(`Backends:
  - Hostname: %q
    OriginServer: localhost
    OriginPort: "8080"
    TerminateTLS: true
    ACME:
      AcceptTerms: true
      CacheDir: %q
`, host, cache)
		require.NoError(t, os.WriteFile(path, []byte(data), 0600))
	}
	writeConfig("app.example.com", filepath.Join(dir, "changed"))
	require.ErrorContains(t, routes.reload(cfg, path), "restart")
	writeConfig("new.example.com", dir)
	require.ErrorContains(t, routes.reload(cfg, path), "restart")
	require.Same(t, original, routes.GetBackend("app.example.com"))
	writeConfig("APP.example.com", dir)
	require.NoError(t, routes.reload(cfg, path))
	next := routes.GetBackend("app.example.com")
	require.NotSame(t, original, next)
	require.Equal(t, "8080", next.OriginPort)
	cert, err := next.InboundTLSConfig.GetCertificate(&tls.ClientHelloInfo{})
	require.NoError(t, err)
	require.Same(t, sentinel, cert)

	// The certificate comes from the same source, so clients can resume sessions.
	sessions := tls.NewLRUClientSessionCache(1)
	resumed := func(cfg *tls.Config) bool {
		t.Helper()
		near, far := net.Pipe()
		defer near.Close()
		defer far.Close()
		go tls.Server(far, cfg).Write([]byte("x"))
		client := tls.Client(near, &tls.Config{InsecureSkipVerify: true, ServerName: "app.example.com", ClientSessionCache: sessions})
		_, err := client.Read(make([]byte, 1)) // the ticket comes before the data
		require.NoError(t, err)
		return client.ConnectionState().DidResume
	}
	before := next.InboundTLSConfig
	require.False(t, resumed(before))
	require.NoError(t, routes.reload(cfg, path))
	after := routes.GetBackend("app.example.com").InboundTLSConfig
	require.NotSame(t, before, after)
	require.True(t, resumed(after))
}
