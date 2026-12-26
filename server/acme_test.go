package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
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

// A certificate authority can make autocert wait for minutes, and autocert does not
// notice that the client has gone. The grace period must still end.
func TestShutdownWhileWaitingForCertificate(t *testing.T) {
	asked := make(chan struct{}, 100)
	defer func(old http.RoundTripper) { http.DefaultTransport = old }(http.DefaultTransport)
	busy := &http.Transport{DialContext: (&net.Dialer{}).DialContext} // so that the direct path is possible
	busy.RegisterProtocol("https", roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		asked <- struct{}{}
		return &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {"3600"}}, Body: http.NoBody, Request: r}, nil
	}))
	http.DefaultTransport = busy
	for _, name := range []string{"tcp", "tcp-direct", "h3"} {
		t.Run(name, func(t *testing.T) {
			directIdle := 0
			if name == "tcp-direct" {
				directIdle = 8
			}
			plain, secure := lifecycleListener(t), lifecycleListener(t)
			listeners := []net.Listener{plain, secure}
			listen := func(string, string) (net.Listener, error) {
				ln := listeners[0]
				listeners = listeners[1:]
				return ln, nil
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- run(ctx, &Config{HTTP3: true, Backends: []BackendConfig{{
					Hostname: "app.example.com", OriginServer: "127.0.0.1", OriginPort: "80", DirectHTTPMaxIdle: directIdle,
					TerminateTLS: true, ACME: &ACMEConfig{AcceptTerms: true, CacheDir: t.TempDir()},
				}}}, listen, 200*time.Millisecond)
			}()
			conn, err := net.Dial("tcp", plain.Addr().String())
			require.NoError(t, err)
			_, err = io.WriteString(conn, "GET / HTTP/1.0\r\n\r\n")
			require.NoError(t, err)
			_, err = conn.Read(make([]byte, 1)) // It answers once UDP has been bound.
			require.NoError(t, err)
			conn.Close()

			for len(asked) > 0 {
				<-asked // by the server before
			}
			client, leave := context.WithCancel(t.Context())
			defer leave()
			cfg := &tls.Config{ServerName: "app.example.com", NextProtos: []string{"h3"}}
			go func() {
				if name == "h3" {
					_, _ = quic.DialAddr(client, secure.Addr().String(), cfg, nil)
				} else {
					cfg.NextProtos = nil
					_, _ = (&tls.Dialer{Config: cfg}).DialContext(client, "tcp", secure.Addr().String())
				}
			}()
			select {
			case <-asked:
			case <-time.After(5 * time.Second):
				t.Fatal("the server does not ask for a certificate")
			}
			cancel()
			leave()
			select {
			case err := <-done:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(5 * time.Second):
				t.Fatal("still running")
			}
		})
	}
}
