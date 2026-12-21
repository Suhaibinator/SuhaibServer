package server

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
)

func rotateCertificate(t *testing.T, dir string, serial int64, roots *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		DNSNames:     []string{"reload.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	require.True(t, roots.AppendCertsFromPEM(certPEM))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cert.pem"), certPEM, 0600))
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600))
}

func TestReloadPreservesSessionsAndRotatesCertificate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	roots := x509.NewCertPool()
	rotateCertificate(t, dir, 1, roots)
	started, release := make(chan struct{}), make(chan struct{})
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		fmt.Fprint(w, "old")
	}))
	defer old.Close()
	fresh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "new") }))
	defer fresh.Close()
	writeConfig := func(origin *httptest.Server, extra string) {
		host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
		require.NoError(t, err)
		body := fmt.Sprintf(`CertsPath: %q
Backends:
  - Hostname: reload.test
    TerminateTLS: true
    TlsCertFile: cert.pem
    TlsKeyFile: key.pem
    OriginServer: %q
    OriginPort: %q
%s`, dir, host, port, extra)
		require.NoError(t, os.WriteFile(path, []byte(body), 0600))
	}
	writeConfig(old, "")
	cfg, err := config.LoadConfig(path)
	require.NoError(t, err)
	cfg, backends, err := prepareConfig(cfg)
	require.NoError(t, err)
	routes := newReloadableRoutes(newStaticRoutes(cfg, backends))
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	httpsLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, httpLn, httpsLn, routes, time.Second) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("serve did not stop")
		}
	}()

	dial := func(serial int64) *tls.Conn {
		t.Helper()
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", httpsLn.Addr().String(), &tls.Config{ServerName: "reload.test", RootCAs: roots})
		require.NoError(t, err)
		require.Equal(t, serial, c.ConnectionState().PeerCertificates[0].SerialNumber.Int64())
		require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
		return c
	}
	send := func(c *tls.Conn, path string) {
		t.Helper()
		_, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: reload.test\r\n\r\n", path)
		require.NoError(t, err)
	}
	expect := func(c *tls.Conn, want string) {
		t.Helper()
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		require.NoError(t, err)
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, want, string(data))
	}
	first := dial(1)
	defer first.Close()
	send(first, "/slow")
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("request did not reach first origin")
	}

	// Reject a port change and a broken certificate without publishing either.
	writeConfig(fresh, "HttpPort: 8080")
	require.ErrorContains(t, routes.reload(cfg, path), "restart")
	writeConfig(fresh, "")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "key.pem"), []byte("bad key"), 0600))
	require.Error(t, routes.reload(cfg, path))
	stillOld := dial(1)
	defer stillOld.Close()
	send(stillOld, "/")
	expect(stillOld, "old")

	rotateCertificate(t, dir, 2, roots)
	signals := make(chan os.Signal, 1)
	stop := routes.watch(ctx, cfg, path, signals)
	defer stop()
	signals <- syscall.SIGHUP
	require.Eventually(t, func() bool { return routes.GetBackend("reload.test") != backends["reload.test"] }, 3*time.Second, 5*time.Millisecond)
	next := dial(2)
	defer next.Close()
	send(next, "/")
	expect(next, "new")

	close(release)
	expect(first, "old")
	send(first, "/")
	expect(first, "old")
	require.NoError(t, first.Close())
	require.NoError(t, stillOld.Close())
	require.Eventually(t, func() bool {
		routes.mu.Lock()
		defer routes.mu.Unlock()
		return len(routes.refs) == 1
	}, 3*time.Second, 5*time.Millisecond)
}

func TestReusePortRequiresRestart(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		old := &Config{ReusePort: enabled}
		if err := checkRestartRequired(old, &Config{ReusePort: enabled}); err != nil {
			t.Fatalf("unchanged ReusePort: %v", err)
		}
		if err := checkRestartRequired(old, &Config{ReusePort: !enabled}); err == nil {
			t.Fatal("changed ReusePort without restart")
		}
	}
}
