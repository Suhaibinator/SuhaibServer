package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"testing"
	"text/template"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/stretchr/testify/require"
)

// Each peer has a distinct, directly trusted certificate valid only for this test.
func testIdentity(t *testing.T, dir, name string, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
	require.NoError(t, os.WriteFile(filepath.Join(dir, name+".crt"), certPEM, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, name+".key"), keyPEM, 0600))
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func TestProxyEndToEnd(t *testing.T) {
	dir := t.TempDir()
	api := testIdentity(t, dir, "api.example.test", x509.ExtKeyUsageServerAuth)
	tunnel := testIdentity(t, dir, "tunnel.example.test", x509.ExtKeyUsageServerAuth)
	client := testIdentity(t, dir, "client.test", x509.ExtKeyUsageClientAuth)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "origin ", r.RequestURI)
	}))
	t.Cleanup(origin.Close)
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/offline" {
			panic(http.ErrAbortHandler) // disconnect before sending headers
		}
		fmt.Fprint(w, "admin pool ", r.RequestURI)
	}))
	t.Cleanup(admin.Close)
	tlsOrigin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "tunnel ", r.TLS.ServerName)
	}))
	tlsOrigin.TLS = &tls.Config{Certificates: []tls.Certificate{tunnel}}
	tlsOrigin.StartTLS()
	t.Cleanup(tlsOrigin.Close)

	completed := registerTestHooks(t)
	cfg := startTestProxy(t, dir, origin.Listener, admin.Listener, tlsOrigin.Listener)

	// Preserve DNS names in SNI and Host while routing all traffic to loopback.
	roots := x509.NewCertPool()
	roots.AddCert(api.Leaf)
	roots.AddCert(tunnel.Leaf)
	newClient := func(certs ...tls.Certificate) *http.Client {
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: certs},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
			},
		}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{
			Transport:     transport,
			Timeout:       5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	anonymous := newClient()
	base := "https://api.example.test:" + cfg.HttpsPort
	t.Run("redirect", func(t *testing.T) {
		resp, err := anonymous.Get("http://api.example.test:" + cfg.HttpPort + "/a%20b?x=1")
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusMovedPermanently, resp.StatusCode)
		require.Equal(t, base+"/a%20b?x=1", resp.Header.Get("Location"))
	})
	t.Run("wildcard pass-through", func(t *testing.T) {
		body, _ := proxyGet(t, anonymous, "https://tunnel.example.test:"+cfg.HttpsPort+"/", http.StatusOK)
		require.Equal(t, "tunnel tunnel.example.test", body)
	})
	t.Run("exact host and per-request mTLS on one connection", func(t *testing.T) {
		body, _ := proxyGet(t, anonymous, base+"/public", http.StatusOK)
		require.Equal(t, "origin /public", body)
		for _, path := range []string{"/admin", "/public?token=yes"} {
			_, reused := proxyGet(t, anonymous, base+path, http.StatusUnauthorized)
			require.True(t, reused, "connection was replaced for %s", path)
		}
	})
	t.Run("client identity and hook lifecycle", func(t *testing.T) {
		signed := newClient(client)
		body, _ := proxyGet(t, signed, base+"/public?token=yes", http.StatusOK)
		require.Equal(t, "origin /public?token=yes", body)
		for _, tc := range []struct {
			path   string
			status int
		}{
			{"/admin", http.StatusOK},
			{"/admin/offline", http.StatusBadGateway},
		} {
			body, reused := proxyGet(t, signed, base+tc.path, tc.status)
			if tc.status == http.StatusOK {
				require.True(t, reused)
				require.Equal(t, "admin pool /admin", body)
			}
			select {
			case rc := <-completed:
				require.Equal(t, tc.path, rc.ReqCtx.Path)
				require.Equal(t, fmt.Sprintf("%x", sha256.Sum256(client.Certificate[0])), rc.ReqCtx.Meta["fingerprint"])
				require.Equal(t, tc.status, rc.Status)
				require.Equal(t, tc.status == http.StatusBadGateway, rc.Err != nil)
			case <-time.After(5 * time.Second):
				t.Fatalf("missing completion hook for %s", tc.path)
			}
		}
	})
}

func registerTestHooks(t *testing.T) <-chan hooks.ResponseCtx {
	t.Helper()
	t.Cleanup(hooks.ResetRegistryForTesting)
	completed := make(chan hooks.ResponseCtx, 4)
	require.NoError(t, hooks.Register(hooks.Registration{
		Name: "identify", Kind: hooks.OnRequestReceived,
		Handler: hooks.RequestHook(func(_ context.Context, rc hooks.RequestCtx) error {
			if rc.ClientCert == nil {
				return fmt.Errorf("missing client identity")
			}
			rc.Meta["fingerprint"] = rc.ClientCert.Fingerprint
			return nil
		}),
	}))
	require.NoError(t, hooks.Register(hooks.Registration{
		Name: "record", Kind: hooks.OnRequestCompleted,
		Handler: hooks.CompletionHook(func(_ context.Context, rc hooks.ResponseCtx) error {
			select {
			case completed <- rc:
			default:
				t.Error("unexpected extra completion hooks")
			}
			return nil
		}),
	}))
	return completed
}

func startTestProxy(t *testing.T, dir string, origin, admin, tunnel net.Listener) *config.Config {
	t.Helper()
	// Keep both sockets bound while rendering the fixture so no other test can
	// claim the ports between discovering their numbers and serving traffic.
	bind := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	plain, secure := bind(), bind()
	port := func(ln net.Listener) int { return ln.Addr().(*net.TCPAddr).Port }
	fixture, err := template.ParseFiles("testdata/proxy.yaml.tmpl")
	require.NoError(t, err)
	file, err := os.Create(filepath.Join(dir, "config.yaml"))
	require.NoError(t, err)
	err = fixture.Execute(file, map[string]any{
		"Certs":  dir,
		"HTTP":   port(plain),
		"HTTPS":  port(secure),
		"Origin": port(origin),
		"Admin":  port(admin),
		"Tunnel": port(tunnel),
	})
	require.NoError(t, file.Close())
	require.NoError(t, err)
	cfg, err := config.LoadConfig(file.Name())
	require.NoError(t, err)
	listen := func(network, address string) (net.Listener, error) {
		switch address {
		case ":" + cfg.HttpPort:
			return plain, nil
		case ":" + cfg.HttpsPort:
			return secure, nil
		}
		return nil, fmt.Errorf("unexpected listen address %q", address)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfg, listen, time.Second) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(5 * time.Second):
			t.Error("server failed to shut down within 5s")
		}
	})
	return cfg
}

func proxyGet(t *testing.T, client *http.Client, url string, status int) (body string, reused bool) {
	t.Helper()
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), trace), "GET", url, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, status, resp.StatusCode, "%s returned %s", url, data)
	return string(data), reused
}
