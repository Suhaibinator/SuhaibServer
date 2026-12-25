package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/backend"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

type pipeListener chan net.Conn

func (l pipeListener) Accept() (net.Conn, error) {
	if c, ok := <-l; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}
func (l pipeListener) Close() error   { return nil }
func (l pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestPlainHTTPTimeouts(t *testing.T) {
	const request = " / HTTP/1.1\r\nHost: example.com\r\n"
	for _, tc := range []struct {
		name, send string
		read       bool
		want       time.Duration
	}{
		{"nothing", "", true, 10 * time.Second},
		{"unfinished header", "GET" + request, true, 10 * time.Second},
		{"unfinished body", "POST" + request + "Content-Length: 10\r\n\r\nabc", true, 10 * time.Second},
		{"unread response", "GET" + request + "\r\n", false, 10 * time.Second},
		{"idle", "GET" + request + "\r\n", true, 30 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				routes := newStaticRoutes(&Config{}, map[string]*backend.Backend{"example.com": {}})
				srv := newRedirectServer(routes, "443")
				closed := make(chan struct{})
				srv.ConnState = func(_ net.Conn, s http.ConnState) {
					if s == http.StateClosed {
						close(closed)
					}
				}
				ln := make(pipeListener)
				go func() { _ = srv.Serve(ln) }()
				defer close(ln)
				client, server := net.Pipe()
				defer client.Close()
				ln <- server
				start := time.Now()
				_, err := io.WriteString(client, tc.send)
				require.NoError(t, err)
				if tc.read {
					go func() { _, _ = io.Copy(io.Discard, client) }()
				}
				select {
				case <-closed:
				case <-time.After(time.Hour):
				}
				// net/http waits half a second for the client's end.
				require.InDelta(t, tc.want, time.Since(start), float64(time.Second))
			})
		})
	}
}

// The limits themselves are covered in internal/backend with fake time. These
// tests check that the settings apply to connections of every protocol.
func TestClientTimeoutSettings(t *testing.T) {
	ended := make(chan struct{}, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/endless" {
			return
		}
		buf := make([]byte, 64<<10)
		for {
			if _, err := w.Write(buf); err != nil {
				ended <- struct{}{}
				return
			}
		}
	}))
	t.Cleanup(origin.Close)
	host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
	require.NoError(t, err)
	p := startConfigProxy(t, &Config{
		ClientIdleTimeout:  Duration{Duration: 500 * time.Millisecond},
		ClientStallTimeout: Duration{Duration: 500 * time.Millisecond},
		Backends: []BackendConfig{
			{Hostname: "standard.test", OriginServer: host, OriginPort: port},
			{Hostname: "direct.test", OriginServer: host, OriginPort: port, DirectHTTPMaxIdle: 8},
		},
	})
	for _, host := range []string{"standard.test", "direct.test"} {
		for _, proto := range []string{"h1", "h2", "h3"} {
			t.Run(host+"/"+proto, func(t *testing.T) {
				tr := p.transport(t, host, proto)
				if tr, ok := tr.(*http3.Transport); ok {
					tr.QUICConfig = &quic.Config{MaxStreamReceiveWindow: 64 << 10, InitialStreamReceiveWindow: 64 << 10}
				}
				req, err := http.NewRequestWithContext(t.Context(), "GET", "https://"+p.secure+"/endless", nil)
				require.NoError(t, err)
				req.Host = host
				resp, err := tr.RoundTrip(req)
				require.NoError(t, err)
				defer resp.Body.Close()
				select {
				case <-ended:
				case <-time.After(30 * time.Second):
					t.Fatal("the response still holds its origin connection")
				}
				if proto == "h3" {
					return
				}

				alpn := map[string]string{"h1": "http/1.1", "h2": "h2"}[proto]
				conn, err := tls.Dial("tcp", p.secure, &tls.Config{RootCAs: p.roots, ServerName: host, NextProtos: []string{alpn}})
				require.NoError(t, err)
				defer conn.Close()
				require.NoError(t, conn.SetDeadline(time.Now().Add(8*time.Second))) // less than any header timeout
				if proto == "h1" {
					_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
				} else {
					_, err = io.WriteString(conn, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
				}
				require.NoError(t, err)
				_, err = io.Copy(io.Discard, conn)
				require.NoError(t, err, "the idle connection is still open")
			})
		}
	}
}

// A session ticket holds the client's certificate chain, so the ClientHello
// that resumes the session is much larger than the first one.
func TestDefaultMaxReadSizeAllowsResumption(t *testing.T) {
	dir := t.TempDir()
	type identity struct {
		cert *x509.Certificate
		key  *rsa.PrivateKey
	}
	issue := func(name string, ca bool, parent *identity) *identity {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		template := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{Country: []string{"US"}, Organization: []string{"Example Corporation"}, CommonName: name},
			NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
			DNSNames: []string{name}, BasicConstraintsValid: true, IsCA: ca,
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		}
		if parent == nil {
			parent = &identity{template, key}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent.cert, &key.PublicKey, parent.key)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return &identity{cert, key}
	}
	root := issue("Example Corporation Root CA", true, nil)
	issuer := issue("Example Corporation Client Issuing CA", true, root)
	client := issue("client.test", false, issuer)
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.cert.Raw})
	require.NoError(t, os.WriteFile(filepath.Join(dir, "root.crt"), rootPEM, 0o600))

	p := startConfigProxy(t, &Config{Backends: []BackendConfig{{
		Hostname: "one.test", MTLSEnabled: true, RootCAFile: filepath.Join(dir, "root.crt"),
	}}})
	cfg := &tls.Config{
		RootCAs: p.roots, ServerName: "one.test", ClientSessionCache: tls.NewLRUClientSessionCache(1),
		Certificates: []tls.Certificate{{Certificate: [][]byte{client.cert.Raw, issuer.cert.Raw}, PrivateKey: client.key}},
	}
	for i := range 3 {
		var hello int
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", p.secure)
		cancel()
		require.NoError(t, err)
		conn := tls.Client(firstWrite{raw, &hello}, cfg)
		_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n")
		require.NoError(t, err, "connection %d", i)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err, "connection %d with a ClientHello of %d bytes", i, hello)
		_, _ = io.Copy(io.Discard, resp.Body)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, i > 0, conn.ConnectionState().DidResume)
		if i > 0 {
			require.Greater(t, hello, 4096)
		}
		conn.Close()
	}
}

// firstWrite records the size of the ClientHello.
type firstWrite struct {
	net.Conn
	size *int
}

func (c firstWrite) Write(p []byte) (int, error) {
	if *c.size == 0 {
		*c.size = len(p)
	}
	return c.Conn.Write(p)
}

// The window itself is covered in internal/backend.
func TestHTTP2UploadWindowSetting(t *testing.T) {
	for _, direct := range []int{0, 8} {
		p := startPolicyProxy(t, nil, BackendConfig{Hostname: "www.test", DirectHTTPMaxIdle: direct})
		require.Equal(t, 4<<20, p.uploadWindow(t))

		cfg := *p.cfg
		path := filepath.Join(cfg.CertsPath, "config.json")
		reload := func(window int) error {
			cfg.HTTP2UploadWindow = window
			data, err := json.Marshal(cfg)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, data, 0600))
			return p.routes.reload(p.cfg, path)
		}
		require.NoError(t, reload(16<<20))
		require.Equal(t, 16<<20, p.uploadWindow(t))
		require.ErrorContains(t, reload(1000), "HTTP2UploadWindow")
		require.Equal(t, 16<<20, p.uploadWindow(t))
	}
}

// uploadWindow returns how much a new HTTP/2 connection to www.test may upload.
func (p *policyProxy) uploadWindow(t *testing.T) int {
	t.Helper()
	conn, err := tls.Dial("tcp", p.secure, &tls.Config{RootCAs: p.roots, ServerName: "www.test", NextProtos: []string{"h2"}})
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = io.WriteString(conn, http2.ClientPreface)
	require.NoError(t, err)
	framer := http2.NewFramer(conn, conn)
	require.NoError(t, framer.WriteSettings())
	for {
		frame, err := framer.ReadFrame()
		require.NoError(t, err)
		if update, ok := frame.(*http2.WindowUpdateFrame); ok && update.StreamID == 0 {
			return 65535 + int(update.Increment) // the initial window of every connection
		}
	}
}
