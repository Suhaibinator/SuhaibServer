package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

const protocolHost = "api.example.test"

// Exercise real client and origin protocols independently. Each client uses
// one TLS connection so a reconnect cannot hide broken keep-alive handling.
func TestHTTPVersions(t *testing.T) {
	dir := t.TempDir()
	serverCert := testIdentity(t, dir, protocolHost, x509.ExtKeyUsageServerAuth)
	clientCert := testIdentity(t, dir, "client.test", x509.ExtKeyUsageClientAuth)
	roots := x509.NewCertPool()
	roots.AddCert(serverCert.Leaf)

	t.Cleanup(hooks.ResetRegistryForTesting)
	require.NoError(t, hooks.Register(hooks.Registration{
		Name: "protocol", Kind: hooks.OnRequestReceived,
		Handler: hooks.RequestHook(func(_ context.Context, rc hooks.RequestCtx) error {
			rc.Req.Header.Set("X-Client-Protocol", rc.Req.Proto)
			rc.Req.Header.Set("X-Client-Host", rc.Host)
			return nil
		}),
	}))

	for _, upstream := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run("origin "+upstream, func(t *testing.T) {
			addr := startProtocolProxy(t, dir, upstream)
			for _, tc := range []struct{ proto, alpn string }{
				{"HTTP/1.0", ""}, {"HTTP/1.1", "http/1.1"}, {"HTTP/2.0", "h2"}, {"HTTP/3.0", "h3"},
			} {
				t.Run("client "+tc.proto, func(t *testing.T) {
					for _, signed := range []bool{false, true} {
						cfg := &tls.Config{RootCAs: roots, ServerName: protocolHost}
						if signed {
							cfg.Certificates = []tls.Certificate{clientCert}
						}
						if tc.alpn != "" {
							cfg.NextProtos = []string{tc.alpn}
						}
						exerciseProtocol(t, addr, cfg, tc.proto, tc.alpn, upstream, signed)
					}
				})
			}
		})
	}
}

func exerciseProtocol(t *testing.T, addr string, cfg *tls.Config, proto, alpn, upstream string, signed bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var conn *tls.Conn
	var reader *bufio.Reader
	var streams http.RoundTripper
	if proto == "HTTP/3.0" {
		c, err := quic.DialAddr(ctx, addr, cfg, nil)
		require.NoError(t, err)
		defer c.CloseWithError(0, "")
		require.Equal(t, alpn, c.ConnectionState().TLS.NegotiatedProtocol)
		streams = (&http3.Transport{}).NewClientConn(c)
	} else {
		var err error
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
		require.NoError(t, err)
		defer conn.Close()
		require.Equal(t, alpn, conn.ConnectionState().NegotiatedProtocol)
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		if proto == "HTTP/2.0" {
			h2, err := (&http2.Transport{}).NewClientConn(conn)
			require.NoError(t, err)
			defer h2.Close()
			streams = h2
		} else {
			reader = bufio.NewReader(conn)
		}
	}

	const payload = "hello"
	for _, path := range []string{"/public?q=1", "/secure", "/last"} {
		var resp *http.Response
		var err error
		host := protocolHost
		last := path == "/last"
		switch proto {
		case "HTTP/1.0":
			// Host is optional and persistence is opt-in. The final request
			// supplies its own authority and returns to close-by-default.
			headers := "Connection: keep-alive\r\n"
			if last {
				host += ":8443"
				headers = "Host: " + host + "\r\n"
			}
			_, err = fmt.Fprintf(conn, "POST %s HTTP/1.0\r\n%sContent-Length: %d\r\n\r\n%s", path, headers, len(payload), payload)
			require.NoError(t, err)
			resp, err = http.ReadResponse(reader, nil)
		case "HTTP/1.1", "HTTP/2.0", "HTTP/3.0":
			req, reqErr := http.NewRequestWithContext(ctx, "POST", "https://"+host+path, strings.NewReader(payload))
			require.NoError(t, reqErr)
			if streams != nil {
				resp, err = streams.RoundTrip(req)
			} else {
				req.Close = last
				require.NoError(t, req.Write(conn))
				resp, err = http.ReadResponse(reader, req)
			}
		}
		require.NoError(t, err)
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, proto, resp.Proto)
		require.Equal(t, last && streams == nil, resp.Close)
		if path == "/secure" && !signed {
			require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
			continue
		}
		require.Equal(t, http.StatusCreated, resp.StatusCode, "%s", data)
		require.Equal(t, upstream, resp.Header.Get("X-Origin-Protocol"))
		require.Equal(t, proto, resp.Header.Get("X-Client-Protocol"))
		require.Equal(t, host, resp.Header.Get("X-Client-Host"))
		require.Equal(t, "POST https "+host+path+" "+payload, string(data))
	}
	if streams == nil {
		_, err := reader.ReadByte()
		require.ErrorIs(t, err, io.EOF)
	}
}

func startProtocolProxy(t *testing.T, dir, upstream string) string {
	t.Helper()
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin-Protocol", r.Proto)
		w.Header().Set("X-Client-Protocol", r.Header.Get("X-Client-Protocol"))
		w.Header().Set("X-Client-Host", r.Header.Get("X-Client-Host"))
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, "%s %s %s%s %s", r.Method, r.Header.Get("X-Forwarded-Proto"), r.Host, r.RequestURI, body)
	}))
	scheme := "http"
	if upstream == "HTTP/2.0" {
		scheme = "https"
		origin.EnableHTTP2 = true
		origin.StartTLS()
	} else {
		origin.Start()
	}
	t.Cleanup(origin.Close)
	host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
	require.NoError(t, err)
	cfg, backends, err := prepareConfig(&Config{
		CertsPath: dir, HTTP3: true,
		Hooks: []HookConfig{{Name: "protocol", Kind: hooks.OnRequestReceived}},
		Backends: []BackendConfig{{
			Hostname: "*.example.test", TerminateTLS: true,
			TLSCertFile: protocolHost + ".crt", TLSKeyFile: protocolHost + ".key",
			MTLSEnabled: true, RootCAFile: "client.test.crt",
			MTLSPolicy:   &MTLSPolicy{Paths: []string{"/secure"}},
			OriginServer: host, OriginPort: port, OriginScheme: scheme,
			Hooks: BackendHooks{OnRequestReceived: []string{"protocol"}},
		}},
	})
	require.NoError(t, err)
	routes := newStaticRoutes(cfg, backends)
	if origin.EnableHTTP2 {
		// Trust only the local origin and retain normal protocol negotiation.
		roots := x509.NewCertPool()
		roots.AddCert(origin.Certificate())
		routes.transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	plain, secure := lifecycleListener(t), lifecycleListener(t)
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	go func() { done <- serve(ctx, plain, secure, routes, time.Second) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(5 * time.Second):
			t.Error("proxy did not stop")
		}
	})
	// A subtest may run only the QUIC case. Wait for the server to bind UDP.
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://" + plain.Addr().String())
	require.NoError(t, err)
	resp.Body.Close()
	return secure.Addr().String()
}
