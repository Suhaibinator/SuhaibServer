package backend

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/internal/proxy_router"
	"github.com/stretchr/testify/require"
)

func tunnelPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer ln.Close()
	deadline := time.Now().Add(5 * time.Second)
	require.NoError(t, ln.SetDeadline(deadline))
	a, err := net.DialTimeout("tcp4", ln.Addr().String(), 5*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { a.Close() })
	b, err := ln.AcceptTCP()
	require.NoError(t, err)
	t.Cleanup(func() { b.Close() })
	require.NoError(t, a.SetDeadline(deadline))
	require.NoError(t, b.SetDeadline(deadline))
	return a.(*net.TCPConn), b
}

func waitForTunnel(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("tunnel did not exit")
		return nil
	}
}

// Record full deadline resets without waiting ten seconds for the proxy's
// initial write deadline to expire.
type tunnelConn struct {
	*net.TCPConn
	cleared bool
}

func (c *tunnelConn) SetDeadline(deadline time.Time) error {
	c.cleared = deadline.IsZero()
	return c.TCPConn.SetDeadline(deadline)
}

func TestProxyTunnelOutlivesSniffTimeout(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.URL.Path)
	}))
	defer origin.Close()
	host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
	require.NoError(t, err)
	const timeout = 150 * time.Millisecond
	proxy := NewProxy(proxy_router.SniSniffer{MaxReadSize: 16384, Timeout: timeout},
		map[string]*Backend{"example.com": {OriginServer: host, OriginPort: port}}, nil)

	client, accepted := tunnelPair(t)
	inbound := &tunnelConn{TCPConn: accepted}
	done := make(chan error, 1)
	go func() {
		proxy.HandleConnectionContext(t.Context(), inbound)
		done <- nil
	}()

	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	conn := tls.Client(client, &tls.Config{RootCAs: roots, ServerName: "example.com"})
	reader := bufio.NewReader(conn)
	request := func(path string) {
		t.Helper()
		_, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: example.com\r\n\r\n", path)
		require.NoError(t, err)
		response, err := http.ReadResponse(reader, nil)
		require.NoError(t, err)
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		require.Equal(t, path, string(body))
	}

	request("/before")
	time.Sleep(timeout + 10*time.Millisecond)
	request("/after")
	require.NoError(t, conn.Close())
	require.NoError(t, waitForTunnel(t, done))
	require.True(t, inbound.cleared, "both handshake deadlines must be cleared")
}

func TestProxyStalledSniff(t *testing.T) {
	for _, mode := range []string{"timeout", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			timeout := 100 * time.Millisecond
			if mode == "cancel" {
				timeout = time.Minute
			}
			proxy := NewProxy(proxy_router.SniSniffer{MaxReadSize: 16384, Timeout: timeout}, nil, nil)
			client, accepted := net.Pipe()
			defer client.Close()
			defer accepted.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				proxy.HandleConnectionContext(ctx, accepted)
				done <- nil
			}()
			require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
			_, err := client.Write([]byte{0x16})
			require.NoError(t, err)
			if mode == "cancel" {
				cancel()
			}
			require.NoError(t, waitForTunnel(t, done))
			_, err = client.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
		})
	}
}

func TestTCPSpliceOptIn(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		b, err := NewBackendFromConfig(config.BackendConfig{
			OriginServer: "localhost", OriginPort: "443", TCPSplice: enabled,
		}, config.BackendHookPlan{})
		require.NoError(t, err)
		client, inbound := net.Pipe()
		conn := b.replayConn(inbound, nil)
		_, writerTo := conn.(io.WriterTo)
		_, readerFrom := conn.(io.ReaderFrom)
		require.Equal(t, enabled, writerTo)
		require.Equal(t, enabled, readerFrom)
		client.Close()
		conn.Close()
	}
}

func TestRelayTCPHalfClose(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("splice=%t", enabled), func(t *testing.T) {
			testRelayTCPHalfClose(t, &Backend{TCPSplice: enabled})
		})
	}
}

func testRelayTCPHalfClose(t *testing.T, backend *Backend) {
	for _, first := range []string{"client", "origin"} {
		t.Run(first, func(t *testing.T) {
			client, inbound := tunnelPair(t)
			origin, outbound := tunnelPair(t)
			done := make(chan error, 1)
			go func() {
				done <- relayTCP(t.Context(), backend.replayConn(inbound, []byte("prefix")), outbound)
			}()

			sendAndFinish := func(src, dst *net.TCPConn, message string) {
				t.Helper()
				_, err := io.WriteString(src, message)
				require.NoError(t, err)
				require.NoError(t, src.CloseWrite())
				data, err := io.ReadAll(dst)
				require.NoError(t, err)
				if dst == origin {
					message = "prefix" + message
				}
				require.Equal(t, message, string(data))
			}
			a, b := client, origin
			if first == "origin" {
				a, b = b, a
			}
			sendAndFinish(a, b, "message")
			sendAndFinish(b, a, "final response")
			require.NoError(t, waitForTunnel(t, done))
		})
	}
}

type failedTunnelReader struct {
	net.Conn
	err error
}

func (r failedTunnelReader) Read([]byte) (int, error) { return 0, r.err }

func TestRelayTCPInterruptsBlockedPeer(t *testing.T) {
	for _, mode := range []string{"cancel", "copy error", "no half-close"} {
		t.Run(mode, func(t *testing.T) {
			client, inbound := net.Pipe()
			defer client.Close()
			origin, outbound := net.Pipe()
			defer origin.Close()
			require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
			require.NoError(t, origin.SetDeadline(time.Now().Add(5*time.Second)))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var want error
			if mode == "copy error" {
				want = errors.New("read failed")
				inbound = failedTunnelReader{inbound, want}
			}
			done := make(chan error, 1)
			go func() {
				done <- relayTCP(ctx, proxy_router.NewPeekedConn(inbound, nil), outbound)
			}()
			switch mode {
			case "cancel":
				cancel()
				want = context.Canceled
			case "no half-close":
				origin.Close()
			}
			require.ErrorIs(t, waitForTunnel(t, done), want)
			_, err := client.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
			if mode != "no half-close" {
				_, err = origin.Read(make([]byte, 1))
				require.ErrorIs(t, err, io.EOF)
			}
		})
	}
}

func TestTunnelCanceledBeforeDial(t *testing.T) {
	client, inbound := net.Pipe()
	defer client.Close()
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, tunnelTCPContext(ctx, inbound, "127.0.0.1:0"), context.Canceled)
	_, err := client.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
}

func TestRelayTCPCancellationAfterReplay(t *testing.T) {
	client, inbound := tunnelPair(t)
	origin, outbound := tunnelPair(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- relayTCP(ctx, proxy_router.NewPeekedConn(inbound, []byte("hello ")).WithSplice(), outbound)
	}()
	_, err := client.Write([]byte("world"))
	require.NoError(t, err)
	buf := make([]byte, len("hello world"))
	_, err = io.ReadFull(origin, buf)
	require.NoError(t, err)
	require.Equal(t, "hello world", string(buf))

	cancel()
	require.ErrorIs(t, waitForTunnel(t, done), context.Canceled)
	for _, peer := range []*net.TCPConn{client, origin} {
		_, err := peer.Read(buf)
		require.ErrorIs(t, err, io.EOF)
	}
}
