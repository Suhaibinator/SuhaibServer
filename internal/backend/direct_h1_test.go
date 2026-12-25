package backend

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

func startDirectH1Backend(t *testing.T, handler http.HandlerFunc, advertiseH3 bool) (*Backend, string, *x509.CertPool) {
	t.Helper()
	if !supportsIdleCheck {
		t.Skip("direct forwarding unavailable")
	}
	certPEM, keyPEM, err := generateSelfSignedCert()
	require.NoError(t, err)
	dir := t.TempDir()
	certFile := filepath.Join(dir, "edge.crt")
	keyFile := filepath.Join(dir, "edge.key")
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)

	origin := httptest.NewServer(handler)
	t.Cleanup(origin.Close)
	host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
	require.NoError(t, err)

	b, err := NewBackendFromConfig(config.BackendConfig{
		Hostname:          "one.test",
		TerminateTLS:      true,
		TLSCertFile:       certFile,
		TLSKeyFile:        keyFile,
		OriginServer:      host,
		OriginPort:        port,
		DirectHTTPMaxIdle: 8,
	}, config.BackendHookPlan{})
	require.NoError(t, err)
	routeOneTest(b)
	b.AdvertiseHTTP3 = advertiseH3
	tr := &http.Transport{DialContext: dialLoopback}
	b.SetOriginTransport(tr)
	t.Cleanup(tr.CloseIdleConnections)
	t.Cleanup(b.CloseDirectConnections)
	require.True(t, b.canServeDirectH1())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	connCtx, cancelConns := context.WithCancel(context.Background())
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = b.Shutdown(shutdownCtx)
		cancelConns()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = b.HandleContext(connCtx, c, "one.test") }()
		}
	}()
	return b, ln.Addr().String(), roots
}

func dialDirectH1TLS(t *testing.T, addr string, roots *x509.CertPool, alpn string) *tls.Conn {
	t.Helper()
	cfg := &tls.Config{
		RootCAs:    roots,
		ServerName: "one.test",
		NextProtos: []string{alpn},
	}
	raw, err := dialLoopback(t.Context(), "tcp", addr)
	require.NoError(t, err)
	c := tls.Client(raw, cfg)
	// Generous, because loopback on macOS can stall for several seconds.
	_ = raw.SetDeadline(time.Now().Add(30 * time.Second))
	require.NoError(t, c.Handshake())
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestDirectH1EndToEndAndReuse(t *testing.T) {
	largeBody := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
	_, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin-Peer", r.RemoteAddr)
		w.Header().Set("X-Seen-Proto", r.Header.Get("X-Forwarded-Proto"))
		w.Header().Set("X-Seen-XFF", r.Header.Get("X-Forwarded-For"))
		w.Header().Set("X-Seen-OrigIP", r.Header.Get("X-Original-Remote-Ip"))
		switch r.URL.Path {
		case "/large":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(largeBody)))
			_, _ = w.Write(largeBody)
		case "/empty":
			w.WriteHeader(http.StatusNoContent)
		case "/nodate":
			w.Header()["Date"] = nil
			w.Header().Set("Content-Length", "2")
			_, _ = io.WriteString(w, "ok")
		default:
			body := "reply:" + r.URL.RequestURI()
			w.Header().Set("X-Request-Id", r.URL.Query().Get("id"))
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, body)
			}
		}
	}, true)

	conn := dialDirectH1TLS(t, addr, roots, "http/1.1")
	rd := bufio.NewReader(conn)

	// 1. Multiple varied GETs reuse the same origin socket and override spoofed headers.
	var peer string
	for i := range 5 {
		req := fmt.Sprintf("GET /item/%d?id=req-%d HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\nX-Forwarded-Proto: http\r\nX-Original-Remote-Ip: 10.0.0.1\r\n\r\n", i, i)
		_, err := io.WriteString(conn, req)
		require.NoError(t, err)
		resp, err := http.ReadResponse(rd, nil)
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, resp.Body.Close())
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, fmt.Sprintf("reply:/item/%d?id=req-%d", i, i), string(body))
		require.Equal(t, fmt.Sprintf("req-%d", i), resp.Header.Get("X-Request-Id"))
		require.Equal(t, "https", resp.Header.Get("X-Seen-Proto"))
		require.Equal(t, "127.0.0.1", resp.Header.Get("X-Seen-XFF"))
		require.Equal(t, "127.0.0.1", resp.Header.Get("X-Seen-OrigIP"))
		require.Contains(t, resp.Header.Get("Alt-Svc"), "h3=")
		if i == 0 {
			peer = resp.Header.Get("X-Origin-Peer")
			require.NotEmpty(t, peer)
		} else {
			require.Equal(t, peer, resp.Header.Get("X-Origin-Peer"))
		}
	}

	// 2. HEAD preserves Content-Length without reading body bytes and keeps reuse intact.
	_, err := io.WriteString(conn, "HEAD /head?id=h1 HTTP/1.1\r\nHost: one.test\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(rd, &http.Request{Method: http.MethodHead})
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Empty(t, body)
	require.Greater(t, resp.ContentLength, int64(0))
	require.Equal(t, peer, resp.Header.Get("X-Origin-Peer"))

	// 3. 204 No Content.
	_, err = io.WriteString(conn, "GET /empty HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	resp, err = http.ReadResponse(rd, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	require.NoError(t, resp.Body.Close())

	// 4. Origin omits Date -> proxy supplies valid Date header.
	_, err = io.WriteString(conn, "GET /nodate HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	resp, err = http.ReadResponse(rd, nil)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "ok", string(body))
	require.NotEmpty(t, resp.Header.Get("Date"))

	// 5. 64 KiB streaming response.
	_, err = io.WriteString(conn, "GET /large HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	resp, err = http.ReadResponse(rd, nil)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, largeBody, body)
	require.Equal(t, peer, resp.Header.Get("X-Origin-Peer"))
}

func TestDirectH1SlowOriginResponses(t *testing.T) {
	var calls atomic.Int32
	_, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/hints-chunked":
			w.Header().Set("Link", "</app.css>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Del("Link")
			w.Header().Set("Trailer", "X-End")
			_, _ = io.WriteString(w, "chunked-body")
			w.Header().Set("X-End", "done")
		case "/hop":
			w.Header().Set("Connection", "X-Private")
			w.Header().Set("X-Private", "secret")
			w.Header().Set("Content-Length", "4")
			_, _ = io.WriteString(w, "safe")
		case "/eof":
			hj, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			c, _, err := hj.Hijack()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\neof-body")
			_ = c.Close()
		case "/after":
			w.Header().Set("Content-Length", "2")
			_, _ = io.WriteString(w, "ok")
		}
	}, false)

	conn := dialDirectH1TLS(t, addr, roots, "http/1.1")
	rd := bufio.NewReader(conn)

	// 1. 103 Early Hints + chunked + Trailer (read both 103 and 200 off the wire).
	_, err := io.WriteString(conn, "GET /hints-chunked HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	hint, err := http.ReadResponse(rd, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusEarlyHints, hint.StatusCode)
	require.Equal(t, "</app.css>; rel=preload", hint.Header.Get("Link"))
	resp, err := http.ReadResponse(rd, nil)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "chunked-body", string(body))
	require.Equal(t, "done", resp.Trailer.Get("X-End"))

	// 2. Hop-by-hop headers listed in Connection are stripped.
	_, err = io.WriteString(conn, "GET /hop HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	resp, err = http.ReadResponse(rd, nil)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "safe", string(body))
	require.Empty(t, resp.Header.Get("Connection"))
	require.Empty(t, resp.Header.Get("X-Private"))

	// 3. EOF-delimited origin response streamed as chunked so client stays connected.
	_, err = io.WriteString(conn, "GET /eof HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	resp, err = http.ReadResponse(rd, nil)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "eof-body", string(body))

	// 4. Subsequent fast GET succeeds on the same TLS connection.
	_, err = io.WriteString(conn, "GET /after HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	resp, err = http.ReadResponse(rd, nil)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "ok", string(body))
	require.Equal(t, int32(4), calls.Load(), "must never replay origin requests")
}

func TestDirectH1FallbackAndHTTP2Handoff(t *testing.T) {
	_, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Method", r.Method)
		w.Header().Set("X-Host", r.Host)
		reply := r.Method + ":" + r.URL.Path + ":" + string(body)
		w.Header().Set("Content-Length", strconv.Itoa(len(reply)))
		_, _ = io.WriteString(w, reply)
	}, true)

	// 1. Fast GET followed by POST fallback on the same TLS connection.
	conn := dialDirectH1TLS(t, addr, roots, "http/1.1")
	rd := bufio.NewReader(conn)
	_, err := io.WriteString(conn, "GET /fast HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(rd, nil)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "GET:/fast:", string(body))

	_, err = io.WriteString(conn, "POST /upload HTTP/1.1\r\nHost: one.test\r\nContent-Length: 6\r\n\r\nupload")
	require.NoError(t, err)
	resp, err = http.ReadResponse(rd, nil)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "POST:/upload:upload", string(body))

	// Subsequent GET after fallback still works cleanly.
	_, err = io.WriteString(conn, "GET /after-post HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	resp, err = http.ReadResponse(rd, nil)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "GET:/after-post:", string(body))

	// 2. Malformed request falls back to net/http and gets 400 Bad Request.
	badConn := dialDirectH1TLS(t, addr, roots, "http/1.1")
	badRD := bufio.NewReader(badConn)
	_, err = io.WriteString(badConn, "GET / HTTP/1.1\r\nHost : one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	resp, err = http.ReadResponse(badRD, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	_ = resp.Body.Close()

	// 3. Oversized (> 4 KiB) header falls back to net/http and succeeds.
	bigConn := dialDirectH1TLS(t, addr, roots, "http/1.1")
	bigRD := bufio.NewReader(bigConn)
	_, err = io.WriteString(bigConn, "GET /big HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\nX-Big: "+strings.Repeat("a", 5000)+"\r\n\r\n")
	require.NoError(t, err)
	resp, err = http.ReadResponse(bigRD, nil)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "GET:/big:", string(body))

	// 3b. HTTP/1.0 without Host falls back to net/http and preserves r.TLS.ServerName.
	h10Conn := dialDirectH1TLS(t, addr, roots, "http/1.1")
	h10RD := bufio.NewReader(h10Conn)
	_, err = io.WriteString(h10Conn, "GET /h10 HTTP/1.0\r\n\r\n")
	require.NoError(t, err)
	resp, err = http.ReadResponse(h10RD, nil)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "one.test", resp.Header.Get("X-Host"))
	require.Equal(t, "GET:/h10:", string(body))

	// 4. ALPN h2 on the same listener is served by the direct HTTP/2 loop.
	h2Conn := dialDirectH1TLS(t, addr, roots, "h2")
	require.Equal(t, "h2", h2Conn.ConnectionState().NegotiatedProtocol)
	cc, err := (&http2.Transport{}).NewClientConn(h2Conn)
	require.NoError(t, err)
	defer cc.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://one.test/h2-fast", nil)
	require.NoError(t, err)
	req.Header.Set("Accept-Encoding", "identity")
	resp, err = cc.RoundTrip(req)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "HTTP/2.0", resp.Proto)
	require.Equal(t, "GET:/h2-fast:", string(body))
	require.Contains(t, resp.Header.Get("Alt-Svc"), "h3=")
}

func TestDirectH1GracefulAndForcedShutdown(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	b, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			started <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Length", "2")
		_, _ = io.WriteString(w, "ok")
	}, false)

	// Idle connection should be closed immediately when Shutdown starts.
	idleConn := dialDirectH1TLS(t, addr, roots, "http/1.1")
	idleRD := bufio.NewReader(idleConn)
	_, err := io.WriteString(idleConn, "GET /warm HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(idleRD, nil)
	require.NoError(t, err)
	_, _ = io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())

	// Active connection holds an in-flight request while Shutdown drains.
	activeConn := dialDirectH1TLS(t, addr, roots, "http/1.1")
	activeRD := bufio.NewReader(activeConn)
	_, err = io.WriteString(activeConn, "GET /slow HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	<-started

	shutdownErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		shutdownErr <- b.Shutdown(ctx)
	}()

	// Idle connection closes immediately while active request is still running.
	_, err = idleRD.ReadByte()
	require.Error(t, err)

	// Release active request and verify Shutdown completes cleanly.
	close(release)
	resp, err = http.ReadResponse(activeRD, nil)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "ok", string(body))
	require.NoError(t, <-shutdownErr)

	// Late handoff returns ErrServerClosed.
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	require.True(t, errors.Is(b.Handle(left, "one.test"), http.ErrServerClosed))
}

func TestDirectH1OriginRetryBadGatewayAndTruncated(t *testing.T) {
	var attempts atomic.Int32
	_, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/warm":
			w.Header().Set("Content-Length", "5")
			_, _ = io.WriteString(w, "ready")
		case "/flaky":
			if attempts.Add(1) == 1 {
				c, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = c.Close()
				}
				return
			}
			w.Header().Set("Content-Length", "7")
			_, _ = io.WriteString(w, "retried")
		case "/truncate":
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
				_ = c.Close()
			}
		}
	}, false)

	conn := dialDirectH1TLS(t, addr, roots, "http/1.1")
	rd := bufio.NewReader(conn)

	// Warm idle origin connection.
	_, err := io.WriteString(conn, "GET /warm HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(rd, nil)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "ready", string(body))

	// Idle socket closes before sending response bytes -> retries once and succeeds.
	_, err = io.WriteString(conn, "GET /flaky HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	resp, err = http.ReadResponse(rd, nil)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "retried", string(body))
	require.Equal(t, int32(2), attempts.Load())

	// Truncated origin body closes client connection so client detects short read.
	_, err = io.WriteString(conn, "GET /truncate HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	resp, err = http.ReadResponse(rd, nil)
	require.NoError(t, err)
	_, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

func TestDirectH1PipelinedFastThenFallback(t *testing.T) {
	_, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		reply := r.Method + ":" + r.URL.Path + ":" + string(body)
		w.Header().Set("Content-Length", strconv.Itoa(len(reply)))
		_, _ = io.WriteString(w, reply)
	}, false)

	conn := dialDirectH1TLS(t, addr, roots, "http/1.1")
	rd := bufio.NewReader(conn)

	// Send two pipelined requests in a single write: a fast GET followed by a POST fallback.
	_, err := io.WriteString(conn,
		"GET /one HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n"+
			"POST /two HTTP/1.1\r\nHost: one.test\r\nContent-Length: 4\r\n\r\ndata")
	require.NoError(t, err)

	r1, err := http.ReadResponse(rd, nil)
	require.NoError(t, err)
	b1, err := io.ReadAll(r1.Body)
	require.NoError(t, r1.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "GET:/one:", string(b1))

	r2, err := http.ReadResponse(rd, nil)
	require.NoError(t, err)
	b2, err := io.ReadAll(r2.Body)
	require.NoError(t, r2.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "POST:/two:data", string(b2))
}

func TestDirectH1ForcedShutdown(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	defer close(release)
	b, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}, false)

	// Stalled raw TCP connection (never sends TLS ClientHello).
	stalledRaw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	require.NoError(t, err)
	defer stalledRaw.Close()

	// Stalled active HTTP/1.1 request.
	conn := dialDirectH1TLS(t, addr, roots, "http/1.1")
	_, err = io.WriteString(conn, "GET /stall HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err = b.Shutdown(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}
