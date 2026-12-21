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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
)

func startTLSBackendMode(t *testing.T, handler http.HandlerFunc, directMaxIdle int, advertiseH3 bool) (*Backend, string, *x509.CertPool) {
	t.Helper()
	if directMaxIdle > 0 && !supportsIdleCheck {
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
		DirectHTTPMaxIdle: directMaxIdle,
	}, config.BackendHookPlan{})
	require.NoError(t, err)
	b.AdvertiseHTTP3 = advertiseH3
	tr := &http.Transport{DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext}
	b.SetOriginTransport(tr)
	t.Cleanup(tr.CloseIdleConnections)
	t.Cleanup(b.CloseDirectConnections)
	if directMaxIdle > 0 {
		require.True(t, b.canServeDirectH1())
	} else {
		require.False(t, b.canServeDirectH1())
	}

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

// TestPR61HeadThenGet verifies that a failed HEAD request (502 Bad Gateway)
// never writes body bytes onto the connection, keeping a subsequent GET framed.
func TestPR61HeadThenGet(t *testing.T) {
	_, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = c.Close()
			}
			return
		}
		w.Header().Set("Content-Length", "2")
		_, _ = io.WriteString(w, "ok")
	}, false)

	c := dialDirectH1TLS(t, addr, roots, "http/1.1")
	rd := bufio.NewReader(c)
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		_, err := io.WriteString(c, method+" / HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
		require.NoError(t, err)
		resp, err := http.ReadResponse(rd, &http.Request{Method: method})
		require.NoError(t, err, method)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, resp.Body.Close())
		require.NoError(t, err, method)
		if method == http.MethodHead {
			require.Equal(t, http.StatusBadGateway, resp.StatusCode)
			require.Empty(t, body)
		} else {
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, "ok", string(body))
		}
	}
}

// TestPR61Stream verifies that ordinary chunked responses (ContentLength < 0,
// e.g. application/x-ndjson) flush headers and each chunk as the origin flushes.
func TestPR61Stream(t *testing.T) {
	ready, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	_, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = io.WriteString(w, "1\n")
		w.(http.Flusher).Flush()
		close(ready)
		<-release
		_, _ = io.WriteString(w, "2\n")
	}, false)

	c := dialDirectH1TLS(t, addr, roots, "http/1.1")
	rd := bufio.NewReader(c)
	_, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("origin not reached")
	}

	require.NoError(t, c.SetReadDeadline(time.Now().Add(900*time.Millisecond)))
	resp, err := http.ReadResponse(rd, nil)
	require.NoError(t, err, "headers after origin flush")
	defer resp.Body.Close()
	bodyRD := bufio.NewReader(resp.Body)
	line, err := bodyRD.ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "1\n", line)
}

// TestPR61Disconnect verifies that a client closing its TLS connection while
// waiting on a slow origin promptly aborts the origin request.
func TestPR61Disconnect(t *testing.T) {
	ready, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(release)
	_, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		close(ready)
		select {
		case <-r.Context().Done():
			close(done)
		case <-release:
		}
	}, false)

	c := dialDirectH1TLS(t, addr, roots, "http/1.1")
	_, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("origin not reached")
	}
	require.NoError(t, c.Close())
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("origin still working after client disconnected")
	}
}

// TestDirectH1DisconnectMidStreamAndPipelinedProbe verifies two additional
// client-probe scenarios:
//  1. Client disconnects while an origin is streaming a chunked response.
//  2. Client pipelines a second request while the first slow request has an
//     active disconnect probe — the probed byte must not be lost or corrupt
//     the second request.
func TestDirectH1DisconnectMidStreamAndPipelinedProbe(t *testing.T) {
	streamReady, streamDone, streamRelease := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(streamRelease)
	slowEntered, slowRelease := make(chan struct{}), make(chan struct{})

	_, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stream-abort":
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = io.WriteString(w, "chunk1\n")
			w.(http.Flusher).Flush()
			close(streamReady)
			select {
			case <-r.Context().Done():
				close(streamDone)
			case <-streamRelease:
			}
		case "/slow":
			close(slowEntered)
			<-slowRelease
			w.Header().Set("Content-Length", "4")
			_, _ = io.WriteString(w, "slow")
		case "/second":
			w.Header().Set("Content-Length", "6")
			_, _ = io.WriteString(w, "second")
		}
	}, false)

	// 1. Mid-stream client disconnect cancels origin.
	sc := dialDirectH1TLS(t, addr, roots, "http/1.1")
	srd := bufio.NewReader(sc)
	_, err := io.WriteString(sc, "GET /stream-abort HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	<-streamReady
	resp, err := http.ReadResponse(srd, nil)
	require.NoError(t, err)
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "chunk1\n", line)
	require.NoError(t, sc.Close())
	select {
	case <-streamDone:
	case <-time.After(time.Second):
		t.Fatal("streaming origin was not canceled on client disconnect")
	}

	// 2. Pipelined request sent after the disconnect probe activates (>120ms) is preserved.
	pc := dialDirectH1TLS(t, addr, roots, "http/1.1")
	prd := bufio.NewReader(pc)
	_, err = io.WriteString(pc, "GET /slow HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	<-slowEntered
	// Wait past two 50ms monitor ticks so startClientProbe is definitely active.
	time.Sleep(160 * time.Millisecond)
	_, err = io.WriteString(pc, "GET /second HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
	require.NoError(t, err)
	time.Sleep(20 * time.Millisecond)
	close(slowRelease)

	r1, err := http.ReadResponse(prd, nil)
	require.NoError(t, err)
	b1, err := io.ReadAll(r1.Body)
	require.NoError(t, r1.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "slow", string(b1))

	r2, err := http.ReadResponse(prd, nil)
	require.NoError(t, err)
	b2, err := io.ReadAll(r2.Body)
	require.NoError(t, r2.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "second", string(b2))
}

// TestDirectH1DifferentialAgainstNetHTTP sends an identical matrix of raw
// HTTP/1.1 requests and keep-alive sequences to both a direct-H1 backend
// (DirectHTTPMaxIdle: 8) and a standard net/http backend (DirectHTTPMaxIdle: 0)
// and verifies protocol, header, trailer, body, and origin-observation parity.
func TestDirectH1DifferentialAgainstNetHTTP(t *testing.T) {
	largeBody := bytes.Repeat([]byte("diff-payload-012"), 4096) // 64 KiB
	bigHeaderVal := strings.Repeat("x", 5000)

	originHandler := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Origin-Method", r.Method)
		w.Header().Set("X-Origin-URI", r.URL.RequestURI())
		w.Header().Set("X-Origin-Host", r.Host)
		w.Header().Set("X-Origin-Proto", r.Header.Get("X-Forwarded-Proto"))
		w.Header().Set("X-Origin-XFF", r.Header.Get("X-Forwarded-For"))
		w.Header().Set("X-Origin-OrigIP", r.Header.Get("X-Original-Remote-Ip"))
		if vals := r.Header.Values("X-Custom"); len(vals) > 0 {
			w.Header().Set("X-Origin-Custom", strings.Join(vals, "|"))
		}

		switch r.URL.Path {
		case "/head-fail":
			if r.Method == http.MethodHead {
				if hj, ok := w.(http.Hijacker); ok {
					if c, _, err := hj.Hijack(); err == nil {
						_ = c.Close()
						return
					}
				}
			}
			w.Header().Set("Content-Length", "2")
			_, _ = io.WriteString(w, "ok")
		case "/204":
			w.WriteHeader(http.StatusNoContent)
		case "/304":
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusNotModified)
		case "/404":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Length", "9")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "not found")
		case "/nodate":
			w.Header()["Date"] = nil
			w.Header().Set("Content-Length", "6")
			_, _ = io.WriteString(w, "nodate")
		case "/multi-cookie":
			w.Header().Add("Set-Cookie", "a=1; Path=/")
			w.Header().Add("Set-Cookie", "b=2; HttpOnly")
			w.Header().Set("Content-Length", "7")
			_, _ = io.WriteString(w, "cookies")
		case "/large":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(largeBody)))
			_, _ = w.Write(largeBody)
		case "/chunked":
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = io.WriteString(w, "{\"n\":1}\n")
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, "{\"n\":2}\n")
		case "/hints-trailer":
			w.Header().Set("Link", "</a.js>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Del("Link")
			w.Header().Set("Trailer", "X-Digest")
			_, _ = io.WriteString(w, "streamed")
			w.Header().Set("X-Digest", "abc123")
		case "/hop":
			w.Header().Set("Connection", "X-Internal")
			w.Header().Set("X-Internal", "strip-me")
			w.Header().Set("Keep-Alive", "timeout=5")
			w.Header().Set("Content-Length", "5")
			_, _ = io.WriteString(w, "clean")
		case "/origin-close":
			w.Header().Set("Connection", "close")
			w.Header().Set("Content-Length", "6")
			_, _ = io.WriteString(w, "closed")
		case "/big-resp-hdr":
			w.Header().Set("X-Big-Resp", bigHeaderVal)
			w.Header().Set("Content-Length", "3")
			_, _ = io.WriteString(w, "big")
		default:
			reply := r.Method + ":" + r.URL.RequestURI() + ":" + string(body)
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Length", strconv.Itoa(len(reply)))
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, reply)
			}
		}
	}

	_, stdAddr, stdRoots := startTLSBackendMode(t, originHandler, 0, true)
	_, dirAddr, dirRoots := startTLSBackendMode(t, originHandler, 8, true)

	type wireStep struct {
		raw       string
		method    string
		expect1xx int
		is502     bool
		expectEOF bool
	}
	type diffCase struct {
		name  string
		steps []wireStep
	}

	cases := []diffCase{
		{
			name: "basic_get_and_query",
			steps: []wireStep{
				{raw: "GET /hello?a=1&b=two HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
				{raw: "GET /a%2Fb/c%20d?k=1%202 HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
			},
		},
		{
			name: "special_path_and_protocol_relative_fallback",
			steps: []wireStep{
				{raw: "GET /a{b} HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
			},
		},
		{
			name: "protocol_relative_uri",
			steps: []wireStep{
				{raw: "GET //evil.test/foo HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
			},
		},
		{
			name: "spoofed_and_duplicate_headers",
			steps: []wireStep{
				{
					raw: "GET /hdrs HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n" +
						"X-Forwarded-Proto: http\r\nX-Original-Remote-Ip: 10.9.9.9\r\n" +
						"X-Custom: one\r\nX-Custom: two\r\n\r\n",
					method: "GET",
				},
			},
		},
		{
			name: "prior_xff_and_missing_accept_encoding",
			steps: []wireStep{
				{
					raw:    "GET /xff HTTP/1.1\r\nHost: one.test\r\nX-Forwarded-For: 198.51.100.1\r\nAccept-Encoding: identity\r\n\r\n",
					method: "GET",
				},
				{
					raw:    "GET /no-ae HTTP/1.1\r\nHost: one.test\r\n\r\n",
					method: "GET",
				},
			},
		},
		{
			name: "status_codes_and_head",
			steps: []wireStep{
				{raw: "HEAD /head-ok HTTP/1.1\r\nHost: one.test\r\n\r\n", method: "HEAD"},
				{raw: "GET /204 HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
				{raw: "GET /304 HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
				{raw: "GET /404 HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
				{raw: "GET /nodate HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
				{raw: "GET /multi-cookie HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
			},
		},
		{
			name: "head_502_then_get",
			steps: []wireStep{
				{raw: "HEAD /head-fail HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "HEAD", is502: true},
				{raw: "GET /head-fail HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
			},
		},
		{
			name: "large_chunked_hints_hop_origin_close_big_resp",
			steps: []wireStep{
				{raw: "GET /large HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
				{raw: "GET /chunked HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
				{raw: "GET /hints-trailer HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET", expect1xx: http.StatusEarlyHints},
				{raw: "GET /hop HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
				{raw: "GET /origin-close HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
				{raw: "GET /big-resp-hdr HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET"},
			},
		},
		{
			name: "client_connection_close",
			steps: []wireStep{
				{raw: "GET /close HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n", method: "GET", expectEOF: true},
			},
		},
		{
			name: "http10_no_host",
			steps: []wireStep{
				{raw: "GET /h10 HTTP/1.0\r\n\r\n", method: "GET", expectEOF: true},
			},
		},
		{
			name: "post_and_oversized_req_header",
			steps: []wireStep{
				{raw: "POST /submit HTTP/1.1\r\nHost: one.test\r\nContent-Length: 5\r\n\r\nhello", method: "POST"},
				{raw: "GET /bigreq HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\nX-Pad: " + bigHeaderVal + "\r\n\r\n", method: "GET"},
			},
		},
		{
			name: "malformed_request_400",
			steps: []wireStep{
				{raw: "GET / HTTP/1.1\r\nHost : one.test\r\nAccept-Encoding: identity\r\n\r\n", method: "GET", expectEOF: true},
			},
		},
	}

	type observedResp struct {
		hintStatus int
		hintLink   string
		status     int
		headers    http.Header
		trailers   http.Header
		body       []byte
		closedEOF  bool
	}

	runSeq := func(t *testing.T, addr string, roots *x509.CertPool, steps []wireStep) []observedResp {
		t.Helper()
		c := dialDirectH1TLS(t, addr, roots, "http/1.1")
		rd := bufio.NewReader(c)
		out := make([]observedResp, 0, len(steps))
		for _, st := range steps {
			_, err := io.WriteString(c, st.raw)
			require.NoError(t, err)
			var obs observedResp
			if st.expect1xx != 0 {
				hint, err := http.ReadResponse(rd, &http.Request{Method: st.method})
				require.NoError(t, err)
				obs.hintStatus = hint.StatusCode
				obs.hintLink = hint.Header.Get("Link")
			}
			resp, err := http.ReadResponse(rd, &http.Request{Method: st.method})
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, resp.Body.Close())
			require.NoError(t, err)
			obs.status = resp.StatusCode
			obs.headers = resp.Header.Clone()
			obs.trailers = resp.Trailer.Clone()
			obs.body = body
			if st.expectEOF {
				_, eofErr := rd.ReadByte()
				obs.closedEOF = eofErr != nil
			}
			out = append(out, obs)
		}
		return out
	}

	normalizeHeaders := func(t *testing.T, h http.Header, st wireStep) http.Header {
		t.Helper()
		cp := h.Clone()
		// Both backends must provide a valid Date header (except on 400).
		if d := cp.Get("Date"); d != "" {
			_, err := http.ParseTime(d)
			require.NoError(t, err, "invalid Date header %q", d)
			cp.Del("Date")
		}
		// Alt-Svc port differs between the two listeners; verify format then mask port.
		// Note: Go's ReverseProxy clears pre-set ResponseWriter headers (including
		// Alt-Svc) after forwarding a 1xx response, whereas direct H1 preserves
		// Alt-Svc on the final 2xx response.
		if st.expect1xx != 0 {
			cp.Del("Alt-Svc")
		} else if alt := cp.Get("Alt-Svc"); alt != "" {
			require.True(t, strings.HasPrefix(alt, `h3=":`) && strings.HasSuffix(alt, `"; ma=86400`), "unexpected Alt-Svc %q", alt)
			cp.Set("Alt-Svc", `h3=":PORT"; ma=86400`)
		}
		// Error message text on 502 may differ slightly ("EOF" vs "read ..."); compare presence/status.
		if st.is502 {
			cp.Del("Content-Length")
		}
		// Connection header on 400/close is normalized by checking closedEOF.
		cp.Del("Connection")
		for k, v := range cp {
			slices.Sort(v)
			cp[k] = v
		}
		return cp
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdRes := runSeq(t, stdAddr, stdRoots, tc.steps)
			dirRes := runSeq(t, dirAddr, dirRoots, tc.steps)
			require.Len(t, dirRes, len(stdRes))
			for i := range stdRes {
				st := tc.steps[i]
				require.Equal(t, stdRes[i].hintStatus, dirRes[i].hintStatus, "step %d hint status", i)
				require.Equal(t, stdRes[i].hintLink, dirRes[i].hintLink, "step %d hint link", i)
				require.Equal(t, stdRes[i].status, dirRes[i].status, "step %d status", i)
				require.Equal(t, stdRes[i].closedEOF, dirRes[i].closedEOF, "step %d closedEOF", i)
				require.Equal(t, normalizeHeaders(t, stdRes[i].headers, st), normalizeHeaders(t, dirRes[i].headers, st), "step %d headers", i)
				require.Equal(t, stdRes[i].trailers, dirRes[i].trailers, "step %d trailers", i)
				if st.is502 {
					if st.method == http.MethodHead {
						require.Empty(t, dirRes[i].body)
						require.Empty(t, stdRes[i].body)
					} else {
						require.NotEmpty(t, dirRes[i].body)
					}
				} else {
					require.Equal(t, stdRes[i].body, dirRes[i].body, "step %d body", i)
				}
			}
		})
	}
}

// TestDirectH1IdleScratchReclamation verifies that idle persistent direct-H1
// connections automatically return their request/response scratch buffers to
// the shared pool after sitting idle, and seamlessly resume serving afterward.
func TestDirectH1IdleScratchReclamation(t *testing.T) {
	b, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2")
		_, _ = io.WriteString(w, "ok")
	}, false)

	const numConns = 64
	conns := make([]*tls.Conn, 0, numConns)
	rds := make([]*bufio.Reader, 0, numConns)
	for range numConns {
		c := dialDirectH1TLS(t, addr, roots, "http/1.1")
		require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
		rd := bufio.NewReader(c)
		_, err := io.WriteString(c, "GET /warm HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
		require.NoError(t, err)
		resp, err := http.ReadResponse(rd, nil)
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, resp.Body.Close())
		require.NoError(t, err)
		require.Equal(t, "ok", string(body))
		conns = append(conns, c)
		rds = append(rds, rd)
	}

	// Wait for the 50ms monitor to mark all idle connections and reclaim scratch buffers.
	require.Eventually(t, func() bool {
		b.directMu.Lock()
		defer b.directMu.Unlock()
		if len(b.directConns) != numConns {
			return false
		}
		for h := range b.directConns {
			if h.scratch.Load() != nil {
				return false
			}
		}
		return true
	}, 2*time.Second, 25*time.Millisecond, "idle scratch buffers should be reclaimed")

	// All connections still serve requests cleanly after scratch reclamation.
	for i, c := range conns {
		_, err := io.WriteString(c, fmt.Sprintf("GET /after/%d HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n", i))
		require.NoError(t, err)
		resp, err := http.ReadResponse(rds[i], nil)
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, resp.Body.Close())
		require.NoError(t, err)
		require.Equal(t, "ok", string(body))
	}
}

// TestDirectH1IdleConnectionMemoryReport measures heap retention for idle
// persistent TLS HTTP/1.1 connections when run with -v or DIRECT_H1_MEM_TEST=1.
func TestDirectH1IdleConnectionMemoryReport(t *testing.T) {
	if os.Getenv("DIRECT_H1_MEM_TEST") == "" {
		t.Skip("set DIRECT_H1_MEM_TEST=1 to run idle connection memory measurement")
	}
	const numConns = 1000

	measure := func(name string, directMaxIdle int) uint64 {
		var delta uint64
		t.Run(name, func(t *testing.T) {
			b, addr, roots := startTLSBackendMode(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "2")
				_, _ = io.WriteString(w, "ok")
			}, directMaxIdle, false)

			runtime.GC()
			runtime.GC()
			var before runtime.MemStats
			runtime.ReadMemStats(&before)

			conns := make([]*tls.Conn, numConns)
			var wg sync.WaitGroup
			sem := make(chan struct{}, 32)
			for i := range numConns {
				wg.Add(1)
				sem <- struct{}{}
				go func(idx int) {
					defer wg.Done()
					defer func() { <-sem }()
					cfg := &tls.Config{
						RootCAs:    roots,
						ServerName: "one.test",
						NextProtos: []string{"http/1.1"},
					}
					c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, cfg)
					if err != nil {
						t.Errorf("dial %d: %v", idx, err)
						return
					}
					_, err = io.WriteString(c, "GET / HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
					if err != nil {
						t.Errorf("write %d: %v", idx, err)
						_ = c.Close()
						return
					}
					rd := bufio.NewReader(c)
					resp, err := http.ReadResponse(rd, nil)
					if err != nil {
						t.Errorf("read %d: %v", idx, err)
						_ = c.Close()
						return
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					conns[idx] = c
				}(i)
			}
			wg.Wait()
			defer func() {
				for _, c := range conns {
					if c != nil {
						_ = c.Close()
					}
				}
			}()

			if directMaxIdle > 0 {
				// Wait for monitor to reclaim idle scratch buffers.
				require.Eventually(t, func() bool {
					b.directMu.Lock()
					defer b.directMu.Unlock()
					for h := range b.directConns {
						if h.scratch.Load() != nil {
							return false
						}
					}
					return len(b.directConns) == numConns
				}, 3*time.Second, 25*time.Millisecond)
			}
			// Two GCs drain sync.Pool and settle HeapAlloc.
			runtime.GC()
			runtime.GC()
			var after runtime.MemStats
			runtime.ReadMemStats(&after)

			if after.HeapAlloc > before.HeapAlloc {
				delta = after.HeapAlloc - before.HeapAlloc
			}
			t.Logf("%s (%d idle TLS conns, client+server in-process): total HeapAlloc delta = %.2f MiB (%.2f KiB/pair)",
				name, numConns, float64(delta)/(1024*1024), float64(delta)/float64(numConns)/1024)
		})
		return delta
	}

	stdDelta := measure("standard net/http (DirectHTTPMaxIdle=0)", 0)
	dirDelta := measure("direct H1 (DirectHTTPMaxIdle=8)", 8)
	t.Logf("comparison: direct=%.2f KiB/pair vs standard=%.2f KiB/pair (diff=%+.2f KiB/pair)",
		float64(dirDelta)/float64(numConns)/1024,
		float64(stdDelta)/float64(numConns)/1024,
		(float64(dirDelta)-float64(stdDelta))/float64(numConns)/1024)
}

// TestPR61PendingOriginDial verifies that canceling a direct H1 connection
// (either via client disconnect or forced Backend.Shutdown) promptly cancels
// an in-progress origin dial before any origin socket is established.
func TestPR61PendingOriginDial(t *testing.T) {
	if !supportsIdleCheck {
		t.Skip("direct forwarding unavailable")
	}
	for _, scenario := range []string{"client_close", "backend_shutdown"} {
		t.Run(scenario, func(t *testing.T) {
			certPEM, keyPEM, err := generateSelfSignedCert()
			require.NoError(t, err)
			cert, err := tls.X509KeyPair(certPEM, keyPEM)
			require.NoError(t, err)
			roots := x509.NewCertPool()
			require.True(t, roots.AppendCertsFromPEM(certPEM))

			b := &Backend{
				TerminateTLS:     true,
				OriginScheme:     "http",
				OriginServer:     "127.0.0.1",
				OriginPort:       "80",
				directMaxIdle:    8,
				InboundTLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
			}
			b.ReverseProxy, err = b.buildReverseProxy()
			require.NoError(t, err)

			started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			b.SetOriginTransport(&http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				close(started)
				select {
				case <-ctx.Done():
					close(canceled)
					return nil, ctx.Err()
				case <-release:
					return nil, errors.New("test cleanup")
				}
			}})
			require.NotNil(t, b.direct)

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer ln.Close()

			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			handled := make(chan struct{})
			go func() {
				defer close(handled)
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_ = b.HandleContext(parent, conn, "one.test")
			}()
			defer func() {
				close(release)
				cancel()
				ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
				defer stop()
				_ = b.Shutdown(ctx)
				b.CloseDirectConnections()
			}()

			cli, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", ln.Addr().String(), &tls.Config{
				RootCAs:    roots,
				ServerName: "one.test",
				NextProtos: []string{"http/1.1"},
			})
			require.NoError(t, err)
			defer cli.Close()

			_, err = io.WriteString(cli, "GET / HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
			require.NoError(t, err)
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("dial not reached")
			}

			if scenario == "client_close" {
				require.NoError(t, cli.Close())
			} else {
				ctx, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
				defer stop()
				result := make(chan error, 1)
				go func() { result <- b.Shutdown(ctx) }()
				select {
				case err := <-result:
					require.ErrorIs(t, err, context.DeadlineExceeded)
				case <-time.After(time.Second):
					t.Fatal("Shutdown still blocked after 1s with a 50ms deadline")
				}
			}

			select {
			case <-canceled:
			case <-time.After(time.Second):
				t.Fatal("dial context still live")
			}
			select {
			case <-handled:
			case <-time.After(time.Second):
				t.Fatal("connection still active")
			}
		})
	}
}
