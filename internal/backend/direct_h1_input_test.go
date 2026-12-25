package backend

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func directH1Conns(b *Backend) (conns []*directH1Conn) {
	b.directMu.Lock()
	defer b.directMu.Unlock()
	for h := range b.directConns {
		conns = append(conns, h)
	}
	return conns
}

// directH1Served returns how many requests the direct path has forwarded on the
// one client connection that it has, or 0 if net/http has taken it over.
func directH1Served(t *testing.T, b *Backend) uint64 {
	t.Helper()
	conns := directH1Conns(b)
	if len(conns) == 0 {
		return 0
	}
	require.Len(t, conns, 1)
	return (conns[0].originWaitSeq.Load() + 1) / 2
}

// Many clients send "Connection: keep-alive", which asks for what HTTP/1.1 does
// anyway. The direct path takes it. It leaves other values to the standard path,
// which removes the headers that they name.
func TestDirectH1ConnectionHeader(t *testing.T) {
	if !supportsIdleCheck {
		t.Skip("direct forwarding unavailable")
	}
	origin, host, port := startRawOrigin(t, func(string) string { return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" })
	standard, stdAddr, stdRoots := startBackend(t, host, port, backendOptions{standard: true})
	direct, dirAddr, dirRoots := startBackend(t, host, port, backendOptions{})
	require.True(t, direct.servesDirectly())
	require.False(t, standard.servesDirectly())
	for _, tc := range []struct {
		header string
		direct bool
	}{
		{"Connection: keep-alive\r\n", true},
		{"connection:KEEP-ALIVE\r\n", true},
		{"Connection: keep-alive, Keep-Alive\r\nConnection: keep-alive\r\n", true},
		{"Connection: Keep-Alive\r\nKeep-Alive: timeout=5, max=100\r\n", true},
		{"Keep-Alive: 300\r\n", true},
		{"Connection: close\r\n", false},
		{"Connection: keep-alive, close\r\n", false},
		{"Connection: X-Hop\r\n", false},
		{"Connection: keep-alive, X-Hop\r\n", false},
		{"Connection: keep-alive\r\nConnection: X-Hop\r\n", false},
		{"Connection:\r\n", false},
		{"Proxy-Connection: keep-alive\r\n", false},
	} {
		// What the origin gets does not depend on the path.
		sent := func(addr string, c io.ReadWriteCloser) []string {
			defer c.Close()
			_, err := io.WriteString(c, "GET /x HTTP/1.1\r\nHost: one.test\r\nX-Hop: 1\r\nUser-Agent: test\r\nAccept-Encoding: identity\r\n"+tc.header+"\r\n")
			require.NoError(t, err)
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, addr == dirAddr && tc.direct, len(directH1Conns(direct)) == 1, "%q", tc.header)
			origin.mu.Lock()
			defer origin.mu.Unlock()
			lines := strings.Split(strings.ToLower(origin.reqs[len(origin.reqs)-1]), "\r\n")
			slices.Sort(lines)
			return lines
		}
		want := sent(stdAddr, dialDirectH1TLS(t, stdAddr, stdRoots, "http/1.1"))
		got := sent(dirAddr, dialDirectH1TLS(t, dirAddr, dirRoots, "http/1.1"))
		require.Equal(t, want, got, "%q", tc.header)
		require.NotContains(t, strings.Join(got, "\n"), "keep-alive", "%q", tc.header)
		require.Equal(t, !strings.Contains(tc.header, "X-Hop"), slices.Contains(got, "x-hop: 1"), "%q", tc.header)
		eventually(t, "the connection ends", func() bool { return len(directH1Conns(direct)) == 0 })
	}
}

type unnamedConn struct{ net.Conn }

func (unnamedConn) RemoteAddr() net.Addr { return &net.UnixAddr{Net: "unix"} }

// The direct path tells the origin the client's IP address. It leaves clients
// without one to net/http.
func TestDirectClientWithoutAddress(t *testing.T) {
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) { _ = r.Header.Write(w) })
	seen := map[string]string{}
	for _, standard := range []bool{true, false} {
		b, addr, roots := startBackend(t, host, port, backendOptions{
			standard: standard,
			wrapConn: func(c net.Conn) net.Conn { return unnamedConn{c} },
		})
		h1 := &directH1Client{t: t, conn: dialDirectH1TLS(t, addr, roots, "http/1.1"), eol: "\r\n"}
		h2 := &directH2Client{rawH2Client: newRawH2Client(t, addr, roots)}
		for proto, client := range map[string]directClient{"h1": h1, "h2": h2} {
			client.get("/")
			got, err := client.finish()
			require.NoError(t, err)
			require.Contains(t, got, "X-Forwarded-Host: one.test")
			if standard {
				seen[proto] = got
			}
			require.Equal(t, seen[proto], got, proto)
		}
		require.Empty(t, directH1Conns(b))
		require.Empty(t, h2Conns(b))
	}
}

// The same holds after another request has moved the connection to net/http.
func TestBodylessConnectionHeader(t *testing.T) {
	b := directFlowBackend(t, func(w http.ResponseWriter, r *http.Request) {
		for name := range r.Header {
			w.Header().Add("Got", name)
		}
	})
	for _, pad := range []string{"", strings.Repeat("x", 4096)} { // too long for writeBodylessOriginRequest
		for _, tc := range []struct {
			header http.Header
			direct bool
		}{
			{http.Header{"Connection": {"keep-alive"}}, true},
			{http.Header{"Connection": {"Keep-Alive, keep-alive", "keep-alive"}, "Keep-Alive": {"timeout=5"}}, true},
			{http.Header{"Connection": {"keep-alive, close"}}, false},
			{http.Header{"Connection": {"keep-alive", "X-Hop"}}, false},
			{http.Header{"Connection": {""}}, false},
		} {
			r := httptest.NewRequestWithContext(context.WithValue(t.Context(), http.ServerContextKey, &http.Server{}), http.MethodGet, "/", nil)
			r.Header = tc.header.Clone()
			r.Header.Set("Accept-Encoding", "identity")
			r.Header.Set("X-Pad", pad)
			w := httptest.NewRecorder()
			require.Equal(t, tc.direct, b.serveBodyless(w, r, "192.0.2.1"), tc.header)
			require.Equal(t, tc.header.Values("Connection"), r.Header.Values("Connection"), "net/http still needs it")
			if tc.direct {
				got := w.Header().Values("Got")
				require.Contains(t, got, "X-Real-Ip")
				require.NotContains(t, got, "Connection")
				require.NotContains(t, got, "Keep-Alive")
			}
		}
	}
}

// The direct path hands requests that it does not take to net/http, which can
// see their end where the direct path does not, and that others never end.
func TestUnusualRequestIsAnsweredAtOnce(t *testing.T) {
	const ok, bad = http.StatusOK, http.StatusBadRequest
	eachPath(t, func(t *testing.T, directIdle int) {
		p := startBubbleProxy(t, directIdle, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.URL.Path) })
		for _, tc := range []struct {
			raw    string
			status int
		}{
			{"GET /x HTTP/1.1\nHost: one.test\n\n", ok},
			{"GET /x HTTP/1.1\r\nHost: one.test\r\n\n", ok},
			{"GET /x HTTP/1.1\r\nHost: one.test\n\r\n", ok},
			{"POST /x HTTP/1.1\nHost: one.test\nContent-Length: 1\n\n1", ok},
			{"FOO\r\n", bad},
			{"\r\nGE", bad},
			{"FOO bar baz\r\n", bad},
			{"GET /x\r\n", bad},
			{"GET /x HTTP/1.1\r\n X: a\r\n", bad},
			{"GET /x HTTP/1.1\r\nHost: one.test\r\nno colon\r\n", bad},
		} {
			for _, before := range []string{"", "GET /x HTTP/1.1\r\nHost: one.test\r\n\r\n"} {
				for _, size := range []int{1, len(tc.raw)} {
					c := p.dial(t, "http/1.1")
					br := bufio.NewReader(c)
					read := func(want int) {
						resp, err := http.ReadResponse(br, nil)
						require.NoError(t, err, "%q", tc.raw)
						require.Equal(t, want, resp.StatusCode, "%q", tc.raw)
						body, err := io.ReadAll(resp.Body)
						require.NoError(t, err, "%q", tc.raw)
						if want == ok {
							require.Equal(t, "/x", string(body), "%q", tc.raw)
						}
					}
					if before != "" {
						_, err := io.WriteString(c, before)
						require.NoError(t, err)
						read(ok)
					}
					for part := range slices.Chunk([]byte(tc.raw), size) {
						time.Sleep(time.Millisecond)
						_, err := c.Write(part)
						require.NoError(t, err)
					}
					start := time.Now()
					read(tc.status)
					require.Less(t, time.Since(start), time.Second, "%q", tc.raw)
				}
			}
		}
	})
}

// A slow client is no reason to leave the direct path.
func TestDirectH1TakesHeaderInParts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := startBubbleProxy(t, 8, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Header.Get("X-A")) })
		c := p.dial(t, "http/1.1")
		br := bufio.NewReader(c)
		for range 3 {
			for _, b := range []byte("GET /x?a=b HTTP/1.1\r\nHost: one.test\r\nX-Empty:\r\nX-A:  1 2\t\r\nConnection: keep-alive\r\n\r\n") {
				time.Sleep(time.Millisecond)
				_, err := c.Write([]byte{b})
				require.NoError(t, err)
			}
			resp, err := http.ReadResponse(br, nil)
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, "1 2", string(body))
			require.Len(t, directH1Conns(p.b), 1)
		}
	})
}

// joinedWrites holds writes back while hold is set, to pass them on as one.
type joinedWrites struct {
	net.Conn
	hold bool
	held []byte
}

func (c *joinedWrites) Write(p []byte) (int, error) {
	c.held = append(c.held, p...)
	if c.hold {
		return len(p), nil
	}
	_, err := c.Conn.Write(c.held)
	c.held = nil
	return len(p), err
}

// With TLS 1.2, crypto/tls returns the end of the stream together with the data
// before it if both arrive as one.
func TestUnusualRequestWithEndOfStream(t *testing.T) {
	eachPath(t, func(t *testing.T, directIdle int) {
		p := startBubbleProxy(t, directIdle, func(http.ResponseWriter, *http.Request) {})
		client, server := pipePair()
		go p.HandleConnectionContext(p.ctx, server)
		joined := &joinedWrites{Conn: client}
		c := tls.Client(joined, &tls.Config{RootCAs: p.roots, ServerName: "one.test", NextProtos: []string{"http/1.1"}, MaxVersion: tls.VersionTLS12})
		defer client.Close()
		require.NoError(t, c.Handshake())
		joined.hold = true
		_, err := io.WriteString(c, "GET /x HTTP/1.1\r\nno colon\r\n")
		require.NoError(t, err)
		joined.hold = false
		require.NoError(t, c.CloseWrite())
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	})
}

func TestCheckUnfinishedHeader(t *testing.T) {
	const line = "GET /a?b=c HTTP/1.1\r\n"
	for raw, want := range map[string]int{
		"":                               0,
		"FOO":                            0,
		line[:len(line)-1]:               0,
		line:                             len(line),
		line + "Host: a":                 len(line),
		line + "Host: a\r":               len(line),
		line + "Host: a\r\n":             len(line) + 9,
		line + "Host: a\r\nX:\r\n":       len(line) + 13,
		line + "Host: a\r\nno colon\r":   len(line) + 9,
		"HEAD / HTTP/1.1\r\n":            17,
		"\n":                             -1,
		"\r\n":                           -1,
		"FOO\r\n":                        -1,
		"GET / HTTP/1.1\n":               -1,
		"GET / HTTP/1.0\r\n":             -1,
		"POST / HTTP/1.1\r\n":            -1,
		"GET http://a/ HTTP/1.1\r\n":     -1,
		line + "\n":                      -1,
		line + "\r\n":                    -1,
		line + "Host: a\n":               -1,
		line + "Host: a\r\nno colon\r\n": -1,
		line + "Host: a\r\n b\r\n":       -1,
		line + "Host : a\r\n":            -1,
		line + "X: a\x01\r\n":            -1,
	} {
		require.Equal(t, want, checkUnfinishedHeader([]byte(raw), 0), "%q", raw)
		pos := 0 // The same comes out if it arrives byte by byte.
		for n := 0; n <= len(raw) && pos >= 0; n++ {
			pos = checkUnfinishedHeader([]byte(raw)[:n], pos)
		}
		require.Equal(t, want, pos, "%q in parts", raw)
	}
}
