package backend

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// directTest is a direct backend whose origin the test plays, so that it sees
// which connection a request comes on and when the proxy closes it.
type directTest struct {
	t      *testing.T
	b      *Backend
	addr   string
	roots  *x509.CertPool
	origin *net.TCPListener
}

func newDirectTest(t *testing.T, o backendOptions) *directTest {
	t.Helper()
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	host, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	b, addr, roots := startBackend(t, host, port, o)
	return &directTest{t: t, b: b, addr: addr, roots: roots, origin: ln}
}

// eachDirectClient runs test for every code path that sends requests directly:
// for HTTP/1.1, for HTTP/2, and for requests that net/http's servers received.
func eachDirectClient(t *testing.T, o backendOptions, test func(t *testing.T, d *directTest, dial func() directClient)) {
	for name, dial := range map[string]func(*testing.T, *directTest) directClient{
		"h1": func(t *testing.T, d *directTest) directClient {
			return &directH1Client{t: t, conn: dialDirectH1TLS(t, d.addr, d.roots, "http/1.1"), eol: "\r\n"}
		},
		"h2": func(t *testing.T, d *directTest) directClient {
			return &directH2Client{rawH2Client: newRawH2Client(t, d.addr, d.roots)}
		},
		// The direct HTTP/1.1 server leaves these line ends to net/http.
		"nethttp": func(t *testing.T, d *directTest) directClient {
			return &directH1Client{t: t, conn: dialDirectH1TLS(t, d.addr, d.roots, "http/1.1"), eol: "\n"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDirectTest(t, o)
			test(t, d, func() directClient { return dial(t, d) })
		})
	}
}

// accept waits for the proxy to open another connection to the origin.
func (d *directTest) accept() *originConn {
	d.t.Helper()
	require.NoError(d.t, d.origin.SetDeadline(time.Now().Add(10*time.Second)))
	c, err := d.origin.Accept()
	require.NoError(d.t, err)
	d.t.Cleanup(func() { _ = c.Close() })
	require.NoError(d.t, c.SetDeadline(time.Now().Add(20*time.Second)))
	return &originConn{Conn: c, t: d.t, br: bufio.NewReader(c)}
}

func (d *directTest) idle() []*directConn {
	d.b.direct.mu.Lock()
	defer d.b.direct.mu.Unlock()
	return slices.Clone(d.b.direct.idle)
}

// waitIdle waits until the proxy keeps one connection for the next request.
func (d *directTest) waitIdle() *directConn {
	d.t.Helper()
	eventually(d.t, "the origin connection to be kept", func() bool { return len(d.idle()) == 1 })
	return d.idle()[0]
}

type originConn struct {
	net.Conn
	t  *testing.T
	br *bufio.Reader
}

// serve reads a request for path and sends reply.
func (c *originConn) serve(path, reply string) {
	c.t.Helper()
	r, err := http.ReadRequest(c.br)
	require.NoError(c.t, err)
	require.Equal(c.t, path, r.URL.Path)
	c.write(reply)
}

func (c *originConn) write(s string) {
	c.t.Helper()
	_, err := io.WriteString(c, s)
	require.NoError(c.t, err)
}

// requireClosed waits for the proxy to close the connection.
func (c *originConn) requireClosed() {
	c.t.Helper()
	require.NoError(c.t, c.SetReadDeadline(time.Now().Add(10*time.Second)))
	n, err := c.br.Read(make([]byte, 1))
	require.Zero(c.t, n)
	require.Error(c.t, err)
	require.NotErrorIs(c.t, err, os.ErrDeadlineExceeded, "the proxy keeps the connection")
}

// directClient sends one request at a time.
type directClient interface {
	get(path string)
	read(n int) string       // the next n bytes of the response body
	finish() (string, error) // the rest of it
	leave()                  // returns once the proxy knows that the client has left
}

type directH1Client struct {
	t    *testing.T
	conn interface {
		io.ReadWriter
		CloseWrite() error
	}
	eol  string
	br   *bufio.Reader
	resp *http.Response
}

func (c *directH1Client) get(path string) {
	c.t.Helper()
	_, err := fmt.Fprintf(c.conn, "GET %s HTTP/1.1%[2]sHost: one.test%[2]sAccept-Encoding: identity%[2]s%[2]s", path, c.eol)
	require.NoError(c.t, err)
	c.resp = nil
}

func (c *directH1Client) body() io.Reader {
	c.t.Helper()
	if c.resp == nil {
		if c.br == nil {
			c.br = bufio.NewReader(c.conn)
		}
		var err error
		c.resp, err = http.ReadResponse(c.br, nil)
		require.NoError(c.t, err)
	}
	return c.resp.Body
}

func (c *directH1Client) read(n int) string {
	c.t.Helper()
	buf := make([]byte, n)
	_, err := io.ReadFull(c.body(), buf)
	require.NoError(c.t, err)
	return string(buf)
}

func (c *directH1Client) finish() (string, error) {
	c.t.Helper()
	rest, err := io.ReadAll(c.body())
	return string(rest), err
}

func (c *directH1Client) leave() {
	_ = c.conn.CloseWrite()
	_, _ = io.Copy(io.Discard, c.conn) // until the proxy closes its side
}

type directH2Client struct {
	*rawH2Client
	id   uint32
	seen int
}

func (c *directH2Client) get(path string) { c.id, c.seen = c.rawH2Client.get(path), 0 }

func (c *directH2Client) read(n int) string {
	c.t.Helper()
	for len(c.resp(c.id).body) < c.seen+n {
		require.True(c.t, c.readFrame())
	}
	c.seen += n
	return string(c.resp(c.id).body[c.seen-n : c.seen])
}

func (c *directH2Client) finish() (string, error) {
	c.t.Helper()
	r := c.wait(c.id)
	if r.rst {
		return "", errors.New("stream reset")
	}
	return string(r.body[c.seen:]), nil
}

func (c *directH2Client) leave() {
	require.NoError(c.t, c.fr.WriteRSTStream(c.id, http2.ErrCodeCancel))
	c.ping()
}

const okReply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

// A client that leaves takes the origin connection with it, whether that is a
// new one or not. A response that nobody wants would otherwise come first when
// the connection is used again.
func TestDirectClientLeaves(t *testing.T) {
	part := strings.Repeat("x", 32<<10) // more than net/http's server buffers
	for _, tc := range []struct{ name, reply string }{
		{"before header", ""},
		{"in body", "HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n" + part},
		{"in chunked body", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8000\r\n" + part + "\r\n"},
	} {
		for _, reused := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reused=%t", tc.name, reused), func(t *testing.T) {
				eachDirectClient(t, backendOptions{}, func(t *testing.T, d *directTest, dial func() directClient) {
					client := dial()
					var origin *originConn
					if reused {
						client.get("/warm")
						origin = d.accept()
						origin.serve("/warm", okReply)
						_, err := client.finish()
						require.NoError(t, err)
						d.waitIdle()
					}
					client.get("/x")
					if !reused {
						origin = d.accept()
					}
					origin.serve("/x", tc.reply)
					if tc.reply != "" {
						require.Equal(t, "xxx", client.read(3))
					}
					client.leave()
					origin.requireClosed()
					require.Empty(t, d.idle())
				})
			})
		}
	}
}

// The connection to the origin can still arrive once the client's connection is
// gone. The request must not hold on to it.
func TestDirectClosedDuringDial(t *testing.T) {
	backends := make(chan *Backend, 1)
	late := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dialLoopback(ctx, network, addr)
		b := <-backends
		<-ctx.Done()
		b.directMu.Lock() // Shutdown holds it until it has closed the client's connection.
		defer b.directMu.Unlock()
		return c, err
	}}
	eachDirectClient(t, backendOptions{transport: late}, func(t *testing.T, d *directTest, dial func() directClient) {
		dial().get("/x")
		origin := d.accept()
		backends <- d.b
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		go func() { _ = d.b.Shutdown(ctx) }()

		type result struct {
			sent []byte
			err  error
		}
		closed := make(chan result, 1)
		go func() {
			sent, err := io.ReadAll(origin)
			closed <- result{sent, err}
		}()
		eventually(t, "the connection to be kept or closed", func() bool { return len(closed) == 1 || len(d.idle()) == 1 })
		d.b.CloseDirectConnections()
		got := <-closed
		require.NotErrorIs(t, got.err, os.ErrDeadlineExceeded)
		require.Empty(t, string(got.sent), "the origin got the request of a client that has left")
	})
}

// The connection to the origin arrives after the client has reset its stream. It
// is kept for the next request, and the one that was reset must not use it.
func TestDirectH2ResetDuringDial(t *testing.T) {
	dialed, release := make(chan struct{}), make(chan struct{})
	d := newDirectTest(t, backendOptions{transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dialLoopback(context.WithoutCancel(ctx), network, addr)
		close(dialed)
		<-release
		return c, err
	}}})
	client := &directH2Client{rawH2Client: newRawH2Client(t, d.addr, d.roots)}
	client.get("/reset")
	<-dialed
	origin := d.accept()
	client.leave()
	close(release)
	sc := onlyH2Conn(t, d.b)
	eventually(t, "the stream to end", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return sc.handlers == 0
	})
	client.get("/second")
	origin.serve("/second", okReply)
	body, err := client.finish()
	require.NoError(t, err)
	require.Equal(t, "ok", body)
}

// The proxy must not send another request after a response that it could not
// read to its end, or that had more data behind it.
func TestDirectDropsConnectionInUnknownState(t *testing.T) {
	const chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n"
	for _, tc := range []struct {
		name, reply, body string
		cut               bool
	}{
		{"bad header", "HTTP/1.1 200 OK\r\nbad\r\n\r\n", "Bad Gateway\n", false},
		{"bad chunk", chunked + "z\r\n", "", true},
		{"data after body", okReply + "x", "ok", false},
		{"data after chunked body", chunked + "0\r\n\r\nx", "ok", false},
		{"data after empty response", "HTTP/1.1 204 No Content\r\n\r\nx", "", false},
		{"response after response", okReply + okReply, "ok", false},
		{"origin closes", "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok", "ok", false},
		{"origin closes after chunks", strings.Replace(chunked, "\r\n", "\r\nConnection: close\r\n", 1) + "0\r\n\r\n", "ok", false},
		{"origin closes after empty response", "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n", "", false},
		{"HTTP/1.0", "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", "ok", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eachDirectClient(t, backendOptions{}, func(t *testing.T, d *directTest, dial func() directClient) {
				client := dial()
				client.get("/x")
				origin := d.accept()
				origin.serve("/x", tc.reply)
				body, err := client.finish()
				if tc.cut {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
					require.Equal(t, tc.body, body)
				}
				origin.requireClosed()
				require.Empty(t, d.idle())
			})
		})
	}
}

// The proxy gives up on an origin that sends no response header in time or one
// that is too long, and closes the connection.
func TestDirectClosesFailedConnection(t *testing.T) {
	for _, tc := range []struct {
		name, header, body string
		tr                 *http.Transport
	}{
		{"no header", "", "Gateway Timeout\n", &http.Transport{DialContext: dialLoopback, ResponseHeaderTimeout: 200 * time.Millisecond}},
		{"long header", "HTTP/1.1 200 OK\r\n" + strings.Repeat("X-A: a\r\n", 5000), "Bad Gateway\n", &http.Transport{DialContext: dialLoopback, MaxResponseHeaderBytes: 20000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eachDirectClient(t, backendOptions{transport: tc.tr}, func(t *testing.T, d *directTest, dial func() directClient) {
				client := dial()
				client.get("/warm")
				origin := d.accept()
				origin.serve("/warm", okReply)
				_, err := client.finish()
				require.NoError(t, err)
				d.waitIdle()

				client.get("/x")
				origin.serve("/x", "")
				_, _ = io.WriteString(origin, tc.header) // The proxy may close before it ends.
				body, err := client.finish()
				require.NoError(t, err)
				require.Equal(t, tc.body, body)
				origin.requireClosed()
				require.Empty(t, d.idle())
			})
		})
	}
}

// The limit is for each header by itself, and not for the body.
func TestDirectHeaderLimitIsPerHeader(t *testing.T) {
	field := "X-A: " + strings.Repeat("a", 12000) + "\r\n\r\n"
	body := strings.Repeat("x", 64<<10)
	tr := &http.Transport{DialContext: dialLoopback, MaxResponseHeaderBytes: 20000}
	eachDirectClient(t, backendOptions{transport: tr}, func(t *testing.T, d *directTest, dial func() directClient) {
		client := dial()
		client.get("/x")
		d.accept().serve("/x", "HTTP/1.1 103 Early Hints\r\n"+field+"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"+field+
			"10000\r\n"+body+"\r\n0\r\n\r\n")
		if h1, ok := client.(*directH1Client); ok {
			h1.body()
			require.Equal(t, http.StatusEarlyHints, h1.resp.StatusCode)
			h1.resp = nil
		}
		got, err := client.finish()
		require.NoError(t, err)
		require.Equal(t, len(body), len(got))
		d.waitIdle()
	})
}

// A finished request no longer owns the connection that it used.
func TestDirectReuseAfterClientLeft(t *testing.T) {
	eachDirectClient(t, backendOptions{}, func(t *testing.T, d *directTest, dial func() directClient) {
		first, second := dial(), dial()
		first.get("/first")
		origin := d.accept()
		origin.serve("/first", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Result\r\n\r\n3\r\none\r\n0\r\nX-Result: done\r\n\r\n")
		body, err := first.finish()
		require.NoError(t, err)
		require.Equal(t, "one", body)
		kept := d.waitIdle()

		second.get("/second")
		origin.serve("/second", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nt\r\n")
		require.Equal(t, "t", second.read(1))
		first.leave()
		origin.write("2\r\nwo\r\n0\r\n\r\n")
		body, err = second.finish()
		require.NoError(t, err)
		require.Equal(t, "wo", body)
		require.Same(t, kept, d.waitIdle())
	})
}

// Origins can send a timeout response on an idle connection before they close
// it. It is no answer to the next request.
func TestDirectDiscardsQueuedIdleResponse(t *testing.T) {
	eachDirectClient(t, backendOptions{}, func(t *testing.T, d *directTest, dial func() directClient) {
		client := dial()
		client.get("/first")
		old := d.accept()
		old.serve("/first", okReply)
		_, err := client.finish()
		require.NoError(t, err)
		first := d.waitIdle()
		old.write("HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		eventually(t, "the response to arrive", func() bool { return !idleSocketOK(first.Conn) })

		client.get("/second")
		d.accept().serve("/second", "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond")
		body, err := client.finish()
		require.NoError(t, err)
		require.Equal(t, "second", body)
		old.requireClosed()
		require.NotSame(t, first, d.waitIdle())
	})
}

func TestDirectEligibility(t *testing.T) {
	if !supportsIdleCheck {
		t.Skip("direct forwarding unavailable")
	}
	base := http.DefaultTransport.(*http.Transport)
	custom := http.ProxyURL(&url.URL{Scheme: "http", Host: "proxy.test:3128"})
	proxy, err := OriginProxy(custom)(httptest.NewRequest(http.MethodGet, "http://origin.test/", nil))
	require.NoError(t, err)
	require.Equal(t, "proxy.test:3128", proxy.Host, "lost the selector of an application")
	require.Nil(t, OriginProxy(nil))
	for _, tc := range []struct {
		name string
		set  func(*http.Transport)
		want bool
	}{
		// What the server uses unless an application has changed the transport.
		{"default", func(tr *http.Transport) { tr.Proxy = OriginProxy(base.Proxy) }, true},
		{"no proxy", func(tr *http.Transport) { tr.Proxy = nil }, true},
		{"response timeout", func(tr *http.Transport) { tr.Proxy, tr.ResponseHeaderTimeout = nil, time.Second }, true},
		{"custom proxy", func(tr *http.Transport) { tr.Proxy = OriginProxy(custom) }, false},
		{"unlimited environment proxy", func(tr *http.Transport) { tr.Proxy = http.ProxyFromEnvironment }, false},
		{"no reuse", func(tr *http.Transport) { tr.Proxy, tr.DisableKeepAlives = nil, true }, false},
		{"added gzip", func(tr *http.Transport) { tr.Proxy, tr.DisableCompression = nil, false }, false},
		{"limited connections", func(tr *http.Transport) { tr.Proxy, tr.MaxConnsPerHost = nil, 1 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := NewBackendFromConfig(config.BackendConfig{OriginServer: "origin.test", OriginPort: "80"}, config.BackendHookPlan{})
			require.NoError(t, err)
			b.directMaxIdle = 8
			tr := base.Clone()
			tr.DisableCompression = true
			tc.set(tr)
			b.SetOriginTransport(tr)
			require.Equal(t, tc.want, b.direct != nil)
		})
	}
}
