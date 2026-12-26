package backend

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"go/build"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/internal/proxy_router"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

const (
	testIdleTimeout  = 2 * time.Minute
	testStallTimeout = 5 * time.Minute
)

// pipeEnd is one end of a net.Pipe with TCP addresses, so that the tests below
// can run minutes of fake time. Writes to it do not wait for the other end if
// queued is set.
type pipeEnd struct {
	net.Conn
	queued chan []byte
	closed chan struct{}
	once   sync.Once
}

func (c *pipeEnd) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }
func (c *pipeEnd) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 4321} }

func (c *pipeEnd) Write(p []byte) (int, error) {
	if c.queued == nil {
		return c.Conn.Write(p)
	}
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	case c.queued <- bytes.Clone(p):
		return len(p), nil
	}
}

func (c *pipeEnd) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (c *pipeEnd) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

// SetWriteDeadline does not apply to what is queued already.
func (c *pipeEnd) SetWriteDeadline(t time.Time) error {
	if c.queued != nil {
		return nil
	}
	return c.Conn.SetWriteDeadline(t)
}

// queue lets up to n writes wait for the other end, like a send buffer.
func (c *pipeEnd) queue(n int) {
	c.queued = make(chan []byte, n)
	go func() {
		for {
			select {
			case p := <-c.queued:
				if _, err := c.Conn.Write(p); err != nil {
					_ = c.Close()
					return
				}
			case <-c.closed:
				return
			}
		}
	}()
}

// pipePair returns a client, whose writes are queued, and a server.
func pipePair() (client, server *pipeEnd) {
	a, b := net.Pipe()
	client = &pipeEnd{Conn: a, closed: make(chan struct{})}
	server = &pipeEnd{Conn: b, closed: make(chan struct{})}
	client.queue(64)
	return client, server
}

type bubbleProxy struct {
	*Proxy
	b     *Backend
	ctx   context.Context
	roots *x509.CertPool
}

// startBubbleProxy runs the proxy and its origin within a synctest bubble.
func startBubbleProxy(t *testing.T, directIdle int, origin http.HandlerFunc) *bubbleProxy {
	t.Helper()
	certPEM, keyPEM, err := generateSelfSignedCert()
	require.NoError(t, err)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "edge.crt"), filepath.Join(dir, "edge.key")
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))
	b, err := NewBackendFromConfig(config.BackendConfig{
		Hostname: "one.test", TerminateTLS: true, TLSCertFile: certFile, TLSKeyFile: keyFile,
		OriginServer: "127.0.0.1", OriginPort: "80", DirectHTTPMaxIdle: directIdle,
	}, config.BackendHookPlan{})
	require.NoError(t, err)
	b.ClientIdleTimeout, b.ClientStallTimeout = testIdleTimeout, testStallTimeout

	ln := newConnectionListener(&net.TCPAddr{})
	srv := &http.Server{Handler: origin}
	go func() { _ = srv.Serve(ln) }()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		client, server := pipePair()
		select {
		case ln.incoming <- server:
			return client, nil
		case <-ctx.Done():
			_ = client.Close()
			return nil, ctx.Err()
		}
	}}
	b.SetOriginTransport(tr)
	require.Equal(t, directIdle > 0, b.canServeDirectH1())

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = b.Shutdown(ctx)
		b.CloseDirectConnections()
		tr.CloseIdleConnections()
		_ = srv.Close()
	})
	p := &bubbleProxy{b: b, ctx: ctx, roots: x509.NewCertPool()}
	p.roots.AppendCertsFromPEM(certPEM)
	p.Proxy = NewProxy(proxy_router.SniSniffer{MaxReadSize: 16 << 10, Timeout: 5 * time.Second}, map[string]*Backend{"one.test": b}, nil)
	return p
}

func (p *bubbleProxy) dial(t *testing.T, alpn string) *tls.Conn {
	t.Helper()
	client, server := pipePair()
	return p.dialOn(t, alpn, client, server)
}

func (p *bubbleProxy) dialOn(t *testing.T, alpn string, client, server *pipeEnd) *tls.Conn {
	t.Helper()
	go p.HandleConnectionContext(p.ctx, server)
	c := tls.Client(client, &tls.Config{RootCAs: p.roots, ServerName: "one.test", NextProtos: []string{alpn}})
	t.Cleanup(func() { _ = c.Close() })
	require.NoError(t, c.Handshake())
	// Far beyond every limit, but the monitor keeps fake time running.
	require.NoError(t, client.Conn.SetReadDeadline(time.Now().Add(10*testStallTimeout)))
	return c
}

// eachPath runs test with fake time on the standard and the direct path.
func eachPath(t *testing.T, test func(t *testing.T, directIdle int)) {
	for name, directIdle := range map[string]int{"standard": 0, "direct": 8} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { test(t, directIdle) })
		})
	}
}

const rawGet = "GET %s HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n"

// within checks a limit that is enforced at intervals.
func within(t *testing.T, limit, slack time.Duration, since time.Time) {
	t.Helper()
	took := time.Since(since)
	require.GreaterOrEqual(t, took, limit)
	require.LessOrEqual(t, took, limit+slack)
}

func TestIdleClientH1(t *testing.T) {
	eachPath(t, func(t *testing.T, directIdle int) {
		p := startBubbleProxy(t, directIdle, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
		// The direct path hands POST requests to a server of its own.
		for _, method := range []string{"GET", "POST"} {
			c := p.dial(t, "http/1.1")
			br := bufio.NewReader(c)
			var start time.Time
			for i := range 4 { // Each request starts the time again.
				if i > 0 {
					time.Sleep(testIdleTimeout - time.Second)
				}
				fmt.Fprintf(c, "%s / HTTP/1.1\r\nHost: one.test\r\n\r\n", method)
				resp, err := http.ReadResponse(br, nil)
				require.NoError(t, err)
				_, err = io.ReadAll(resp.Body)
				require.NoError(t, err)
				start = time.Now()
			}
			_, err := br.ReadByte()
			require.ErrorIs(t, err, io.EOF)
			within(t, testIdleTimeout, time.Second, start)
		}
	})
}

// PINGs keep a connection open against other limits, but are not requests.
func TestIdleClientH2(t *testing.T) {
	eachPath(t, func(t *testing.T, directIdle int) {
		for _, requests := range []int{0, 2} {
			p := startBubbleProxy(t, directIdle, func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(3300 * time.Millisecond) // This does not count as idle time.
				_, _ = io.WriteString(w, "ok")
			})
			c := newRawH2ClientOn(t, p.dial(t, "h2"))
			start := time.Now()
			for range requests {
				time.Sleep(testIdleTimeout - time.Second)
				require.Equal(t, http.StatusOK, c.wait(c.get("/")).status)
				start = time.Now()
			}
			for c.goAway == nil {
				if c.fr.WritePing(false, [8]byte{}) != nil {
					// This client reads a frame per second. The server can have
					// closed the connection by the time that it gets to GOAWAY.
					for c.goAway == nil && c.readFrame() {
					}
					break
				}
				if !c.readFrame() {
					break
				}
				time.Sleep(time.Second)
			}
			require.NotNil(t, c.goAway)
			require.Equal(t, http2.ErrCodeNo, c.goAwayCode)
			within(t, testIdleTimeout, 5*time.Second, start)
			for c.readFrame() {
			}
			within(t, testIdleTimeout, 10*time.Second, start)
		}
	})
}

// An idle connection can close just as a request arrives. GOAWAY tells the client
// whether it can send the request again. An upload that GOAWAY covered waited for
// its body forever: nobody read from the connection any more, not even to find out
// that the client had left.
func TestDirectH2IdleTimeoutDuringHeader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		t.Cleanup(func() { time.Sleep(time.Second) }) // The origin's server lingers, too.
		var uploads atomic.Int32
		p := startBubbleProxy(t, 8, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" {
				uploads.Add(1)
			}
			_, _ = io.Copy(io.Discard, r.Body)
		})
		h2 := newRawH2ClientOn(t, p.dial(t, "h2"))
		h2.wait(h2.get("/"))
		synctest.Wait()

		// The server takes a stream from the pool just before it decodes a header.
		sc, newStream := onlyH2Conn(t, p.b), h2StreamPool.New
		defer func() { h2StreamPool.New = newStream }()
		h2StreamPool.New = func() any {
			sc.startGracefulShutdown() // as after ClientIdleTimeout
			return newStream()
		}
		runtime.GC()
		runtime.GC() // The pool is empty now.

		id := h2.send(h2Req("POST", "/", ae), false)
		_, ok := h2.waitGoAway()
		require.True(t, ok)
		_ = h2.conn.Close()
		eventually(t, "the connection to end", func() bool { return len(h2Conns(p.b)) == 0 })
		require.Less(t, h2.goAwayLast, id)
		require.Zero(t, uploads.Load(), "the client can send it again")
	})
}

// A header that began together with the previous request has as long as others.
func TestHeaderTimeoutAfterPipelinedStart(t *testing.T) {
	eachPath(t, func(t *testing.T, directIdle int) {
		p := startBubbleProxy(t, directIdle, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
		c := p.dial(t, "http/1.1")
		br := bufio.NewReader(c)
		fmt.Fprintf(c, rawGet+"GET /second HTTP/1.1\r\nHo", "/")
		resp, err := http.ReadResponse(br, nil)
		require.NoError(t, err)
		_, err = io.ReadAll(resp.Body)
		require.NoError(t, err)
		start := time.Now()
		_, err = io.ReadAll(br)
		require.NoError(t, err)
		within(t, 10*time.Second, time.Second, start)
	})
}

// Longer than all limits.
const quietTime = testStallTimeout + time.Minute

// quietOrigin pauses for quietTime between the parts of a response.
func quietOrigin(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Upgrade") != "" {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			panic(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		for {
			b, err := rw.ReadByte()
			if err != nil {
				return
			}
			time.Sleep(quietTime)
			_, _ = conn.Write([]byte{b})
		}
	}
	time.Sleep(quietTime) // before the header
	for range 3 {
		_, _ = io.WriteString(w, "event\n")
		_ = http.NewResponseController(w).Flush()
		time.Sleep(quietTime)
	}
}

func TestQuietResponsesHaveNoLimit(t *testing.T) {
	const want = "event\nevent\nevent\n"
	eachPath(t, func(t *testing.T, directIdle int) {
		p := startBubbleProxy(t, directIdle, quietOrigin)

		h1 := p.dial(t, "http/1.1")
		require.NoError(t, h1.SetReadDeadline(time.Time{}))
		fmt.Fprintf(h1, rawGet, "/")
		resp, err := http.ReadResponse(bufio.NewReader(h1), nil)
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, want, string(body))

		conn := p.dial(t, "h2")
		require.NoError(t, conn.SetReadDeadline(time.Time{}))
		h2 := newRawH2ClientOn(t, conn)
		r := h2.wait(h2.get("/"))
		require.False(t, r.rst)
		require.Equal(t, want, string(r.body))

		ws := p.dial(t, "http/1.1")
		require.NoError(t, ws.SetReadDeadline(time.Time{}))
		br := bufio.NewReader(ws)
		_, _ = io.WriteString(ws, "GET / HTTP/1.1\r\nHost: one.test\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		resp, err = http.ReadResponse(br, nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
		for _, b := range []byte("ab") {
			_, err = ws.Write([]byte{b})
			require.NoError(t, err)
			got, err := br.ReadByte()
			require.NoError(t, err)
			require.Equal(t, b, got)
			time.Sleep(quietTime)
		}
	})
}

// endlessOrigin sends data until the proxy gives up.
func endlessOrigin(ended chan<- struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// ReverseProxy flushes on a timer without a length, and that timer waits
		// for a mutex, which stops fake time.
		switch r.URL.Path {
		case "/":
			_, _ = io.WriteString(w, "ok")
			return
		case "/buffered":
			w.Header().Set("Content-Length", strconv.Itoa(serverBuffer))
			_, _ = w.Write(make([]byte, serverBuffer))
			return
		}
		w.Header().Set("Content-Length", "1000000000000")
		buf := make([]byte, 64<<10)
		for {
			if _, err := w.Write(buf); err != nil {
				ended <- struct{}{}
				return
			}
		}
	}
}

func TestStalledClientReleasesOrigin(t *testing.T) {
	const slack = 2*testStallTimeout/stallChecks + time.Second
	eachPath(t, func(t *testing.T, directIdle int) {
		ended := make(chan struct{}, 1)
		p := startBubbleProxy(t, directIdle, endlessOrigin(ended))

		// These two stop reading from the socket.
		h1 := p.dial(t, "http/1.1")
		start := time.Now()
		fmt.Fprintf(h1, rawGet, "/endless")
		<-ended
		within(t, testStallTimeout, slack, start)

		h2 := newRawH2ClientOn(t, p.dial(t, "h2"), http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})
		require.NoError(t, h2.fr.WriteWindowUpdate(0, 1<<30))
		r := h2.resp(h2.get("/endless"))
		for len(r.body) == 0 {
			require.True(t, h2.readFrame())
		}
		start = time.Now()
		<-ended
		// It has time to read what it took, which includes a TLS handshake.
		took := int64(len(r.body) + 16<<10)
		within(t, testStallTimeout, slack+stallLimit(testStallTimeout, took)-testStallTimeout, start)

		// This one reads, but never grants credit for the response.
		h2 = newRawH2ClientOn(t, p.dial(t, "h2"), http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
		start = time.Now()
		small, endless := h2.get("/"), h2.get("/endless")
		for _, id := range []uint32{small, endless} {
			r := h2.wait(id)
			require.True(t, r.rst)
			require.Equal(t, http2.ErrCodeInternal, r.rstCode)
		}
		<-ended
		within(t, testStallTimeout, time.Second, start)
		// Only the response has ended.
		id := h2.get("/")
		require.NoError(t, h2.fr.WriteWindowUpdate(id, 100))
		require.Equal(t, "ok", string(h2.wait(id).body))
	})
}

// All stalled responses of a connection end, although the client goes on to
// send requests and to grant credit to the connection. It takes no response.
func TestStalledResponsesEndTogether(t *testing.T) {
	const streams, tick = 20, testStallTimeout / 15
	eachPath(t, func(t *testing.T, directIdle int) {
		ended := make(chan struct{}, streams)
		p := startBubbleProxy(t, directIdle, endlessOrigin(ended))
		conn := p.dial(t, "h2")
		h2 := newRawH2ClientOn(t, conn, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
		go func() { _, _ = io.Copy(io.Discard, conn) }()
		start := time.Now()
		for range streams {
			h2.get("/endless")
		}
		for time.Since(start) < testStallTimeout-tick {
			time.Sleep(tick)
			require.NoError(t, h2.fr.WriteWindowUpdate(0, 1))
			h2.get("/buffered")
			require.NoError(t, h2.fr.WriteRSTStream(h2.get("/"), http2.ErrCodeCancel))
		}
		require.Empty(t, ended)
		for range streams {
			<-ended
		}
		within(t, testStallTimeout, time.Second, start)
	})
}

// The time limit for the end of a response must not outlast the stream. The
// server would reset the stream again, and keep the connection in memory.
func TestFinishedStreamsStayClosed(t *testing.T) {
	eachPath(t, func(t *testing.T, directIdle int) {
		p := startBubbleProxy(t, directIdle, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
		p.b.ClientIdleTimeout = 0
		h2 := newRawH2ClientOn(t, p.dial(t, "h2"))
		for range 200 {
			var ids []uint32
			for range 10 {
				ids = append(ids, h2.get("/"))
				require.NoError(t, h2.fr.WriteRSTStream(h2.get("/"), http2.ErrCodeCancel))
			}
			for _, id := range ids {
				require.Equal(t, "ok", string(h2.wait(id).body))
			}
		}
		// Read on, because a response to a stream that was reset late can follow.
		read := make(chan struct{})
		go func() {
			defer close(read)
			for h2.readFrame() {
			}
		}()
		time.Sleep(2 * testStallTimeout)
		_ = h2.conn.Close()
		<-read
		resets := 0
		for _, r := range h2.resps {
			if r.rst {
				resets++
			}
		}
		require.Zero(t, resets)
	})
}

// Streams compete for the credit of their connection. One that gets none for a
// long time is not stalled while others do.
func TestConnectionCreditGoesToOthers(t *testing.T) {
	const streams = 30
	for _, tc := range []struct {
		name   string
		window int // of the connection
		every  time.Duration
		credit uint32
	}{
		{"small steps", h2DefaultWindow, testStallTimeout / 20, 1024},
		// The client reads for longer than the limit before it reports that.
		{"large steps", 4 << 20, testStallTimeout + time.Minute, 256 << 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ended := make(chan struct{}, streams)
				p := startBubbleProxy(t, 8, endlessOrigin(ended))
				h2 := newRawH2ClientOn(t, p.dial(t, "h2"), http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})
				h2.autoWindow = false
				if tc.window > h2DefaultWindow {
					require.NoError(t, h2.fr.WriteWindowUpdate(0, uint32(tc.window-h2DefaultWindow)))
				}
				first := h2.get("/endless")
				for len(h2.resp(first).body) < tc.window {
					require.True(t, h2.readFrame())
				}
				go func() { _, _ = io.Copy(io.Discard, h2.conn) }()
				for range streams - 1 {
					h2.get("/endless")
				}
				start, sent := time.Now(), int64(tc.window)
				for time.Since(start) < 3*testStallTimeout { // Most streams get nothing within the limit.
					time.Sleep(tc.every)
					require.NoError(t, h2.fr.WriteWindowUpdate(0, tc.credit))
					sent += int64(tc.credit)
				}
				require.Empty(t, ended)
				start = time.Now()
				for range streams {
					<-ended
				}
				extra := stallLimit(testStallTimeout, sent) - testStallTimeout
				within(t, extra+testStallTimeout/stallChecks, testStallTimeout, start)
			})
		})
	}
}

// A client that takes some data within each interval is slow, not stalled.
func TestSlowClientIsNotStalled(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789abcdef"), 8<<10) // 128 KiB
	eachPath(t, func(t *testing.T, directIdle int) {
		p := startBubbleProxy(t, directIdle, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = w.Write(body)
		})

		h1 := p.dial(t, "http/1.1")
		require.NoError(t, h1.SetReadDeadline(time.Time{}))
		fmt.Fprintf(h1, rawGet, "/")
		br := bufio.NewReaderSize(h1, 16)
		resp, err := http.ReadResponse(br, nil)
		require.NoError(t, err)
		var got bytes.Buffer
		for err == nil {
			time.Sleep(testStallTimeout - time.Second)
			_, err = io.CopyN(&got, resp.Body, 16<<10) // the largest TLS record
		}
		require.ErrorIs(t, err, io.EOF)
		require.True(t, bytes.Equal(body, got.Bytes()))

		conn := p.dial(t, "h2")
		require.NoError(t, conn.SetReadDeadline(time.Time{}))
		h2 := newRawH2ClientOn(t, conn, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
		h2.autoWindow = false
		require.NoError(t, h2.fr.WriteWindowUpdate(0, 1<<30))
		id := h2.get("/")
		r := h2.resp(id)
		for r.status == 0 {
			require.True(t, h2.readFrame())
		}
		for !r.done {
			time.Sleep(testStallTimeout - time.Second)
			require.NoError(t, h2.fr.WriteWindowUpdate(id, 32<<10)) // more than a single write
			for have := len(r.body); !r.done && len(r.body) < have+32<<10; {
				require.True(t, h2.readFrame())
			}
		}
		require.False(t, r.rst)
		require.True(t, bytes.Equal(body, r.body))
	})
}

// Clients report what they have read in steps, often only after half of a window
// of megabytes. One that reads slowly is then silent for longer than the limit.
func TestClientReportsReadDataInSteps(t *testing.T) {
	const (
		limit  = 30 * time.Second
		window = 1 << 20
		step   = window / 2
		pause  = time.Minute // less than 9 KB per second
	)
	body := bytes.Repeat([]byte("0123456789abcdef"), (window+2*step)/16+10)
	for _, tc := range []struct {
		name            string
		initial         uint32 // stream window in SETTINGS
		stream, conn    uint32 // added to the windows at the start
		perStreamCredit bool
	}{
		{"initial stream window", window, 0, 1 << 30, true},
		{"larger stream window", h2DefaultWindow, window - h2DefaultWindow, 1 << 30, true},
		{"connection window", 1 << 30, 0, window - h2DefaultWindow, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eachPath(t, func(t *testing.T, directIdle int) {
				p := startBubbleProxy(t, directIdle, func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Length", strconv.Itoa(len(body)))
					// The proxy's handler has returned when the rest waits for credit.
					_, _ = w.Write(body[:window+2*step])
					_ = http.NewResponseController(w).Flush()
					_, _ = w.Write(body[window+2*step:])
				})
				p.b.ClientStallTimeout = limit
				h2 := newRawH2ClientOn(t, p.dial(t, "h2"), http2.Setting{ID: http2.SettingInitialWindowSize, Val: tc.initial})
				h2.autoWindow = false
				require.NoError(t, h2.fr.WriteWindowUpdate(0, tc.conn))
				id := h2.get("/")
				if tc.stream > 0 {
					require.NoError(t, h2.fr.WriteWindowUpdate(id, tc.stream))
				}
				creditTo := uint32(0)
				if tc.perStreamCredit {
					creditTo = id
				}
				r := h2.resp(id)
				for granted := window; ; granted += step {
					for !r.done && len(r.body) < min(granted, len(body)) {
						require.True(t, h2.readFrame())
					}
					require.False(t, r.rst, "the response ended after %d bytes", len(r.body))
					if len(r.body) == len(body) {
						break
					}
					time.Sleep(pause)
					require.NoError(t, h2.fr.WriteWindowUpdate(creditTo, step))
				}
				require.True(t, bytes.Equal(body, r.body))
			})
		})
	}
}

// Such a client can also have read megabytes from its socket into memory, or into
// a file like a proxy that buffers responses. It does not read from the socket
// again before it has used them.
func TestClientReadsAheadIntoMemory(t *testing.T) {
	const limit, ahead = 30 * time.Second, 4 << 20
	eachPath(t, func(t *testing.T, directIdle int) {
		body := bytes.Repeat([]byte("0123456789abcdef"), (ahead+ahead/2)/16)
		ended := make(chan struct{}, 2)
		p := startBubbleProxy(t, directIdle, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/endless" {
				endlessOrigin(ended)(w, r)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = w.Write(body)
		})
		p.b.ClientStallTimeout = limit
		clientH1 := func(path string) *bufio.Reader {
			conn := p.dial(t, "http/1.1")
			fmt.Fprintf(conn, rawGet, path)
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, nil)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			_, err = io.CopyN(io.Discard, br, ahead)
			require.NoError(t, err)
			return br
		}
		h1 := clientH1("/")
		time.Sleep(5 * limit)
		_, err := io.CopyN(io.Discard, h1, int64(len(body)-ahead))
		require.NoError(t, err)

		_ = clientH1("/endless")
		start := time.Now()
		<-ended
		within(t, 7*limit, limit/stallChecks+time.Second, start)

		clientH2 := func(path string) (*rawH2Client, *rawH2Resp) {
			h2 := newRawH2ClientOn(t, p.dial(t, "h2"), http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})
			h2.autoWindow = false
			require.NoError(t, h2.fr.WriteWindowUpdate(0, 1<<30))
			r := h2.resp(h2.get(path))
			for len(r.body) < ahead {
				require.True(t, h2.readFrame())
			}
			return h2, r
		}
		h2, r := clientH2("/")
		time.Sleep(5 * limit)
		for !r.done && h2.readFrame() {
		}
		require.True(t, bytes.Equal(body, r.body), "received %d bytes", len(r.body))

		_, _ = clientH2("/endless")
		start = time.Now()
		<-ended
		within(t, 7*limit, limit/stallChecks+time.Second, start)
	})
}

func TestStallLimit(t *testing.T) {
	const limit = 5 * time.Minute
	require.Equal(t, limit, stallLimit(limit, 0))
	require.Equal(t, limit, stallLimit(limit, serverBuffer)) // which may not have been sent
	require.Equal(t, limit+21*time.Minute+20*time.Second, stallLimit(limit, 10<<20))
	require.Equal(t, 7*limit, stallLimit(limit, 16<<20))
	require.Equal(t, 7*limit, stallLimit(limit, math.MaxInt64))
	require.Equal(t, time.Duration(math.MaxInt64), stallLimit(math.MaxInt64, 16<<20))
}

// The data that uses up the first credit of a connection counts as well.
func TestDefaultConnectionWindowExtendsStallTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := startBubbleProxy(t, 8, endlessOrigin(make(chan struct{}, 1)))
		h2 := newRawH2ClientOn(t, p.dial(t, "h2"), http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})
		h2.autoWindow = false
		r := h2.resp(h2.get("/endless"))
		for len(r.body) < h2DefaultWindow {
			require.True(t, h2.readFrame())
		}
		start := time.Now()
		for !r.done {
			require.True(t, h2.readFrame())
		}
		within(t, testStallTimeout+7*time.Second, time.Second, start)
	})
}

// Everything on a connection counts, whichever response it belongs to and however
// the client has granted the credit for it. A client that enlarges its windows
// step by step, before it reads anything, looks like one that has read each step.
func TestUnreadDataOfConnectionCounts(t *testing.T) {
	const (
		limit = 30 * time.Second
		step  = 256 << 10
		steps = 4
		// At the lowest speed that is supported.
		pause = steps*step/minReadRate*time.Second - time.Second
	)
	body := bytes.Repeat([]byte("0123456789abcdef"), step/16)
	for name, streams := range map[string]int{"one download with a growing window": 1, "parallel downloads": steps} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := startBubbleProxy(t, 8, func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Length", strconv.Itoa(step*(steps/streams)+step))
					for range steps/streams + 1 {
						_, _ = w.Write(body)
					}
				})
				p.b.ClientStallTimeout = limit
				h2 := newRawH2ClientOn(t, p.dial(t, "h2"), http2.Setting{ID: http2.SettingInitialWindowSize, Val: step})
				h2.autoWindow = false
				require.NoError(t, h2.fr.WriteWindowUpdate(0, 1<<30))
				var ids []uint32
				for range streams {
					ids = append(ids, h2.get("/"))
				}
				received := func(n int) {
					for _, id := range ids {
						for r := h2.resp(id); len(r.body) < n; {
							require.True(t, h2.readFrame())
							require.False(t, r.rst, "a response ended after %d bytes", len(r.body))
						}
					}
				}
				received(step)
				for n := 2; n <= steps/streams; n++ {
					require.NoError(t, h2.fr.WriteWindowUpdate(ids[0], step))
					received(n * step)
				}
				time.Sleep(pause) // It reads everything before it reports anything.
				for _, id := range ids {
					require.NoError(t, h2.fr.WriteWindowUpdate(id, step))
				}
				received((steps/streams + 1) * step)
			})
		})
	}
}

// Only the data that a client may have yet to read gives it more time, and not
// without end.
func TestUnreadDataExtendsStallTimeout(t *testing.T) {
	const limit, window = 30 * time.Second, 4 << 20
	eachPath(t, func(t *testing.T, directIdle int) {
		ended := make(chan struct{}, 2)
		p := startBubbleProxy(t, directIdle, endlessOrigin(ended))
		p.b.ClientStallTimeout = limit
		h2 := newRawH2ClientOn(t, p.dial(t, "h2"), http2.Setting{ID: http2.SettingInitialWindowSize, Val: window})
		h2.autoWindow = false
		require.NoError(t, h2.fr.WriteWindowUpdate(0, 1<<30))
		large := h2.get("/endless")
		for len(h2.resp(large).body) < window {
			require.True(t, h2.readFrame())
		}
		require.NoError(t, h2.fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}))
		start := time.Now()
		require.Equal(t, http2.ErrCodeInternal, h2.wait(h2.get("/endless")).rstCode)
		if directIdle > 0 { // The client may have to read the large response first.
			within(t, 7*limit, time.Second, start)
			return
		}
		within(t, limit, time.Second, start)
		require.False(t, h2.resp(large).done)
		require.Equal(t, http2.ErrCodeInternal, h2.wait(large).rstCode)
		within(t, 7*limit, time.Second, start)
	})
}

func TestStallConnKeepsWriteDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		c := &stallConn{Conn: server, limit: testStallTimeout}
		write := func(limit time.Duration) {
			t.Helper()
			start := time.Now()
			_, err := c.Write([]byte("data"))
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			within(t, limit, 0, start)
		}
		require.NoError(t, c.SetWriteDeadline(time.Now().Add(time.Second)))
		write(time.Second)
		write(0)

		// A new deadline applies to a write that already waits.
		require.NoError(t, c.SetDeadline(time.Time{}))
		time.AfterFunc(3*time.Second, func() { _ = c.SetWriteDeadline(aLongTimeAgo) })
		write(3 * time.Second)

		// None of these closed the connection.
		require.NoError(t, c.SetWriteDeadline(time.Time{}))
		go func() { _, _ = io.ReadFull(client, make([]byte, 4)) }()
		_, err := c.Write([]byte("data"))
		require.NoError(t, err)

		write(testStallTimeout + testStallTimeout/stallChecks)
		_, err = c.Write([]byte("data"))
		require.True(t, errors.Is(err, io.ErrClosedPipe), "%v", err)
	})
}

// The time for unread data is no multiple of the time between checks.
func TestStallConnEndsOnTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		c := &stallConn{Conn: server, limit: testStallTimeout}
		c.sent.Store(5 * minReadRate)
		start := time.Now()
		_, err := c.Write([]byte("data"))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		within(t, testStallTimeout+5*time.Second+testStallTimeout/stallChecks, 0, start)
	})
}

// gatedWriter is a response whose writes wait for the test, as they do for
// flow-control credit.
type gatedWriter struct {
	header   http.Header
	gate     chan struct{}
	expired  chan struct{}
	once     sync.Once
	deadline time.Time // for what the server sends after the handler
	taken    int64
}

func newGatedWriter() *gatedWriter {
	return &gatedWriter{header: http.Header{}, gate: make(chan struct{}), expired: make(chan struct{})}
}

func (w *gatedWriter) Write(p []byte) (int, error) {
	select {
	case <-w.gate:
		w.taken += int64(len(p))
		return len(p), nil
	case <-w.expired:
		return len(p) / 2, os.ErrDeadlineExceeded // sent before the client stalled
	}
}

func (w *gatedWriter) Header() http.Header { return w.header }

// WriteHeader waits only for informational responses. A final header goes out
// with the body.
func (w *gatedWriter) WriteHeader(code int) {
	if code < 200 {
		_, _ = w.Write(nil)
	}
}

func (w *gatedWriter) SetWriteDeadline(t time.Time) error {
	if t.Before(time.Now()) {
		w.once.Do(func() { close(w.expired) })
	} else {
		w.deadline = t
	}
	return nil
}

// The servers send a response after others with priority. It is not stalled
// while these move. All responses of a connection share this information.
func TestStallTimeoutAllowsForPriorities(t *testing.T) {
	t.Run("h2", func(t *testing.T) { // matters since Go 1.27
		synctest.Test(t, func(t *testing.T) {
			ended := make(chan struct{}, 2)
			p := startBubbleProxy(t, 0, endlessOrigin(ended))
			h2 := newRawH2ClientOn(t, p.dial(t, "h2"), http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})
			h2.autoWindow = false
			resps := []*rawH2Resp{
				h2.resp(h2.get("/endless", [2]string{"priority", "u=0"})),
				h2.resp(h2.get("/endless", [2]string{"priority", "u=7"})),
			}
			granted := h2DefaultWindow
			for start := time.Now(); time.Since(start) < 3*testStallTimeout; granted += responseBufferSize {
				for len(resps[0].body)+len(resps[1].body) < granted {
					require.True(t, h2.readFrame())
				}
				time.Sleep(testStallTimeout / stallChecks / 2)
				require.NoError(t, h2.fr.WriteWindowUpdate(0, responseBufferSize))
			}
			require.Empty(t, ended)
			start := time.Now()
			for !resps[0].done && !resps[1].done {
				require.True(t, h2.readFrame())
			}
			last := resps[0]
			if last.done {
				last = resps[1]
			}
			for !last.done {
				require.True(t, h2.readFrame())
			}
			limit := stallLimit(testStallTimeout, int64(len(last.body)))
			within(t, limit-testStallTimeout/stallChecks, 2*testStallTimeout/stallChecks, start)
			<-ended
			<-ended
		})
	})
	t.Run("h3", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := startBubbleProxy(t, 0, endlessOrigin(make(chan struct{}, 2)))
			h := p.b.HTTP3Handler(p.ctx)
			first, second := newGatedWriter(), newGatedWriter()
			var wg sync.WaitGroup
			for _, w := range []*gatedWriter{first, second} {
				r, err := http.NewRequestWithContext(t.Context(), "GET", "https://one.test/endless", nil)
				require.NoError(t, err)
				r.ProtoMajor = 3
				wg.Go(func() { h.ServeHTTP(w, r) })
			}
			for start := time.Now(); time.Since(start) < 5*testStallTimeout; {
				time.Sleep(testStallTimeout / stallChecks / 2)
				first.gate <- struct{}{}
			}
			select {
			case <-second.expired:
				t.Fatal("ended a response that waited for another")
			default:
			}
			start := time.Now()
			<-second.expired
			within(t, testStallTimeout/stallChecks, time.Second, start)
			wg.Wait()
			within(t, stallLimit(testStallTimeout, first.taken), time.Second, start)
		})
	})
}

// The servers keep up to 4 KB of a response until its handler has returned. This rest
// can also have to wait for others, here because these use up a slow connection.
func TestStallTimeoutAllowsForPrioritiesAtEnd(t *testing.T) {
	const long = 9 * testStallTimeout // The longest limit for a write is 7 times as long.
	t.Run("h2", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			endless := endlessOrigin(make(chan struct{}, 2))
			p := startBubbleProxy(t, 0, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/endless" {
					endless(w, r)
					return
				}
				_, _ = io.WriteString(w, "ok")
			})
			h2 := newRawH2ClientOn(t, p.dial(t, "h2"), http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})
			require.NoError(t, h2.fr.WriteWindowUpdate(0, 1<<30))
			large := []uint32{h2.get("/endless", [2]string{"priority", "u=1"}), h2.get("/endless", [2]string{"priority", "u=1"})}
			for _, id := range large { // They have to take turns, or there would be gaps.
				for len(h2.resp(id).body) == 0 {
					require.True(t, h2.readFrame())
				}
			}
			synctest.Wait() // until both have more to send
			id := h2.get("/", [2]string{"priority", "u=5"})
			small := h2.resp(id)
			for start := time.Now(); time.Since(start) < long; time.Sleep(testStallTimeout / 1000) {
				require.True(t, h2.readFrame())
				require.False(t, small.rst, "ended after %v", time.Since(start))
			}
			if slices.Contains(build.Default.ReleaseTags, "go1.27") { // Before, the server took turns.
				require.Empty(t, small.body, "the test needs a response that waits")
			}
			for _, id := range large {
				require.NoError(t, h2.fr.WriteRSTStream(id, http2.ErrCodeCancel))
			}
			require.Equal(t, "ok", string(h2.wait(id).body))
		})
	})
	for _, moves := range []bool{true, false} {
		t.Run(fmt.Sprintf("h3/others_move=%t", moves), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := &Backend{ClientStallTimeout: testStallTimeout}
				h := b.limitStalls(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/small" {
						_, _ = io.WriteString(w, "ok")
						return
					}
					for {
						if _, err := w.Write(make([]byte, responseBufferSize)); err != nil {
							return
						}
					}
				}), new(connActivity))
				large, small := newGatedWriter(), &bufferingWriter{newGatedWriter()}
				var wg sync.WaitGroup
				defer wg.Wait()
				serve := func(w http.ResponseWriter, path string) <-chan struct{} {
					r, err := http.NewRequestWithContext(t.Context(), "GET", "https://one.test"+path, nil)
					require.NoError(t, err)
					r.ProtoMajor = 3
					ended := make(chan struct{}, 1)
					wg.Go(func() {
						h.ServeHTTP(w, r)
						ended <- struct{}{}
					})
					synctest.Wait()
					return ended
				}
				serve(large, "/large")
				start := time.Now()
				ended := serve(small, "/small")
				limit := testStallTimeout
				if moves {
					for time.Since(start) < long {
						time.Sleep(testStallTimeout / stallChecks / 2)
						large.gate <- struct{}{}
					}
					require.Empty(t, ended, "it has to wait for the other one")
					start, limit = time.Now(), testStallTimeout/stallChecks
				}
				<-ended
				within(t, limit, time.Second, start)
				require.Zero(t, small.deadline, "it has ended, so it must not get more time")
			})
		})
	}
}

// Such a rest also has a limit if the client takes neither response.
func TestStalledEndOfResponse(t *testing.T) {
	eachPath(t, func(t *testing.T, directIdle int) {
		p := startBubbleProxy(t, directIdle, endlessOrigin(make(chan struct{}, 1)))
		h2 := newRawH2ClientOn(t, p.dial(t, "h2"), http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
		h2.autoWindow = false
		large := h2.get("/endless")
		require.NoError(t, h2.fr.WriteWindowUpdate(large, 40_000))
		for len(h2.resp(large).body) < 40_000 {
			require.True(t, h2.readFrame())
		}
		start := time.Now()
		small := h2.resp(h2.get("/"))
		for !small.rst {
			require.True(t, h2.readFrame())
		}
		within(t, testStallTimeout, 2*testStallTimeout/stallChecks, start)
	})
}

// The server adds the trailers to the request that it has passed on.
func TestStallTimeoutKeepsRequest(t *testing.T) {
	r := httptest.NewRequest("GET", "https://one.test/", nil)
	r.ProtoMajor = 3
	b := &Backend{ClientStallTimeout: testStallTimeout}
	b.limitStalls(http.HandlerFunc(func(_ http.ResponseWriter, got *http.Request) {
		require.Same(t, r, got)
	}), nil).ServeHTTP(newGatedWriter(), r)
}

// The end of one stalled response must not spare the others on its connection.
func TestStalledResponsesEndOnTheirOwn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &Backend{ClientStallTimeout: testStallTimeout}
		h := b.limitStalls(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(make([]byte, responseBufferSize))
		}), new(connActivity))
		r, err := http.NewRequestWithContext(t.Context(), "GET", "https://one.test/", nil)
		require.NoError(t, err)
		r.ProtoMajor = 3
		var wg sync.WaitGroup
		for range 10 {
			time.Sleep(time.Second)
			wg.Go(func() {
				start := time.Now()
				h.ServeHTTP(newGatedWriter(), r.Clone(r.Context()))
				if took := time.Since(start); took != testStallTimeout {
					t.Errorf("ended after %v", took)
				}
			})
		}
		wg.Wait()
	})
}

// ReverseProxy ignores that a flush fails. A stalled event stream must still end,
// although the origin sends nothing more that would have to be written.
func TestStalledFlushReleasesOrigin(t *testing.T) {
	ended := make(chan struct{})
	p := startBubbleProxy(t, 0, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: 1\n\n")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
		close(ended)
	})
	p.b.ClientStallTimeout = 100 * time.Millisecond
	ctx := context.WithValue(t.Context(), http.ServerContextKey, &http.Server{})
	r, err := http.NewRequestWithContext(ctx, "GET", "https://one.test/", nil)
	require.NoError(t, err)
	r.ProtoMajor = 3
	go func() {
		defer func() { _ = recover() }() // This is how the server learns of it.
		p.b.HTTP3Handler(p.ctx).ServeHTTP(&bufferingWriter{newGatedWriter()}, r)
	}()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the origin's response is still open")
	}
}

// bufferingWriter keeps what is written until it is flushed, like HTTP/3 with the
// first 4 KB of a response.
type bufferingWriter struct{ *gatedWriter }

func (w *bufferingWriter) Write(p []byte) (int, error) { return len(p), nil }

func (w *bufferingWriter) FlushError() error {
	_, err := w.gatedWriter.Write(nil)
	return err
}

// HTTP/3 also applies flow control to the headers of informational responses.
func TestStalledInformationalResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &Backend{ClientStallTimeout: testStallTimeout}
		h := b.limitStalls(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusEarlyHints)
		}), nil)
		r, err := http.NewRequestWithContext(t.Context(), "GET", "https://one.test/", nil)
		require.NoError(t, err)
		r.ProtoMajor = 3
		start, w := time.Now(), newGatedWriter()
		h.ServeHTTP(w, r)
		within(t, testStallTimeout, 0, start)
		require.Zero(t, w.deadline, "it has ended, so it must not get more time")
	})
}

// HTTP/3 sends a header without a body only after the handler, and a large one
// can wait for credit.
func TestHeaderAfterHandlerHasTimeLimit(t *testing.T) {
	b := &Backend{ClientStallTimeout: testStallTimeout}
	h := b.limitStalls(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), nil)
	r, err := http.NewRequestWithContext(t.Context(), "GET", "https://one.test/", nil)
	require.NoError(t, err)
	r.ProtoMajor = 3
	w := newGatedWriter()
	h.ServeHTTP(w, r)
	require.WithinDuration(t, time.Now().Add(testStallTimeout), w.deadline, time.Minute)
}

// Tunnels can be silent or blocked for as long as their ends like.
func TestTunnelHasNoStallTimeout(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	for _, terminate := range []bool{true, false} {
		b := &Backend{TerminateTLS: terminate, ClientStallTimeout: testStallTimeout}
		_, limited := b.replayConn(server, nil).(*proxy_router.PeekedConn).Conn.(*stallConn)
		require.Equal(t, terminate, limited)
	}
}
