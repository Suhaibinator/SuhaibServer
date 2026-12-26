package backend

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// h2BackendOptions adjusts a direct backend and the sockets on either side.
type h2BackendOptions struct {
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	wrapConn func(net.Conn) net.Conn // client connections, below TLS
	policy   *directPolicy           // must keep the backend off the direct path
}

// directPolicy is what the direct path does not implement.
type directPolicy struct {
	mtls       bool
	mtlsPolicy *config.MTLSPolicy
	hooks      config.BackendHookPlan
	metrics    bool
}

func startH2BackendOptions(t *testing.T, host, port string, o h2BackendOptions) (*Backend, string, *x509.CertPool) {
	t.Helper()
	if !supportsIdleCheck {
		t.Skip("direct forwarding unavailable")
	}
	certPEM, keyPEM, err := generateSelfSignedCert()
	require.NoError(t, err)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "edge.crt"), filepath.Join(dir, "edge.key")
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	cfg := config.BackendConfig{
		Hostname: "one.test", TerminateTLS: true, TLSCertFile: certFile, TLSKeyFile: keyFile,
		OriginServer: host, OriginPort: port, DirectHTTPMaxIdle: 8,
	}
	var policy directPolicy
	if o.policy != nil {
		policy = *o.policy
	}
	if policy.mtls {
		cfg.MTLSEnabled, cfg.MTLSPolicy, cfg.RootCAFile = true, policy.mtlsPolicy, certFile
	}
	b, err := NewBackendFromConfig(cfg, policy.hooks)
	require.NoError(t, err)
	routeOneTest(b)
	if o.dial == nil {
		o.dial = dialLoopback
	}
	tr := &http.Transport{DialContext: o.dial}
	b.SetOriginTransport(tr)
	if policy.metrics {
		b.metrics = &Metrics{}
	}
	if o.policy == nil {
		require.True(t, b.canServeDirectH1())
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		_ = ln.Close()
		sctx, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer stop()
		_ = b.Shutdown(sctx)
		cancel()
		tr.CloseIdleConnections()
		b.CloseDirectConnections()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if o.wrapConn != nil {
				c = o.wrapConn(c)
			}
			go func() { _ = b.HandleContext(ctx, c, "one.test") }()
		}
	}()
	return b, ln.Addr().String(), roots
}

func startHTTPOrigin(t *testing.T, h http.HandlerFunc) (host, port string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	// Accept more than the proxy does, so that tests of the proxy's limits
	// cannot pass because of the origin's.
	srv := &http.Server{Handler: h, MaxHeaderBytes: 8 << 20}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	host, port, _ = net.SplitHostPort(ln.Addr().String())
	return host, port
}

// writeGate is a client socket whose writes the test can hold back, standing
// in for a client that has stopped reading and a full send buffer.
type writeGate struct {
	net.Conn
	mu      sync.Mutex
	cond    *sync.Cond
	held    bool
	allow   int // writes let through while held
	waiting int
	closed  bool
}

func newWriteGate(c net.Conn) *writeGate {
	g := &writeGate{Conn: c}
	g.cond = sync.NewCond(&g.mu)
	return g
}

func (g *writeGate) Write(p []byte) (int, error) {
	g.mu.Lock()
	for g.held && g.allow == 0 && !g.closed {
		g.waiting++
		g.cond.Broadcast()
		g.cond.Wait()
		g.waiting--
	}
	if g.held && g.allow > 0 {
		g.allow--
	}
	g.mu.Unlock()
	return g.Conn.Write(p)
}

func (g *writeGate) Close() error {
	g.mu.Lock()
	g.closed = true
	g.cond.Broadcast()
	g.mu.Unlock()
	return g.Conn.Close()
}

func (g *writeGate) hold(on bool) {
	g.mu.Lock()
	g.held = on
	g.cond.Broadcast()
	g.mu.Unlock()
}

func (g *writeGate) let(n int) {
	g.mu.Lock()
	g.allow += n
	g.cond.Broadcast()
	g.mu.Unlock()
}

func (g *writeGate) blocked() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.waiting > 0 && g.allow == 0
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func onlyH2Conn(t *testing.T, b *Backend) *directH2Conn {
	t.Helper()
	var c *directH2Conn
	eventually(t, "one h2 connection", func() bool {
		conns := h2Conns(b)
		if len(conns) != 1 {
			return false
		}
		c = conns[0]
		return true
	})
	return c
}

func countStacks(all ...string) int {
	buf := make([]byte, 16<<20)
	buf = buf[:runtime.Stack(buf, true)]
	n := 0
	for g := range strings.SplitSeq(string(buf), "\n\n") {
		ok := true
		for _, s := range all {
			ok = ok && strings.Contains(g, s)
		}
		if ok {
			n++
		}
	}
	return n
}

// An origin that answers before the upload ends leaves http.Transport's write
// loop reading the request body. Finishing the stream must unblock it.
func TestDirectH2EarlyResponseReleasesBodyReader(t *testing.T) {
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "3")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_, _ = io.WriteString(w, "big")
	})
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots)
	for range 40 {
		id := c.send(h2Req("POST", "/up", [2]string{"content-length", "1000000"}), false)
		require.NoError(t, c.fr.WriteData(id, false, make([]byte, 1000)))
		r := c.wait(id)
		require.Equal(t, http.StatusRequestEntityTooLarge, r.status)
		// RFC 9113 8.1: tell the client to stop sending the rest.
		for !r.rst && c.readFrame() {
		}
		require.True(t, r.rst)
		require.Equal(t, http2.ErrCodeNo, r.rstCode)
	}
	eventually(t, "blocked body readers to exit", func() bool {
		return countStacks("writeLoop", "(*h2Body).Read") == 0
	})
}

// Shutdown must not cut off responses that a slow client is still reading,
// although its WINDOW_UPDATE frames keep arriving after the last write.
func TestDirectH2ShutdownKeepsSlowDownloads(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	})
	for round := range 3 {
		b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
		c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})
		require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<30))
		ids := make([]uint32, 4)
		for i := range ids {
			ids[i] = c.get("/big")
		}
		// Shutdown rightly refuses requests the server has not read yet.
		sc := onlyH2Conn(t, b)
		eventually(t, "the server to start every request", func() bool {
			return sc.fastStreams.Load()+sc.slowStreams.Load() == uint64(len(ids))
		})
		for c.resp(ids[0]).status == 0 {
			require.True(t, c.readFrame())
		}
		done := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			done <- b.Shutdown(ctx)
		}()
		for i := 0; ; i++ {
			if i%8 == 0 {
				time.Sleep(time.Millisecond)
			}
			if !c.readFrame() {
				break
			}
		}
		for _, id := range ids {
			require.Truef(t, c.resp(id).done, "round %d stream %d cut off at %d of %d bytes", round, id, len(c.resp(id).body), len(body))
			require.True(t, bytes.Equal(body, c.resp(id).body))
		}
		require.NoError(t, <-done)
		require.NotNil(t, c.goAway)
	}
}

// The last response may still be queued behind another goroutine's blocked
// write when the client's next frame reaches the reader.
func TestDirectH2ShutdownWritesQueuedResponse(t *testing.T) {
	release := make(chan struct{})
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.Header().Set("Content-Length", "2")
		_, _ = io.WriteString(w, "ok")
	})
	var gate atomic.Pointer[writeGate]
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{wrapConn: func(c net.Conn) net.Conn {
		g := newWriteGate(c)
		gate.Store(g)
		return g
	}})
	c := newRawH2Client(t, addr, roots)
	id := c.get("/x")
	require.NoError(t, c.fr.WritePing(false, [8]byte{1}))
	for len(c.pingAcks) == 0 {
		require.True(t, c.readFrame())
	}
	g := gate.Load()
	g.hold(true)
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done <- b.Shutdown(ctx)
	}()
	eventually(t, "GOAWAY write to block", g.blocked)
	close(release)
	sc := onlyH2Conn(t, b)
	eventually(t, "handler to finish", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return sc.handlers == 0
	})
	require.NoError(t, c.fr.WriteWindowUpdate(0, 1000))
	time.Sleep(50 * time.Millisecond)
	g.hold(false)
	require.Equal(t, "ok", string(c.wait(id).body))
	_ = c.conn.Close()
	require.NoError(t, <-done)
}

// A client may finish sending before it reads. With downloads filling the
// socket, uploads, new requests and resets must still be processed.
func TestDirectH2ReaderNotBlockedByUnreadOutput(t *testing.T) {
	var started, small, canceled atomic.Int32
	var uploaded atomic.Int64
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/huge":
			started.Add(1)
			w.Header().Set("Content-Length", strconv.Itoa(1<<30))
			chunk := make([]byte, 64<<10)
			for r.Context().Err() == nil {
				if _, err := w.Write(chunk); err != nil {
					break
				}
			}
			canceled.Add(1)
		case "/upload":
			n, _ := io.Copy(io.Discard, r.Body)
			uploaded.Store(n)
		default:
			small.Add(1)
		}
	})
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1<<31 - 1})
	require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<31-1-65535))
	first := c.get("/huge")
	c.get("/huge")
	sc := onlyH2Conn(t, b)
	eventually(t, "output to back up", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return started.Load() == 2 && sc.flushing && len(sc.wbuf) >= h2MaxPendingWrite
	})

	// Nothing below reads from the connection.
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	require.NoError(t, c.fr.WriteWindowUpdate(0, 1))
	const size = 60 * 16384
	c.get("/small")
	up := c.send(h2Req("POST", "/upload"), false)
	for range 60 {
		require.NoError(t, c.fr.WriteData(up, false, make([]byte, 16384)))
	}
	require.NoError(t, c.fr.WriteData(up, true, nil))
	require.NoError(t, c.fr.WriteRSTStream(first, http2.ErrCodeCancel))
	eventually(t, "request, upload and reset to reach the origin", func() bool {
		return small.Load() == 1 && uploaded.Load() == size && canceled.Load() == 1
	})
}

// A client that provokes replies without reading them is disconnected rather
// than allowed to grow the output queue.
func TestDirectH2UnreadControlFramesAreLimited(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	var gate atomic.Pointer[writeGate]
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{wrapConn: func(c net.Conn) net.Conn {
		g := newWriteGate(c)
		gate.Store(g)
		return g
	}})
	c := newRawH2Client(t, addr, roots)
	c.wait(c.get("/warm"))
	sc := onlyH2Conn(t, b)
	gate.Load().hold(true)
	for range 3 * h2MaxQueuedControl {
		if c.fr.WritePing(false, [8]byte{}) != nil {
			break
		}
	}
	eventually(t, "connection to be closed", func() bool { return len(h2Conns(b)) == 0 })
	sc.mu.Lock()
	defer sc.mu.Unlock()
	require.True(t, sc.closed)
}

// hangingDialer blocks dials until released or canceled.
type hangingDialer struct {
	active  atomic.Int32
	hang    atomic.Bool
	release chan struct{}
	// ignoreCancel keeps a canceled dial running, to hold its handler.
	ignoreCancel bool
}

func (d *hangingDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.hang.Load() {
		d.active.Add(1)
		defer d.active.Add(-1)
		done := ctx.Done()
		if d.ignoreCancel {
			done = nil
		}
		select {
		case <-d.release:
		case <-done:
			return nil, ctx.Err()
		}
	}
	return dialLoopback(context.WithoutCancel(ctx), network, addr)
}

func TestDirectH2ResetCancelsOriginDial(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	d := &hangingDialer{release: make(chan struct{})}
	defer close(d.release)
	d.hang.Store(true)
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{dial: d.dial})
	c := newRawH2Client(t, addr, roots)
	var ids []uint32
	for range h2MaxConcurrentStreams {
		ids = append(ids, c.get("/hang"))
	}
	eventually(t, "every dial to hang", func() bool { return d.active.Load() == h2MaxConcurrentStreams })
	for _, id := range ids {
		require.NoError(t, c.fr.WriteRSTStream(id, http2.ErrCodeCancel))
	}
	eventually(t, "canceled dials to stop", func() bool { return d.active.Load() == 0 })
	d.hang.Store(false)
	require.Equal(t, 200, c.wait(c.get("/after")).status)
}

// With every handler slot held by canceled streams, later streams queue.
func holdAllHandlers(t *testing.T) (c *rawH2Client, sc *directH2Conn, release func()) {
	host, port := startHTTPOrigin(t, echoRequest)
	d := &hangingDialer{release: make(chan struct{}), ignoreCancel: true}
	d.hang.Store(true)
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{dial: d.dial})
	release = sync.OnceFunc(func() {
		d.hang.Store(false)
		close(d.release)
	})
	t.Cleanup(release)
	c = newRawH2Client(t, addr, roots)
	var ids []uint32
	for range h2MaxConcurrentStreams {
		ids = append(ids, c.get("/hang"))
	}
	eventually(t, "every dial to hang", func() bool { return d.active.Load() == h2MaxConcurrentStreams })
	for _, id := range ids {
		require.NoError(t, c.fr.WriteRSTStream(id, http2.ErrCodeCancel))
	}
	sc = onlyH2Conn(t, b)
	eventually(t, "all handlers to be held", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return sc.handlers == h2MaxConcurrentStreams && len(sc.streams) == 0
	})
	return c, sc, release
}

func TestDirectH2QueuedResetReturnsReceiveWindow(t *testing.T) {
	c, sc, release := holdAllHandlers(t)
	for range 31 {
		id := c.send(h2Req("POST", "/queued"), false)
		for range 2 {
			require.NoError(t, c.fr.WriteData(id, false, make([]byte, 16384)))
		}
		require.NoError(t, c.fr.WriteRSTStream(id, http2.ErrCodeCancel))
	}
	release()
	// The connection's whole window is usable again.
	id := c.send(h2Req("POST", "/after"), false)
	for range 40 {
		require.NoError(t, c.fr.WriteData(id, false, make([]byte, 16384)))
	}
	require.NoError(t, c.fr.WriteData(id, true, nil))
	require.Equal(t, 200, c.wait(id).status)
	sc.mu.Lock()
	defer sc.mu.Unlock()
	require.EqualValues(t, h2ConnRecvWindow, sc.connRecvAvail)
}

func TestDirectH2QueuedStreamLimit(t *testing.T) {
	c, sc, _ := holdAllHandlers(t)
	// Up to four times the stream limit may wait.
	for range 4 * h2MaxConcurrentStreams {
		require.NoError(t, c.fr.WriteRSTStream(c.get("/queued"), http2.ErrCodeCancel))
	}
	require.NoError(t, c.fr.WritePing(false, [8]byte{7}))
	for len(c.pingAcks) == 0 {
		require.True(t, c.readFrame())
	}
	sc.mu.Lock()
	require.Equal(t, h2MaxConcurrentStreams, sc.handlers, "queued streams must not start extra handlers")
	require.Len(t, sc.pending, 4*h2MaxConcurrentStreams)
	sc.mu.Unlock()
	c.get("/one-too-many")
	code, ok := c.waitGoAway()
	require.True(t, ok)
	require.Equal(t, http2.ErrCodeEnhanceYourCalm, code)
}

// Once END_STREAM has reached the client, the stream no longer counts against
// MAX_CONCURRENT_STREAMS, even if its worker is busy writing for others.
func TestDirectH2FinishedStreamFreesSlot(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	big := bytes.Repeat([]byte("x"), 1<<20)
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hold":
			select {
			case <-release:
			case <-r.Context().Done():
			}
		case "/big":
			w.Header().Set("Content-Length", strconv.Itoa(len(big)))
			_, _ = w.Write(big)
		default:
			w.Header().Set("Content-Length", "2")
			_, _ = io.WriteString(w, "ok")
		}
	})
	var gate atomic.Pointer[writeGate]
	// Held streams wait for an origin connection, which saves opening 250.
	d := &hangingDialer{} // until the connection ends
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{dial: d.dial, wrapConn: func(c net.Conn) net.Conn {
		g := newWriteGate(c)
		gate.Store(g)
		return g
	}})
	c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})
	require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<30))
	c.wait(c.get("/warm"))
	sc := onlyH2Conn(t, b)
	open := func() int {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return len(sc.streams)
	}
	d.hang.Store(true)
	for range h2MaxConcurrentStreams - 2 {
		c.get("/hold")
	}
	// All but one: the first takes the warm connection.
	eventually(t, "held streams to dial", func() bool { return d.active.Load() == h2MaxConcurrentStreams-3 })
	require.Equal(t, h2MaxConcurrentStreams-2, open())
	d.hang.Store(false)

	g := gate.Load()
	g.hold(true)
	small := c.get("/small")
	eventually(t, "small response to be written", g.blocked)
	c.get("/big")
	eventually(t, "big response to queue", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return len(sc.wbuf) >= h2MaxPendingWrite
	})
	g.let(1) // the small response only; its worker now writes the big one
	require.Equal(t, "ok", string(c.wait(small).body))
	eventually(t, "the next write to block", g.blocked)
	c.get("/hold")
	require.NoError(t, c.fr.WritePing(false, [8]byte{9}))
	eventually(t, "replacement stream to open", func() bool { return open() == h2MaxConcurrentStreams })
	g.hold(false)
	for len(c.pingAcks) == 0 {
		require.True(t, c.readFrame())
	}
	for id, r := range c.resps {
		require.Falsef(t, r.rst, "stream %d was reset with %v", id, r.rstCode)
	}
}

// Extra HEADERS on a stream race with its worker finishing. Run with -race.
func TestDirectH2TrailersAfterStreamFinished(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	var wg sync.WaitGroup
	deadline := time.Now().Add(time.Second)
	for range 8 {
		clients := make([]*rawH2Client, 20)
		for i := range clients {
			clients[i] = newRawH2Client(t, addr, roots)
		}
		wg.Go(func() {
			for i, c := range clients {
				if time.Now().Before(deadline) {
					// Vary the delay to land around the end of the stream.
					id := c.get("/")
					late := c.encode([][2]string{{"x-late", "1"}})
					time.Sleep(time.Duration(i) * 20 * time.Microsecond)
					_ = c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: late, EndStream: true, EndHeaders: true})
					for !c.resp(id).done && c.goAway == nil && c.readFrame() {
					}
				}
				_ = c.conn.Close()
			}
		})
	}
	wg.Wait()
}

func TestDirectH2HeaderLimits(t *testing.T) {
	var hits atomic.Int32
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		echoRequest(w, r)
	})
	var dials atomic.Int32
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return dialLoopback(ctx, network, addr)
		},
	})
	c := newRawH2Client(t, addr, roots)
	fields := func(n int) [][2]string {
		f := h2Req("GET", "/", ae)
		for len(f) < n {
			// The origin has the same limit and gets all of these as one header.
			f = append(f, [2]string{"cookie", "v"})
		}
		return f
	}
	refused := c.wait(c.send(fields(h2MaxHeaderFields+1), true))
	require.Equal(t, 431, refused.status)
	require.Equal(t, "text/html; charset=utf-8", refused.header.Get("Content-Type"))
	require.Zero(t, dials.Load(), "the origin must not be the one that answers 431")
	require.Equal(t, 200, c.wait(c.send(fields(h2MaxHeaderFields), true)).status)
	require.EqualValues(t, 1, hits.Load())
	// Names listed in Trailer have their own budget.
	r := c.wait(c.send(h2Req("GET", "/", ae, [2]string{"trailer", strings.Repeat("x-t,", h2MaxHeaderFields)}), true))
	require.Equal(t, 431, r.status)

	// A header list over the size limit, sent as CONTINUATION frames of repeated
	// references to one 4000-byte table entry.
	block := c.encode(h2Req("GET", "/", ae, [2]string{"x-big", strings.Repeat("b", 4000)}))
	block = append(block, bytes.Repeat([]byte{0x80 | 62}, 300)...)
	id := c.nextID
	c.nextID += 2
	require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block, EndStream: true, EndHeaders: true}))
	require.Equal(t, 431, c.wait(id).status)
	require.EqualValues(t, 1, hits.Load(), "rejected requests must not reach the origin")
	require.Equal(t, 200, c.wait(c.get("/after")).status)

	// Too many trailer fields reset the stream.
	id = c.send(h2Req("POST", "/", [2]string{"trailer", "X-T"}), false)
	trailers := make([][2]string, h2MaxHeaderFields+1)
	for i := range trailers {
		trailers[i] = [2]string{"x-t", "v"}
	}
	require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: c.encode(trailers), EndStream: true, EndHeaders: true}))
	require.Equal(t, http2.ErrCodeProtocol, c.wait(id).rstCode)
}

func TestDirectH2AbusiveInputEndsConnection(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	upload := func(c *rawH2Client) uint32 {
		// An early 100-continue-less POST: the echo origin reads it all.
		return c.send(h2Req("POST", "/"), false)
	}
	cases := []struct {
		name string
		code http2.ErrCode
		act  func(t *testing.T, c *rawH2Client)
	}{
		{"too_many_settings", http2.ErrCodeProtocol, func(t *testing.T, c *rawH2Client) {
			s := make([]http2.Setting, h2MaxSettings+1)
			for i := range s {
				s[i].ID = http2.SettingID(1000 + i)
			}
			require.NoError(t, c.fr.WriteSettings(s...))
		}},
		{"continuation_flood", http2.ErrCodeEnhanceYourCalm, func(t *testing.T, c *rawH2Client) {
			require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0x82}, EndStream: true}))
			for range h2MaxHeaderBlock/16384 + 1 {
				if c.fr.WriteContinuation(1, false, make([]byte, 16384)) != nil {
					return
				}
			}
		}},
		{"bad_initial_window", http2.ErrCodeFlowControl, func(t *testing.T, c *rawH2Client) {
			require.NoError(t, c.fr.WriteRawFrame(http2.FrameSettings, 0, 0, []byte{0, 4, 0xff, 0xff, 0xff, 0xff}))
		}},
		{"zero_connection_window_update", http2.ErrCodeProtocol, func(t *testing.T, c *rawH2Client) {
			require.NoError(t, c.fr.WriteRawFrame(http2.FrameWindowUpdate, 0, 0, make([]byte, 4)))
		}},
		{"padding_exceeds_payload", http2.ErrCodeProtocol, func(t *testing.T, c *rawH2Client) {
			id := upload(c)
			require.NoError(t, c.fr.WriteRawFrame(http2.FrameData, http2.FlagDataPadded, id, []byte{9, 'x'}))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newRawH2Client(t, addr, roots)
			tc.act(t, c)
			got, ok := c.waitGoAway()
			require.True(t, ok, "expected GOAWAY")
			require.Equal(t, tc.code, got)
			for c.readFrame() {
			}
		})
	}
}

// The server must enforce the windows it advertises.
func TestDirectH2ReceiveWindowsEnforced(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	d := &hangingDialer{release: release}
	d.hang.Store(true) // the body is never read, so no credit is returned
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{dial: d.dial})
	frame := make([]byte, 16384)

	// Both windows are 1 MiB, so filling one stream uses up both.
	c := newRawH2Client(t, addr, roots)
	id := c.send(h2Req("POST", "/"), false)
	for range h2StreamRecvWindow / len(frame) {
		require.NoError(t, c.fr.WriteData(id, false, frame))
	}
	require.NoError(t, c.fr.WritePing(false, [8]byte{1}))
	for len(c.pingAcks) == 0 {
		require.True(t, c.readFrame())
	}
	require.Nil(t, c.goAway, "the full window must be accepted")
	require.NoError(t, c.fr.WriteData(id, false, []byte("x")))
	code, ok := c.waitGoAway()
	require.True(t, ok)
	require.Equal(t, http2.ErrCodeFlowControl, code)
}

func TestDirectH2UploadBeyondWindow(t *testing.T) {
	var got atomic.Int64
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		got.Store(n)
	})
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	conn := dialDirectH1TLS(t, addr, roots, "h2")
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	cc, err := (&http2.Transport{}).NewClientConn(conn)
	require.NoError(t, err)
	defer cc.Close()
	const size = 5 << 20
	req, _ := http.NewRequest("POST", "https://one.test/", io.LimitReader(zeroReader{}, size))
	resp, err := cc.RoundTrip(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.EqualValues(t, size, got.Load())
	sc := onlyH2Conn(t, b)
	sc.mu.Lock()
	defer sc.mu.Unlock()
	require.EqualValues(t, h2ConnRecvWindow, sc.connRecvAvail)
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestDirectH2SendWindows(t *testing.T) {
	body := bytes.Repeat([]byte("abcdefgh"), 32<<10) // 256 KiB
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	})
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	// readAll reads what the server is willing to send, up to a PING reply.
	settle := func(c *rawH2Client) {
		time.Sleep(50 * time.Millisecond)
		n := len(c.pingAcks)
		require.NoError(t, c.fr.WritePing(false, [8]byte{}))
		for len(c.pingAcks) == n {
			require.True(t, c.readFrame())
		}
	}

	t.Run("connection", func(t *testing.T) {
		c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20})
		c.autoWindow = false
		a, b := c.get("/a"), c.get("/b")
		sent := func() int { return len(c.resp(a).body) + len(c.resp(b).body) }
		for sent() < 65535 {
			require.True(t, c.readFrame())
		}
		settle(c)
		require.Equal(t, 65535, sent(), "both streams share the connection window")
		require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<20))
		require.Equal(t, body, c.wait(a).body)
		require.Equal(t, body, c.wait(b).body)
	})
	t.Run("settings_change_applies_to_open_stream", func(t *testing.T) {
		c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 10})
		c.autoWindow = false
		require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<20))
		id := c.get("/a")
		for len(c.resp(id).body) < 10 {
			require.True(t, c.readFrame())
		}
		settle(c)
		require.Len(t, c.resp(id).body, 10)
		require.NoError(t, c.fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20}))
		require.Equal(t, body, c.wait(id).body)
	})
	t.Run("zero_stream_update", func(t *testing.T) {
		c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
		id := c.get("/a")
		require.NoError(t, c.fr.WriteRawFrame(http2.FrameWindowUpdate, 0, id, make([]byte, 4)))
		require.Equal(t, http2.ErrCodeProtocol, c.wait(id).rstCode)
	})
}

func TestDirectH2FrameFlagsAndPadding(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots)
	next := func() uint32 { c.nextID += 2; return c.nextID - 2 }

	// Unused flag bits are ignored (RFC 9113 section 4.1).
	id := next()
	require.NoError(t, c.fr.WriteRawFrame(http2.FrameHeaders, 0x80|http2.FlagHeadersEndHeaders|http2.FlagHeadersEndStream, id, c.encode(h2Req("GET", "/flag", ae))))
	require.Equal(t, 200, c.wait(id).status)
	id = next()
	block := c.encode(h2Req("GET", "/flag2", ae))
	require.NoError(t, c.fr.WriteRawFrame(http2.FrameHeaders, 0x80|http2.FlagHeadersEndStream, id, block[:4]))
	require.NoError(t, c.fr.WriteContinuation(id, true, block[4:]))
	require.Equal(t, 200, c.wait(id).status)

	// A real self-dependency is still an error, with and without CONTINUATION.
	for _, split := range []bool{false, true} {
		id = next()
		block = c.encode(h2Req("GET", "/self", ae))
		p := http2.HeadersFrameParam{StreamID: id, BlockFragment: block, EndStream: true, EndHeaders: true,
			Priority: http2.PriorityParam{StreamDep: id, Weight: 1}}
		if split {
			p.BlockFragment, p.EndHeaders = block[:4], false
		}
		require.NoError(t, c.fr.WriteHeaders(p))
		if split {
			require.NoError(t, c.fr.WriteContinuation(id, true, block[4:]))
		}
		require.Equal(t, http2.ErrCodeProtocol, c.wait(id).rstCode)
	}

	// Padding and priority prefixes are stripped and padding is refunded.
	id = next()
	require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: id, BlockFragment: c.encode(h2Req("POST", "/pad", [2]string{"content-length", "5"})), EndHeaders: true,
		PadLength: 20, Priority: http2.PriorityParam{StreamDep: 0, Weight: 9},
	}))
	require.NoError(t, c.fr.WriteDataPadded(id, true, []byte("hello"), make([]byte, 100)))
	r := c.wait(id)
	require.Equal(t, 200, r.status)
	require.True(t, strings.HasSuffix(string(r.body), "body=hello"), "%s", r.body)
}

func TestDirectH2ClientGoAway(t *testing.T) {
	release := make(chan struct{})
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			<-release
		}
		w.Header().Set("Content-Length", "2")
		_, _ = io.WriteString(w, "ok")
	})
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots)
	id := c.get("/slow")
	require.NoError(t, c.fr.WriteGoAway(0, http2.ErrCodeNo, nil))
	// As with net/http, open and new client streams are still served.
	require.Equal(t, "ok", string(c.wait(c.get("/fast")).body))
	close(release)
	require.Equal(t, "ok", string(c.wait(id).body))
	_ = c.conn.Close()
	eventually(t, "connection to end", func() bool { return len(h2Conns(b)) == 0 })
}

func TestDirectH2ClientDisconnectCancelsWork(t *testing.T) {
	var started, canceled atomic.Int32
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		started.Add(1)
		<-r.Context().Done()
		canceled.Add(1)
	})
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots)
	c.get("/fast-path")
	c.send(h2Req("GET", "/handler-path", ae, [2]string{"te", "trailers"}), true)
	eventually(t, "origin requests", func() bool { return started.Load() == 2 })
	_ = c.conn.Close()
	eventually(t, "origin requests to be canceled", func() bool { return canceled.Load() == 2 && len(h2Conns(b)) == 0 })
}

func TestDirectH2OriginFailures(t *testing.T) {
	var closeAfter atomic.Bool
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	var accepts atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := accepts.Add(1)
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				for i := 0; ; i++ {
					k, err := c.Read(buf)
					if err != nil {
						return
					}
					if closeAfter.Load() && n == 1 && i > 0 {
						return // a reused connection dies before answering
					}
					switch {
					case bytes.HasPrefix(buf[:k], []byte("GET /truncated ")):
						_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 50000\r\n\r\n"+strings.Repeat("x", 20000))
						return
					case bytes.HasPrefix(buf[:k], []byte("GET /dup-length ")):
						_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok")
					case bytes.HasPrefix(buf[:k], []byte("GET /big-headers ")):
						_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Big: "+strings.Repeat("h", 40000)+"\r\n\r\nok")
					default:
						_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok")
					}
				}
			}()
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots)

	require.Equal(t, "ok", string(c.wait(c.get("/first")).body))
	closeAfter.Store(true)
	r := c.wait(c.get("/retry"))
	require.Equal(t, 200, r.status, "a dead pooled connection must be retried once")
	require.EqualValues(t, 2, accepts.Load())

	r = c.wait(c.get("/truncated"))
	require.True(t, r.rst, "a truncated body must not look complete")
	require.Equal(t, http2.ErrCodeInternal, r.rstCode)

	// Strict clients (nghttp2, and so curl) reject a repeated content-length.
	r = c.wait(c.get("/dup-length"))
	require.Equal(t, []string{"2"}, r.header.Values("Content-Length"))
	require.Equal(t, "ok", string(r.body))

	// A response header block over the peer's frame size needs CONTINUATION.
	r = c.wait(c.get("/big-headers"))
	require.Len(t, r.header.Get("X-Big"), 40000)
	require.Equal(t, "ok", string(r.body))
	require.Equal(t, 200, c.wait(c.get("/after")).status)
}

// Handler behavior that proxying to an origin does not exercise.
func TestDirectH2ResponseWriter(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots)
	c.wait(c.get("/warm"))
	sc := onlyH2Conn(t, b)
	slow := [2]string{"te", "trailers"} // selects the handler path
	method := "GET"
	serve := func(h http.HandlerFunc) *rawH2Resp {
		sc.handler = h // no stream is running
		return c.wait(c.send(h2Req(method, "/", ae, slow), true))
	}
	// A short response goes out in one step, whatever it ends with.
	for _, test := range []struct {
		declared, set string // trailers
		size, frames  int
	}{
		{"", "", 0, 1},
		{"", "", 4, 2},
		{"", "", 3*h2MinMaxFrameSize + 1, 6},
		{"X-Late", "", 0, 2},
		{"X-Late", "", 4, 2},
		{"X-Late", "t", 0, 2},
		{"X-Late", "t", 4, 3},
	} {
		handler := func(w http.ResponseWriter, r *http.Request) {
			if test.declared != "" {
				w.Header().Set("Trailer", test.declared)
			}
			n, err := w.Write(make([]byte, test.size))
			if n != test.size || err != nil {
				t.Errorf("wrote %d of %d bytes: %v", n, test.size, err)
			}
			if test.set != "" {
				w.Header().Set(test.declared, test.set)
			}
		}
		r := serve(handler)
		require.Equal(t, 200, r.status)
		require.Len(t, r.body, test.size)
		require.Equal(t, test.set, r.trailer.Get("X-Late"))
		require.Equal(t, test.frames, r.frames, "%+v", test)
		method = "HEAD"
		r = serve(handler)
		method = "GET"
		require.Equal(t, 200, r.status)
		require.Empty(t, r.body)
		require.Equal(t, 1, r.frames, "%+v", test)
	}
	r := serve(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "body")
		w.(http.Flusher).Flush()
		w.Header().Set(http.TrailerPrefix+"X-Late", "t")
	})
	require.Equal(t, "body", string(r.body))
	require.Equal(t, "t", r.trailer.Get("X-Late"))
	r = serve(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "partial")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	require.True(t, r.rst)
	require.Equal(t, http2.ErrCodeInternal, r.rstCode)
	r = serve(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Connection", "close") })
	require.Equal(t, 200, r.status)
	code, ok := c.waitGoAway()
	require.True(t, ok)
	require.Equal(t, http2.ErrCodeNo, code)
}

func TestDirectH2IdleConnectionShrinks(t *testing.T) {
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/quick" {
			time.Sleep(20 * time.Millisecond)
		}
	})
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots)
	var ids []uint32
	for range 20 {
		ids = append(ids, c.get("/"))
	}
	sc := onlyH2Conn(t, b)
	for _, id := range ids {
		c.wait(id)
	}
	// Steady traffic with gaps between requests must not count as idle, or
	// workers and buffers are dropped and rebuilt all the time.
	for range 60 {
		require.Equal(t, 200, c.wait(c.get("/quick")).status)
		time.Sleep(5 * time.Millisecond)
		require.Greater(t, sc.idleWorkers.Load(), int32(10))
	}
	eventually(t, "extra workers to exit", func() bool { return sc.idleWorkers.Load() == 1 })
	require.Equal(t, 200, c.wait(c.get("/")).status)

	var d hpackDecoder
	d.init(hpackDefaultTableSize)
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	require.NoError(t, enc.WriteField(hpack.HeaderField{Name: strings.Repeat("n", 100<<10), Value: strings.Repeat("v", 100<<10)}))
	require.NoError(t, d.decode(buf.Bytes(), discardH2Fields))
	require.LessOrEqual(t, cap(d.nameBuf.b)+cap(d.valBuf.b), 32<<10)
}

// gzipOrigin compresses like a typical origin: only when asked to.
func gzipOrigin(w http.ResponseWriter, r *http.Request) {
	plain := bytes.Repeat([]byte("hello gzip "), 3000)
	w.Header().Set("X-Saw-Encoding", fmt.Sprintf("%q", r.Header["Accept-Encoding"]))
	w.Header().Set("Content-Type", "text/plain")
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	_, _ = zw.Write(plain)
	_ = zw.Close()
	out := z.Bytes()
	switch r.URL.Path {
	case "/plain":
		out = []byte("plain")
	case "/gzip", "/gzip-chunked":
		w.Header().Set("Content-Encoding", "gzip")
	case "/gzip-upper":
		w.Header().Set("Content-Encoding", "GZIP")
	case "/gzip-empty":
		w.Header().Set("Content-Encoding", "gzip")
		out = nil
	case "/gzip-304":
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusNotModified)
		return
	case "/br":
		w.Header().Set("Content-Encoding", "br")
		out = []byte("not really br")
	}
	if r.URL.Path != "/gzip-chunked" {
		w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	}
	if r.Method != http.MethodHead {
		_, _ = w.Write(out)
	}
}

// Without Accept-Encoding, http.Transport asks for gzip and decompresses. The
// direct paths must give the client and the origin the same exchange.
func TestDirectImplicitGzip(t *testing.T) {
	_, stdAddr, stdRoots := startTLSBackendMode(t, gzipOrigin, 0, false)
	dirB, dirAddr, dirRoots := startTLSBackendMode(t, gzipOrigin, 8, false)
	paths := []string{"/plain", "/gzip", "/gzip-chunked", "/gzip-upper", "/gzip-empty", "/gzip-304", "/br"}

	t.Run("h2", func(t *testing.T) {
		stdC, dirC := newRawH2Client(t, stdAddr, stdRoots), newRawH2Client(t, dirAddr, dirRoots)
		for _, extra := range [][][2]string{nil, {{"range", "bytes=0-9"}}, {ae}, {{"accept-encoding", "gzip"}}} {
			for _, method := range []string{"GET", "HEAD"} {
				for _, p := range paths {
					req := h2Req(method, p, extra...)
					want, got := stdC.wait(stdC.send(req, true)), dirC.wait(dirC.send(req, true))
					name := fmt.Sprintf("%s %s %v", method, p, extra)
					require.Equal(t, want.status, got.status, name)
					require.Equal(t, normalizeH2Header(t, want.header, false), normalizeH2Header(t, got.header, false), name)
					require.True(t, bytes.Equal(want.body, got.body), name)
				}
			}
		}
		_, slow := h2PathCounts(dirB, dirC.conn)
		require.Zero(t, slow, "none of these may need the handler path")
	})
	t.Run("h1", func(t *testing.T) {
		do := func(addr string, roots *x509.CertPool, method, path, extra string) (*http.Response, []byte) {
			conn := dialDirectH1TLS(t, addr, roots, "http/1.1")
			defer conn.Close()
			_, err := io.WriteString(conn, method+" "+path+" HTTP/1.1\r\nHost: one.test\r\n"+extra+"\r\n")
			require.NoError(t, err)
			req, _ := http.NewRequest(method, "/", nil)
			res, err := http.ReadResponse(bufio.NewReader(conn), req)
			require.NoError(t, err)
			body, err := io.ReadAll(res.Body)
			require.NoError(t, err)
			return res, body
		}
		for _, extra := range []string{"", "Range: bytes=0-9\r\n", "Accept-Encoding: gzip\r\n", "Accept-Encoding:\r\n"} {
			for _, p := range paths {
				want, wantBody := do(stdAddr, stdRoots, "GET", p, extra)
				got, gotBody := do(dirAddr, dirRoots, "GET", p, extra)
				name := p + " " + extra
				require.Equal(t, want.StatusCode, got.StatusCode, name)
				require.True(t, bytes.Equal(wantBody, gotBody), name)
				for _, h := range []string{"X-Saw-Encoding", "Content-Encoding", "Content-Type"} {
					require.Equal(t, want.Header.Values(h), got.Header.Values(h), name+h)
				}
			}
		}
	})
	t.Run("corrupt", func(t *testing.T) {
		_, host, port := startRawOrigin(t, func(string) string {
			return "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 10\r\n\r\nnot gzip!!"
		})
		for _, idle := range []int{0, 8} {
			_, addr, roots := startBackendForOrigin(t, host, port, idle)
			c := newRawH2Client(t, addr, roots)
			r := c.wait(c.send(h2Req("GET", "/"), true))
			require.Truef(t, r.rst, "idle=%d: a corrupt body must not look complete", idle)
		}
	})
}

// The fast path is meant to serve requests without garbage. The client and
// origin below allocate too, so compare with a generous fixed budget.
func TestDirectH2FastPathAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates")
	}
	_, host, port := startRawOrigin(t, func(string) string {
		return "HTTP/1.1 200 OK\r\nDate: Mon, 21 Dec 2026 19:00:00 GMT\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"
	})
	_, addr, roots := startBackendForOrigin(t, host, port, 8)
	c := newRawH2Client(t, addr, roots)
	for range 50 {
		c.wait(c.get("/"))
	}
	block := c.encode(h2Req("GET", "/", ae)) // now fully indexed
	const n = 2000
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range n {
		id := c.nextID
		c.nextID += 2
		require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block, EndStream: true, EndHeaders: true}))
		c.wait(id)
		delete(c.resps, id)
	}
	runtime.ReadMemStats(&after)
	per := float64(after.TotalAlloc-before.TotalAlloc) / n
	t.Logf("%.0f B and %.1f allocs per request, client and origin included", per, float64(after.Mallocs-before.Mallocs)/n)
	require.Less(t, per, 3500.0, "bytes allocated per request")
}

// refillConn swallows writes while on, and appends more output to the
// connection during each one, as other busy streams would.
type refillConn struct {
	net.Conn
	refill atomic.Pointer[func()]
}

func (c *refillConn) Write(p []byte) (int, error) {
	if f := c.refill.Load(); f != nil {
		(*f)()
		return len(p), nil
	}
	return c.Conn.Write(p)
}

// addTestStreamLocked opens a stream that has no request and no handler. It has
// sent so much already, and has so much to write, that it has to take turns with
// others.
func addTestStreamLocked(c *directH2Conn, id uint32) *h2Stream {
	st := &h2Stream{c: c, id: id, sent: h2StartBytes, next: h2MinMaxFrameSize}
	st.cond.L = &c.mu
	c.streams[id] = st
	return st
}

// A stream must neither keep writing for other streams without end nor wait
// without end while they add to the pending output.
func TestDirectH2FlushIsBounded(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	conns := make(chan *refillConn, 1)
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{wrapConn: func(c net.Conn) net.Conn {
		rc := &refillConn{Conn: c}
		conns <- rc
		return rc
	}})
	c := newRawH2Client(t, addr, roots)
	require.Equal(t, 200, c.wait(c.get("/")).status)
	sc, rc := onlyH2Conn(t, b), <-conns
	eventually(t, "the connection to go quiet", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return !sc.flushing && sc.handlers == 0
	})
	// One buffer can take several writes, so refill only when it is empty.
	full := make([]byte, h2MaxPendingWrite)
	fill := func() {
		sc.mu.Lock()
		if len(sc.wbuf) == 0 {
			sc.wbuf = append(sc.wbuf, full...)
		}
		sc.mu.Unlock()
	}

	rc.refill.Store(&fill)
	fill()
	flushed := make(chan error, 1)
	go func() {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		flushed <- sc.flushLocked()
	}()
	select {
	case err := <-flushed:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the writer is stuck writing for other streams")
	}

	// Now let writes through one at a time, while other streams refill the
	// buffer whenever they can. The waiter must still get its turn.
	step, stop := make(chan struct{}), make(chan struct{})
	gated := func() {
		select {
		case <-step:
		case <-stop:
		}
	}
	rc.refill.Store(&gated)
	const others = 8
	turns := 0 // guarded by sc.mu
	var wg sync.WaitGroup
	for i := range others {
		wg.Go(func() {
			sc.mu.Lock()
			defer sc.mu.Unlock()
			st := addTestStreamLocked(sc, uint32(1001+2*i))
			for sc.waitRoomLocked(st) == nil {
				turns++
				sc.wbuf = append(sc.wbuf, full[:h2MinMaxFrameSize]...)
				_ = sc.flushLocked()
				sc.mu.Unlock()
				runtime.Gosched()
				sc.mu.Lock()
			}
		})
	}
	defer func() {
		none := func() {}
		rc.refill.Store(&none)
		close(stop)
		sc.closeConn()
		wg.Wait()
	}()
	for range 50 {
		done := make(chan error, 1)
		before := 0
		go func() {
			sc.mu.Lock()
			defer sc.mu.Unlock()
			st := addTestStreamLocked(sc, 999)
			before = turns
			err := sc.waitRoomLocked(st)
			before = turns - before
			delete(sc.streams, st.id)
			done <- err
		}()
		for len(done) == 0 {
			select {
			case step <- struct{}{}:
			case <-time.After(10 * time.Second):
				t.Fatal("nothing writes, but the waiter is still waiting")
			}
		}
		require.NoError(t, <-done)
		require.LessOrEqual(t, before, others, "turns of other streams before the waiter's")
	}
}

type readDeadlineConn struct {
	net.Conn
	last atomic.Pointer[time.Time]
}

func (c *readDeadlineConn) SetReadDeadline(d time.Time) error {
	c.last.Store(&d)
	return c.Conn.SetReadDeadline(d)
}

func (c *readDeadlineConn) SetDeadline(d time.Time) error {
	c.last.Store(&d)
	return c.Conn.SetDeadline(d)
}

// A client that never sends the HTTP/2 preface must not hold its connection.
func TestDirectH2PrefaceDeadline(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	conns := make(chan *readDeadlineConn, 1)
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{wrapConn: func(c net.Conn) net.Conn {
		dc := &readDeadlineConn{Conn: c}
		conns <- dc
		return dc
	}})
	conn := dialDirectH1TLS(t, addr, roots, "h2")
	// The server's SETTINGS come first, so the handshake is over by now.
	_, err := io.ReadFull(conn, make([]byte, 9))
	require.NoError(t, err)
	dc := <-conns
	eventually(t, "a read deadline", func() bool {
		d := dc.last.Load()
		return d != nil && !d.IsZero()
	})
	require.WithinDuration(t, time.Now().Add(h2PrefaceTimeout), *dc.last.Load(), h2PrefaceTimeout/2)
}

// RFC 9113 6.5.3: values apply in the order they appear, so the last one wins.
func TestDirectH2RepeatedSetting(t *testing.T) {
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 5000))
	})
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots,
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: 4000},
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1000})
	c.autoWindow = false
	r := c.resp(c.get("/"))
	for len(r.body) < 1000 {
		require.True(t, c.readFrame())
	}
	require.NoError(t, c.fr.WritePing(false, [8]byte{1}))
	for len(c.pingAcks) == 0 {
		require.True(t, c.readFrame())
	}
	require.Equal(t, 1000, len(r.body))
	require.False(t, r.done)
}

// A stream that waits before the new flusher has taken the buffer must be
// woken when it does, not when the write ends: the client may not be reading.
func TestDirectH2WaiterWakesWhenBufferIsTaken(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	gates := make(chan *writeGate, 1)
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{wrapConn: func(c net.Conn) net.Conn {
		g := newWriteGate(c)
		gates <- g
		return g
	}})
	c := newRawH2Client(t, addr, roots)
	require.Equal(t, 200, c.wait(c.get("/")).status)
	sc, gate := onlyH2Conn(t, b), <-gates
	eventually(t, "the connection to go quiet", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return !sc.flushing && sc.handlers == 0
	})
	gate.hold(true)

	sc.mu.Lock()
	sc.wbuf = append(sc.wbuf, make([]byte, h2MaxPendingWrite)...)
	sc.pendingOutput = h2NoRoom
	sc.flushing = true // a flusher is about to start
	sc.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		done <- sc.waitRoomLocked(addTestStreamLocked(sc, 999))
	}()
	eventually(t, "the waiter to block", func() bool { return countStacks("sync.(*Cond).Wait", "waitRoomLocked") > 0 })
	sc.mu.Lock()
	sc.spawnFlusherLocked()
	sc.mu.Unlock()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the waiter slept through the flusher taking the buffer")
	}
	eventually(t, "the held write", gate.blocked)
}

// The end of a connection waits for output that another goroutine is writing,
// but not for longer.
func TestDirectH2EndWaitsForWriter(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	gates := make(chan *writeGate, 1)
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{wrapConn: func(c net.Conn) net.Conn {
		g := newWriteGate(c)
		gates <- g
		return g
	}})
	c := newRawH2Client(t, addr, roots)
	require.Equal(t, 200, c.wait(c.get("/")).status)
	sc, gate := onlyH2Conn(t, b), <-gates
	eventually(t, "the connection to go quiet", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return !sc.flushing && sc.handlers == 0
	})
	gate.hold(true)
	require.NoError(t, c.fr.WritePing(false, [8]byte{1}))
	eventually(t, "the PING reply to block", gate.blocked)
	go sc.startGracefulShutdown()
	eventually(t, "the shutdown to wait", func() bool { return countStacks("sync.(*Cond).Wait", "finishOutput") > 0 })
	gate.hold(false)
	eventually(t, "the end of the output", sc.isLingering)
	c.waitGoAway()
	require.Len(t, c.pingAcks, 1)
	require.NotNil(t, c.goAway)
}

// One write can be larger than the pending output may become.
func TestDirectH2WriteLargerThanPendingLimit(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20})
	require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<20))
	c.ping()
	sc := onlyH2Conn(t, b)
	body := numberedBody(1, 3*h2MaxPendingWrite)
	done := make(chan error, 1)
	go func() {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		done <- sc.writeDataLocked(addTestStreamLocked(sc, 999), body, true)
	}()
	require.True(t, bytes.Equal(body, c.wait(999).body))
	require.NoError(t, <-done)
}
