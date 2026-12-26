package backend

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// amplifier builds header blocks that refer to one large entry in the HPACK
// table again and again, so that few bytes decode to many.
type amplifier struct {
	c     *rawH2Client
	added bool
}

const amplifierValue = 4000 // with name and overhead, 4 KiB at most

// refs returns a block fragment that decodes to n large fields.
func (a *amplifier) refs(n int) []byte {
	var b []byte
	if !a.added {
		a.added = true
		b = append(b, 0x40, 1, 'a') // literal with incremental indexing
		b = appendHpackRawString(b, bytes.Repeat([]byte{'v'}, amplifierValue))
		n--
	}
	return append(b, bytes.Repeat([]byte{0x80 | 62}, n)...)
}

// appendLiterals encodes fields without using or changing the HPACK table.
func appendLiterals(b []byte, fields [][2]string) []byte {
	for _, f := range fields {
		b = append(b, 0)
		b = appendHpackRawStringS(b, f[0])
		b = appendHpackRawStringS(b, f[1])
	}
	return b
}

func (a *amplifier) send(method string, n int, endStream bool) uint32 {
	id := a.c.nextID
	a.c.nextID += 2
	b := appendLiterals(nil, h2Req(method, "/", ae)) // keeps the large entry
	require.NoError(a.c.t, a.c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: id, BlockFragment: append(b, a.refs(n)...), EndStream: endStream, EndHeaders: true,
	}))
	return id
}

// getBlock sends a request without a body. Its header block may take many frames.
func (c *rawH2Client) getBlock(block []byte) uint32 {
	id := c.nextID
	c.nextID += 2
	n := min(len(block), h2MinMaxFrameSize)
	require.NoError(c.t, c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block[:n], EndStream: true, EndHeaders: n == len(block)}))
	for block = block[n:]; len(block) > 0; block = block[n:] {
		n = min(len(block), h2MinMaxFrameSize)
		require.NoError(c.t, c.fr.WriteContinuation(id, n == len(block), block[:n]))
	}
	return id
}

func (c *rawH2Client) ping() {
	c.t.Helper()
	n := len(c.pingAcks)
	require.NoError(c.t, c.fr.WritePing(false, [8]byte{}))
	for len(c.pingAcks) == n {
		require.True(c.t, c.readFrame())
	}
}

func (c *directH2Conn) usedHeaderBytes() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.headerBytes
}

// A few KB must not make the server hold hundreds of MB of decoded headers.
func TestDirectH2HeaderBudget(t *testing.T) {
	const fields = h2MaxHeaderListSize/4096 - 1 // leaves room for the others
	const mostStreams = h2MaxConnHeaderBytes / (fields * amplifierValue)

	t.Run("requests_and_trailers", func(t *testing.T) {
		host, port := startHTTPOrigin(t, echoRequest)
		d := &hangingDialer{release: make(chan struct{})}
		defer close(d.release)
		d.hang.Store(true)
		b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{dial: d.dial})
		c := newRawH2Client(t, addr, roots)
		sc := onlyH2Conn(t, b)
		amp := &amplifier{c: c}
		for _, trailers := range []bool{false, true} {
			var ids []uint32
			for range h2MaxConcurrentStreams {
				if !trailers {
					ids = append(ids, amp.send("GET", fields, true))
					continue
				}
				id := amp.send("POST", 0, false)
				ids = append(ids, id)
				require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: amp.refs(fields), EndStream: true, EndHeaders: true}))
			}
			c.ping()
			want := http2.ErrCodeRefusedStream // safe to repeat
			if trailers {
				want = http2.ErrCodeEnhanceYourCalm
			}
			accepted := 0
			for _, id := range ids {
				if r := c.resp(id); r.rst {
					require.Equal(t, want, r.rstCode)
				} else {
					accepted++
					require.NoError(t, c.fr.WriteRSTStream(id, http2.ErrCodeCancel))
				}
			}
			require.LessOrEqual(t, accepted, mostStreams)
			require.Greater(t, accepted, mostStreams/2)
			// Streams that have ended free their share.
			eventually(t, "the budget to be free again", func() bool { return sc.usedHeaderBytes() == 0 })
		}
		d.hang.Store(false)
		require.Equal(t, 200, c.wait(amp.send("GET", fields, true)).status)
	})

	// Reset streams keep their headers until they leave the queue.
	t.Run("queued_streams", func(t *testing.T) {
		c, sc, release := holdAllHandlers(t)
		amp := &amplifier{c: c}
		accepted := 0
		for range h2MaxConcurrentStreams {
			id := amp.send("GET", fields, true)
			c.ping()
			if !c.resp(id).rst {
				accepted++
				require.NoError(t, c.fr.WriteRSTStream(id, http2.ErrCodeCancel))
			}
		}
		require.LessOrEqual(t, accepted, mostStreams)
		release()
		eventually(t, "the budget to be free again", func() bool { return sc.usedHeaderBytes() == 0 })
	})
}

// Every part of a request counts towards the limit for its headers, and all get
// the same answer. The numbers are documented.
func TestDirectH2RequestHeaderSize(t *testing.T) {
	var hits atomic.Int32
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	})
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots)
	c.ping()
	require.EqualValues(t, 64<<10, c.settings[http2.SettingMaxHeaderListSize])
	for name, build := range map[string]func(pad string) [][2]string{
		"field": func(pad string) [][2]string { return h2Req("GET", "/", ae, [2]string{"x-pad", pad}) },
		"path":  func(pad string) [][2]string { return h2Req("GET", "/"+pad, ae) },
		"HEAD":  func(pad string) [][2]string { return h2Req("HEAD", "/", ae, [2]string{"x-pad", pad}) },
		"HEAD after path": func(pad string) [][2]string {
			return append([][2]string{{":path", "/" + pad}}, h2Req("HEAD", "/")[:3]...)
		},
		"HEAD last": func(pad string) [][2]string {
			return [][2]string{{":scheme", "https"}, {":authority", "one.test"}, {":path", "/" + pad}, {":method", "HEAD"}}
		},
	} {
		size := 0
		for _, f := range build("") {
			size += len(f[0]) + len(f[1]) + 32
		}
		for total, status := range map[int]int{64 << 10: 200, 64<<10 + 1: 431, 100 << 10: 431} {
			hits.Store(0)
			r := c.wait(c.getBlock(appendLiterals(nil, build(strings.Repeat("p", total-size)))))
			require.Falsef(t, r.rst, "%s, %d bytes: %v", name, total, r.rstCode)
			require.Equalf(t, status, r.status, "%s, %d bytes", name, total)
			require.Equal(t, status == 200, hits.Load() == 1)
			require.Equal(t, status == 431 && !strings.HasPrefix(name, "HEAD"), len(r.body) > 0, "%s, %d bytes", name, total)
		}
	}
}

// Streams that a client opens and resets, without reading what others have
// sent it, must not leave goroutines behind.
func TestDirectH2ResetStreamsDoNotPileUp(t *testing.T) {
	const size = 1 << 20
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(size))
		_, _ = w.Write(make([]byte, size))
	})
	var gate atomic.Pointer[writeGate]
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{wrapConn: func(c net.Conn) net.Conn {
		g := newWriteGate(c)
		gate.Store(g)
		return g
	}})
	c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})
	require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<30))
	c.wait(c.get("/warm"))
	sc := onlyH2Conn(t, b)
	gate.Load().hold(true)
	c.get("/big")
	c.get("/big")
	eventually(t, "output to back up", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return sc.flushing && len(sc.wbuf) >= h2MaxPendingWrite
	})
	var last uint32
	for range 1000 {
		last = c.get("/x")
		require.NoError(t, c.fr.WriteRSTStream(last, http2.ErrCodeCancel))
	}
	eventually(t, "goroutines of reset streams to end", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		// One of them may be the one that is writing.
		return sc.maxClientStreamID == last && countStacks("(*directH2Conn).handlerDone") <= 1
	})
	gate.Load().hold(false)
}

// Their responses must not fill the memory either. A stream without credit has
// queued its headers when the client resets it.
func TestDirectH2ResetStreamsDoNotPileUpResponses(t *testing.T) {
	const headerSize = 2000
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Large", strings.Repeat("h", headerSize))
		_, _ = io.WriteString(w, "body")
	})
	noOrigin := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no origin") }
	for _, tc := range []struct {
		name  string
		dial  func(context.Context, string, string) (net.Conn, error)
		block int // at least the size of the response headers
	}{
		{"response", nil, headerSize + 500},
		{"bad_gateway", noOrigin, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gates := make(chan *writeGate, 1)
			b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{dial: tc.dial, wrapConn: func(c net.Conn) net.Conn {
				g := newWriteGate(c)
				gates <- g
				return g
			}})
			c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
			c.ping()
			sc, gate := onlyH2Conn(t, b), <-gates
			gate.hold(true)
			defer gate.hold(false)
			require.NoError(t, c.fr.WritePing(false, [8]byte{}))
			eventually(t, "the client to block the server", gate.blocked) // From now on, output only grows.

			block := c.encode(h2Req("GET", "/", ae))
			most, ended := 0, false
			for round := 0; round < 30 && !ended; round++ {
				first := c.nextID
				for ; c.nextID < first+200; c.nextID += 2 {
					// A write fails once the server has ended the connection.
					_ = c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: c.nextID, BlockFragment: block, EndStream: true, EndHeaders: true})
				}
				eventually(t, "every handler to wait for the client", func() bool {
					sc.mu.Lock()
					defer sc.mu.Unlock()
					most, ended = len(sc.wbuf), sc.goAwaySent
					return ended || sc.maxClientStreamID == c.nextID-2 &&
						sc.handlers == countStacks("(*directH2Conn).runStream", "sync.(*Cond).Wait")
				})
				for id := first; id < c.nextID; id += 2 {
					_ = c.fr.WriteRSTStream(id, http2.ErrCodeCancel)
				}
			}
			require.LessOrEqual(t, most, h2MaxPendingWrite+h2MaxConcurrentStreams*tc.block)
		})
	}
}

// Nobody waits until the client has read 100 Continue, so it must count towards
// the limit for unread control frames.
func TestDirectH2UnreadContinueIsCounted(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	gates := make(chan *writeGate, 1)
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{wrapConn: func(c net.Conn) net.Conn {
		g := newWriteGate(c)
		gates <- g
		return g
	}})
	c := newRawH2Client(t, addr, roots)
	c.ping()
	sc, gate := onlyH2Conn(t, b), <-gates
	gate.hold(true)
	defer gate.hold(false)
	require.NoError(t, c.fr.WritePing(false, [8]byte{}))
	eventually(t, "the client to block the server", gate.blocked)
	const n = 5
	for range n {
		c.send(h2Req("POST", "/", [2]string{"expect", "100-continue"}), false)
	}
	eventually(t, "every 100 Continue to be counted", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return sc.queuedControl == n
	})
}

// GOAWAY tells the client which requests it may send again. One that arrives at
// that moment must be answered if GOAWAY covers it. Otherwise it must not reach
// the origin, because the client will repeat it.
func TestDirectH2RequestDuringGoAway(t *testing.T) {
	var hits atomic.Int32
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/late" {
			hits.Add(1)
		}
		_, _ = io.WriteString(w, "ok")
	})
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	// A valid request that takes milliseconds to decode, because it begins with
	// a million updates of the HPACK table size.
	block := appendLiterals(bytes.Repeat([]byte{0x20}, 1<<20), h2Req("GET", "/late", ae))
	c := newRawH2Client(t, addr, roots)
	start := time.Now()
	c.wait(c.getBlock(block))
	took := time.Since(start)
	_ = c.conn.Close()
	eventually(t, "the connection to end", func() bool { return len(h2Conns(b)) == 0 })
	covered := 0
	const rounds = 60
	for round := range rounds {
		hits.Store(0)
		c := newRawH2Client(t, addr, roots)
		c.wait(c.get("/warm"))
		sc := onlyH2Conn(t, b)
		id := c.getBlock(block)
		// Any delay must do. These end before, during and after the decoding.
		time.Sleep(took * time.Duration(2*round) / rounds)
		sc.startGracefulShutdown()
		for c.readFrame() {
		}
		_ = c.conn.Close()
		eventually(t, "the connection to end", func() bool { return len(h2Conns(b)) == 0 })
		require.NotNil(t, c.goAway)
		if c.goAwayLast >= id {
			covered++
			require.Equalf(t, "ok", string(c.resp(id).body), "round %d", round)
			require.EqualValues(t, 1, hits.Load())
		} else {
			require.Zero(t, c.resp(id).frames)
			require.Zerof(t, hits.Load(), "round %d: served, although the client may repeat it", round)
		}
	}
	t.Logf("GOAWAY covered %d of %d requests", covered, rounds)
}

// Requests sent before the client learns of a shutdown are ignored, with all
// their frames, and do not disturb the ones that are being served.
func TestDirectH2FramesAfterGoAway(t *testing.T) {
	release := make(chan struct{})
	var hits atomic.Int32
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
		_, _ = io.WriteString(w, "ok")
	})
	start := func(t *testing.T) (c *rawH2Client, accepted uint32) {
		b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
		c = newRawH2Client(t, addr, roots)
		hits.Store(0)
		accepted = c.get("/")
		eventually(t, "the first request", func() bool { return hits.Load() == 1 })
		onlyH2Conn(t, b).startGracefulShutdown()
		_, ok := c.waitGoAway()
		require.True(t, ok)
		require.Equal(t, accepted, c.goAwayLast)

		late := c.send(h2Req("POST", "/", [2]string{"trailer", "x-t"}), false)
		for range 2 * h2ConnRecvWindow / 16384 { // The connection's window must be refunded.
			require.NoError(t, c.fr.WriteData(late, false, make([]byte, 16384)))
			c.ping()
		}
		require.NoError(t, c.fr.WriteWindowUpdate(late, 1))
		require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: late, BlockFragment: c.encode([][2]string{{"x-t", "1"}}), EndStream: true, EndHeaders: true}))
		require.NoError(t, c.fr.WriteRSTStream(c.get("/"), http2.ErrCodeCancel))
		c.ping()
		require.Zero(t, c.resp(late).frames)
		require.False(t, c.resp(late).rst)
		return c, accepted
	}

	// A second GOAWAY, for an error, must not cover more than the first
	// (RFC 9113 section 6.8).
	t.Run("then_error", func(t *testing.T) {
		c, accepted := start(t)
		c.goAway = nil
		require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<31-1))
		code, ok := c.waitGoAway()
		require.True(t, ok)
		require.Equal(t, http2.ErrCodeFlowControl, code)
		require.Equal(t, accepted, c.goAwayLast)
	})
	t.Run("then_response", func(t *testing.T) {
		c, accepted := start(t)
		close(release)
		require.Equal(t, "ok", string(c.wait(accepted).body))
		require.EqualValues(t, 1, hits.Load())
	})
}

// dialBuffered gives the server's end of the connection a send buffer. It is
// smaller than the downloads below, so that those are still running at first.
func (p *bubbleProxy) dialBuffered(t *testing.T) *rawH2Client {
	t.Helper()
	client, server := pipePair()
	server.queue(16)
	return newRawH2ClientOn(t, p.dialOn(t, "h2", client, server))
}

// After the last response, the connection stays open for a client that is still
// receiving, but not for one that has no reason to keep it. The server cannot
// ask the kernel here, as on systems other than Linux.
func TestDirectH2Linger(t *testing.T) {
	const large, small = 3 << 20, 256 << 10 // more and less than the send buffer
	origin := func(w http.ResponseWriter, r *http.Request) {
		size, _ := strconv.Atoi(r.URL.Path[1:])
		w.Header().Set("Content-Length", strconv.Itoa(size))
		_, _ = w.Write(make([]byte, size))
	}
	shutdown := func(p *bubbleProxy) (ended func()) {
		synctest.Wait() // What the client sent before does not count.
		done := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			done <- p.b.Shutdown(ctx)
		}()
		synctest.Wait()
		return func() { require.NoError(t, <-done) }
	}
	bubble := func(name string, test func(t *testing.T, p *bubbleProxy, c *rawH2Client)) {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := startBubbleProxy(t, 8, origin)
				c := p.dialBuffered(t)
				// Fake time goes on if the server waits for good. End the test then.
				defer time.AfterFunc(4*h2MaxLinger, func() { _ = c.conn.NetConn().Close() }).Stop()
				test(t, p, c)
			})
		})
	}
	// startDownload returns when the server has sent as much as it can.
	startDownload := func(t *testing.T, c *rawH2Client, size int) *rawH2Resp {
		require.NoError(t, c.fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30}))
		require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<30))
		r := c.resp(c.get("/" + strconv.Itoa(size)))
		for r.status == 0 {
			require.True(t, c.readFrame())
		}
		synctest.Wait()
		return r
	}
	// chat keeps the client talking until the connection ends.
	chat := func(c *rawH2Client) {
		for c.fr.WritePing(false, [8]byte{}) == nil {
			time.Sleep(h2LingerTimeout / 4)
		}
	}

	for name, tc := range map[string]struct {
		size     int
		pause    time.Duration // before each frame
		handlers int           // when the shutdown starts
	}{
		"slow_download":     {large, h2LingerTimeout / 10, 1},
		"buffered_download": {small, h2LingerTimeout / 2, 0},
	} {
		bubble(name, func(t *testing.T, p *bubbleProxy, c *rawH2Client) {
			r := startDownload(t, c, tc.size)
			sc := onlyH2Conn(t, p.b)
			sc.mu.Lock()
			require.Equal(t, tc.handlers, sc.handlers)
			require.Equal(t, tc.handlers > 0, sc.flushing)
			sc.mu.Unlock()
			ended := shutdown(p)
			start := time.Now()
			for !r.done {
				time.Sleep(tc.pause)
				require.Truef(t, c.readFrame(), "cut off after %d bytes and %v", len(r.body), time.Since(start))
			}
			require.Len(t, r.body, tc.size)
			require.Greater(t, time.Since(start), 5*h2LingerTimeout)
			_ = c.conn.Close()
			ended()
		})
	}
	// Something every second is enough, even if it is only half a frame.
	const pingLen = h2FrameHeaderLen + 8
	for name, size := range map[string]int{"rare_messages": pingLen, "rare_halves": pingLen / 2} {
		bubble(name, func(t *testing.T, p *bubbleProxy, c *rawH2Client) {
			r := startDownload(t, c, small)
			c.autoWindow = false
			ended := shutdown(p)
			var pings []byte
			for !r.done {
				time.Sleep(9 * h2LingerTimeout / 10)
				if len(pings) < size {
					pings = append(appendH2FrameHeader(pings, 8, h2FramePing, 0, 0), make([]byte, 8)...)
				}
				_, err := c.conn.Write(pings[:size])
				require.NoErrorf(t, err, "closed after %d bytes", len(r.body))
				pings = pings[size:]
				require.Truef(t, c.readFrame(), "cut off after %d bytes", len(r.body))
			}
			require.Len(t, r.body, small)
			_ = c.conn.Close()
			ended()
		})
	}
	for name, messages := range map[string]int{"silent_client": 0, "one_message": 1} {
		bubble(name, func(t *testing.T, p *bubbleProxy, c *rawH2Client) {
			c.wait(c.get("/2"))
			start := time.Now()
			ended := shutdown(p)
			for range messages {
				time.Sleep(h2LingerTimeout / 2)
				require.NoError(t, c.fr.WritePing(false, [8]byte{}))
			}
			ended()
			within(t, time.Duration(1+messages)*h2LingerTimeout, h2LingerTimeout/2, start)
		})
	}
	bubble("chatty_client", func(t *testing.T, p *bubbleProxy, c *rawH2Client) {
		startDownload(t, c, large)
		start := time.Now()
		ended := shutdown(p)
		go func() { _, _ = io.Copy(io.Discard, c.conn) }()
		chat(c)
		ended()
		within(t, h2MaxLinger, 2*h2LingerTimeout, start)
	})
	for name, stopping := range map[string]bool{"after_error": false, "after_error_in_shutdown": true} {
		bubble(name, func(t *testing.T, p *bubbleProxy, c *rawH2Client) {
			startDownload(t, c, large)
			if stopping {
				shutdown(p)
			}
			start := time.Now()
			require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<31-1))
			synctest.Wait()
			go func() { _, _ = io.Copy(io.Discard, c.conn) }()
			chat(c)
			within(t, h2LingerTimeout, h2LingerTimeout, start)
		})
	}
}

// A client may change its window at any time, for every stream at once.
func TestDirectH2WindowSettings(t *testing.T) {
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/held" {
			<-r.Context().Done()
			return
		}
		_, _ = w.Write(make([]byte, 5000))
	})
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
	c.autoWindow = false
	set := func(v uint32) {
		require.NoError(t, c.fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: v}))
	}
	ids := []uint32{c.get("/"), c.get("/")}
	expect := func(total int) {
		t.Helper()
		for _, id := range ids {
			for len(c.resp(id).body) < total {
				require.True(t, c.readFrame())
			}
		}
		c.ping()
		for _, id := range ids {
			require.Len(t, c.resp(id).body, total)
		}
	}
	expect(0)
	set(1000)
	expect(1000)
	set(400) // 600 less than has been sent
	for _, id := range ids {
		require.NoError(t, c.fr.WriteWindowUpdate(id, 700))
	}
	expect(1100)
	set(1400)
	expect(2100)
	// Only open streams count towards the limit of a window.
	require.NoError(t, c.fr.WriteWindowUpdate(ids[0], 1<<30))
	c.wait(ids[0])
	sc := onlyH2Conn(t, b)
	eventually(t, "the stream to end", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return len(sc.streams) == 1
	})
	set(1<<31 - 1 - 700)
	c.ping()
	require.Nil(t, c.goAway)
	require.Len(t, c.wait(ids[1]).body, 5000)
	set(0)
	require.NoError(t, c.fr.WriteWindowUpdate(c.get("/held"), 1000)) // A response would use it up.
	set(1<<31 - 1)
	code, ok := c.waitGoAway()
	require.True(t, ok)
	require.Equal(t, http2.ErrCodeFlowControl, code)
}

// SETTINGS frames can repeat a setting many times, so the work for each must
// not grow with the number of streams.
func TestDirectH2RepeatedSettingCost(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	d := &hangingDialer{release: make(chan struct{})}
	defer close(d.release)
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{dial: d.dial})
	c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
	go func() { _, _ = io.Copy(io.Discard, c.conn) }()
	sc := onlyH2Conn(t, b)
	c.get("/") // Its response waits for more window than it ever gets here.
	eventually(t, "the response to wait", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		if len(sc.windowWait) == 1 {
			sc.windowWait[0].sendDelta = -1000
			return true
		}
		return false
	})
	d.hang.Store(true)
	var long []byte
	for i := range 100 {
		long = binary.BigEndian.AppendUint16(long, h2SettingInitialWindowSize)
		long = binary.BigEndian.AppendUint32(long, uint32(i%2))
	}
	short := slices.Collect(slices.Chunk(long, 6)) // one setting per frame
	cost := func(frames ...[]byte) time.Duration {
		best := time.Hour
		for range 100 {
			start := time.Now()
			for _, frame := range frames {
				require.NoError(t, sc.processSettings(0, 0, frame))
			}
			best = min(best, time.Since(start))
			// Too many replies that have not been sent would end the connection.
			eventually(t, "the replies to go out", func() bool {
				sc.mu.Lock()
				defer sc.mu.Unlock()
				return sc.queuedControl == 0
			})
		}
		return best
	}
	longOne, shortOne := cost(long), cost(short...)
	for range h2MaxConcurrentStreams - 1 {
		c.get("/")
	}
	eventually(t, "the streams to open", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return len(sc.streams) == h2MaxConcurrentStreams
	})
	longAll, shortAll := cost(long), cost(short...)
	t.Logf("a frame of 100: %v with one stream, %v with all; 100 frames of one: %v and %v", longOne, longAll, shortOne, shortAll)
	require.Less(t, longAll, 10*longOne)  // It was 100 times as much.
	require.Less(t, shortAll, 4*shortOne) // It was 8 times as much.
}

// The server may reset a stream while the client is still sending the request.
// Trailers that were on their way must not end the connection for the others.
func TestDirectH2TrailersAfterReset(t *testing.T) {
	release := make(chan struct{})
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/early" {
			<-release
		}
		w.Header().Set("Connection", "close") // without reading the body
		w.Header().Set("Content-Length", "2")
		_, _ = io.WriteString(w, "ok")
	})
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots)
	other := c.get("/held")
	trailers := func(id uint32) {
		require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID: id, BlockFragment: c.encode([][2]string{{"x-late", strconv.Itoa(int(id))}}), EndStream: true, EndHeaders: true,
		}))
	}
	var early uint32
	for _, tc := range []struct {
		code   http2.ErrCode
		path   string
		header [2]string
		data   int
	}{
		{http2.ErrCodeNo, "/early", [2]string{"trailer", "x-late"}, 0},        // answered early
		{http2.ErrCodeProtocol, "/held", [2]string{"content-length", "1"}, 9}, // ended by an error
		{http2.ErrCodeProtocol, "/early", [2]string{"X-Upper", "1"}, 0},       // refused
	} {
		early = c.send(h2Req("POST", tc.path, tc.header), false)
		if tc.data > 0 {
			require.NoError(t, c.fr.WriteData(early, false, make([]byte, tc.data)))
		}
		for !c.resp(early).rst {
			require.True(t, c.readFrame())
		}
		require.Equal(t, tc.code, c.resp(early).rstCode)
		trailers(early)
		c.ping()
		require.Nil(t, c.goAway)
	}
	// The server remembers as many resets as there can be streams.
	var refused []uint32
	for range 2*h2MaxConcurrentStreams + 9 {
		early = c.send(h2Req("POST", "/early", [2]string{"X-Upper", "1"}), false)
		refused = append(refused, early)
	}
	for _, id := range refused[len(refused)-h2MaxConcurrentStreams:] {
		trailers(id)
	}
	c.ping()
	require.Nil(t, c.goAway)
	close(release)
	require.Equal(t, "ok", string(c.wait(other).body))

	trailers(early) // It can have trailers only once.
	code, ok := c.waitGoAway()
	require.True(t, ok)
	require.Equal(t, http2.ErrCodeProtocol, code)
}

func TestDirectH2BadPriorityStopsStream(t *testing.T) {
	canceled := make(chan struct{})
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(canceled)
	})
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots)
	r := c.resp(c.get("/"))
	for r.status == 0 {
		require.True(t, c.readFrame())
	}
	require.NoError(t, c.fr.WriteRawFrame(http2.FramePriority, 0, c.nextID-2, make([]byte, 4)))
	for !r.rst {
		require.True(t, c.readFrame())
	}
	require.Equal(t, http2.ErrCodeFrameSize, r.rstCode)
	select {
	case <-canceled:
	case <-time.After(10 * time.Second):
		t.Fatal("the stream goes on after its reset")
	}
}

func TestDirectH2NoContinueAfterResponse(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots)
	c.wait(c.get("/warm"))
	onlyH2Conn(t, b).handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/late" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		}
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "done")
	})
	for path, infos := range map[string][]int{"/": {100}, "/late": nil} {
		id := c.send(h2Req("POST", path, [2]string{"expect", "100-continue"}), false)
		for c.resp(id).frames == 0 {
			require.True(t, c.readFrame())
		}
		require.NoError(t, c.fr.WriteData(id, true, []byte("x")))
		r := c.wait(id)
		require.Equal(t, "done", string(r.body))
		require.Equal(t, infos, r.infos)
		require.Nil(t, r.trailer)
	}
}
