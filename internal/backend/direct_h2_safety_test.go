package backend

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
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

func (a *amplifier) send(method string, n int, endStream bool) uint32 {
	id := a.c.nextID
	a.c.nextID += 2
	var b []byte
	for _, f := range h2Req(method, "/", ae) {
		b = append(b, 0) // literal without indexing, to keep the large entry
		b = appendHpackRawStringS(b, f[0])
		b = appendHpackRawStringS(b, f[1])
	}
	require.NoError(a.c.t, a.c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: id, BlockFragment: append(b, a.refs(n)...), EndStream: endStream, EndHeaders: true,
	}))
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

// GOAWAY tells the client which requests it may send again. One that arrives at
// that moment must be answered if GOAWAY covers it, and dropped otherwise.
func TestDirectH2RequestDuringGoAway(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	covered := 0
	const rounds = 60
	for round := range rounds {
		c := newRawH2Client(t, addr, roots)
		c.wait(c.get("/warm"))
		sc := onlyH2Conn(t, b)
		// This is over the limit and takes milliseconds to decode.
		id := c.nextID
		block := append(c.encode(h2Req("GET", "/", ae)), bytes.Repeat([]byte{0x80 | 16}, 1<<20)...)
		require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block[:16384], EndStream: true}))
		for block = block[16384:]; len(block) > 0; {
			n := min(len(block), 16384)
			require.NoError(t, c.fr.WriteContinuation(id, n == len(block), block[:n]))
			block = block[n:]
		}
		// Any delay must do. These end before, during and after the decoding.
		time.Sleep(time.Duration(round) * 250 * time.Microsecond)
		sc.startGracefulShutdown()
		for c.readFrame() {
		}
		_ = c.conn.Close()
		require.NotNil(t, c.goAway)
		if c.goAwayLast >= id {
			covered++
			require.Equalf(t, http.StatusRequestHeaderFieldsTooLarge, c.resp(id).status, "round %d", round)
		} else {
			require.False(t, c.resp(id).done)
		}
		eventually(t, "the connection to end", func() bool { return len(h2Conns(b)) == 0 })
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
// receiving, but not for one that has no reason to keep it.
func TestDirectH2Linger(t *testing.T) {
	const size = 3 << 20
	origin := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(size))
		_, _ = w.Write(make([]byte, size))
	}
	shutdown := func(p *bubbleProxy) (ended func() time.Duration) {
		start := time.Now()
		done := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			done <- p.b.Shutdown(ctx)
		}()
		return func() time.Duration {
			require.NoError(t, <-done)
			return time.Since(start)
		}
	}
	bubble := func(name string, test func(t *testing.T, p *bubbleProxy, c *rawH2Client)) {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := startBubbleProxy(t, 8, origin)
				test(t, p, p.dialBuffered(t))
			})
		})
	}
	startDownload := func(t *testing.T, c *rawH2Client) *rawH2Resp {
		require.NoError(t, c.fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30}))
		require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<30))
		r := c.resp(c.get("/"))
		for r.status == 0 {
			require.True(t, c.readFrame())
		}
		return r
	}

	bubble("slow_download", func(t *testing.T, p *bubbleProxy, c *rawH2Client) {
		r := startDownload(t, c)
		ended := shutdown(p)
		start := time.Now()
		for !r.done {
			time.Sleep(100 * time.Millisecond)
			require.Truef(t, c.readFrame(), "cut off after %d bytes and %v", len(r.body), time.Since(start))
		}
		require.Len(t, r.body, size)
		require.Greater(t, time.Since(start), 10*h2LingerTimeout)
		_ = c.conn.Close()
		ended()
	})
	bubble("silent_client", func(t *testing.T, p *bubbleProxy, c *rawH2Client) {
		c.wait(c.get("/"))
		within(t, h2LingerTimeout, time.Second, time.Now().Add(-shutdown(p)()))
	})
	bubble("chatty_client", func(t *testing.T, p *bubbleProxy, c *rawH2Client) {
		startDownload(t, c)
		ended := shutdown(p)
		go func() { _, _ = io.Copy(io.Discard, c.conn) }()
		for c.fr.WritePing(false, [8]byte{}) == nil {
			time.Sleep(h2LingerTimeout / 4)
		}
		within(t, h2MaxLinger, 2*h2LingerTimeout, time.Now().Add(-ended()))
	})
	bubble("after_error", func(t *testing.T, p *bubbleProxy, c *rawH2Client) {
		startDownload(t, c)
		start := time.Now()
		require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<31-1))
		for c.fr.WritePing(false, [8]byte{}) == nil {
			time.Sleep(h2LingerTimeout / 4)
		}
		within(t, h2LingerTimeout, h2LingerTimeout, start)
	})
}

// A client may change its window at any time, for every stream at once.
func TestDirectH2WindowSettings(t *testing.T) {
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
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
	require.NoError(t, c.fr.WriteWindowUpdate(c.get("/"), 1000))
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
		if r.URL.Path == "/other" {
			<-release
		}
		w.Header().Set("Connection", "close") // without reading the body
		w.Header().Set("Content-Length", "2")
		_, _ = io.WriteString(w, "ok")
	})
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots)
	other := c.get("/other")
	trailers := func(id uint32) {
		require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID: id, BlockFragment: c.encode([][2]string{{"x-late", strconv.Itoa(int(id))}}), EndStream: true, EndHeaders: true,
		}))
	}
	var early uint32
	for _, tc := range []struct {
		code   http2.ErrCode
		header [2]string
		data   int
	}{
		{http2.ErrCodeNo, [2]string{"trailer", "x-late"}, 0},         // answered early
		{http2.ErrCodeProtocol, [2]string{"content-length", "1"}, 9}, // ended by an error
		{http2.ErrCodeProtocol, [2]string{"X-Upper", "1"}, 0},        // refused
	} {
		early = c.send(h2Req("POST", "/early", tc.header), false)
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
