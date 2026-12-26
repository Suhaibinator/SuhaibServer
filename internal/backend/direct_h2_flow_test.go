package backend

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

func TestH2BodyBuffer(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	var b h2BodyBuffer
	var want bytes.Buffer
	next := byte(0)
	for i := range 20_000 {
		switch rng.IntN(200) {
		case 0:
			first := b.first
			require.Equal(t, want.Len(), b.discard())
			want.Reset()
			require.Zero(t, b)
			if first != nil {
				require.Equal(t, make([]byte, len(first.buf)), first.buf, "a chunk keeps request data in its pool")
			}
		default:
			p := make([]byte, 1+rng.IntN([]int{8, 1500, h2MinMaxFrameSize}[rng.IntN(3)]))
			if rng.IntN(2) == 0 {
				for j := range p {
					next = next*5 + 1
					p[j] = next
				}
				b.write(p)
				want.Write(p)
				break
			}
			n := b.read(p)
			require.Equal(t, min(len(p), want.Len()), n)
			require.True(t, bytes.Equal(want.Next(n), p[:n]), "step %d", i)
		}
		require.Equal(t, want.Len(), b.size)
		held, unread := 0, 0
		for ch := b.first; ch != nil; ch = ch.next {
			require.Less(t, ch.r, ch.w)
			held += len(ch.buf)
			unread += ch.w - ch.r
		}
		require.Equal(t, b.size, unread)
		require.LessOrEqual(t, held, b.size+2*h2MinMaxFrameSize)
		if b.size == 0 {
			require.Zero(t, held, "a stream without data holds memory")
		}
	}

	// A little data takes a small chunk, so many such streams hold little.
	for _, test := range []struct{ data, chunk int }{
		{1, 1 << 10}, {1 << 10, 1 << 10}, {1<<10 + 1, 2 << 10}, {5000, 8 << 10}, {h2MinMaxFrameSize, 16 << 10},
	} {
		b.discard()
		b.write(make([]byte, test.data))
		require.Len(t, b.first.buf, test.chunk)
		require.Nil(t, b.first.next)
	}
}

// Uploads that share a connection, and the memory they are buffered in, arrive
// intact. Some are canceled and some are answered before they are complete.
func TestDirectH2ParallelUploads(t *testing.T) {
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		seed, _ := strconv.Atoi(r.URL.Query().Get("seed"))
		size, _ := strconv.Atoi(r.URL.Query().Get("size"))
		if r.URL.Path == "/early" {
			_, _ = io.CopyN(io.Discard, r.Body, 1000)
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return // canceled
		}
		if !bytes.Equal(body, numberedBody(uint32(seed), size)) {
			w.WriteHeader(http.StatusConflict)
		}
	})
	b, addr, roots := startBackend(t, host, port, backendOptions{})
	conn := dialDirectH1TLS(t, addr, roots, "h2")
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	cc, err := (&http2.Transport{}).NewClientConn(conn)
	require.NoError(t, err)
	defer cc.Close()
	sc := onlyH2Conn(t, b)

	var wg sync.WaitGroup
	for i := range 90 {
		wg.Go(func() {
			seed, size := i+1, 1+i*i*50
			path, status := "/", http.StatusOK
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			body := &unevenReader{data: numberedBody(uint32(seed), size), seed: seed}
			switch i % 9 {
			case 4:
				path, status = "/early", http.StatusRequestEntityTooLarge
			case 7:
				body.atEnd, status = cancel, 0
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://one.test"+path+
				"?seed="+strconv.Itoa(seed)+"&size="+strconv.Itoa(size), body)
			resp, err := cc.RoundTrip(req)
			if status == 0 {
				if err == nil {
					_ = resp.Body.Close()
				}
				return
			}
			if err != nil {
				t.Errorf("upload %d of %d bytes: %v", i, size, err)
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode != status {
				t.Errorf("upload %d of %d bytes: status %d, want %d", i, size, resp.StatusCode, status)
			}
		})
	}
	wg.Wait()
	eventually(t, "all credit to be returned", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return sc.handlers == 0 && sc.connRecvAvail == h2MinRecvWindow
	})
}

// recvWindows reads how much the server allows the client to send at first, on
// the connection and on each stream.
func (c *rawH2Client) recvWindows() (conn, stream int) {
	c.t.Helper()
	for {
		f, err := c.fr.ReadFrame()
		require.NoError(c.t, err)
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if window, ok := f.Value(http2.SettingInitialWindowSize); ok {
				stream = int(window)
			}
		case *http2.WindowUpdateFrame:
			require.Zero(c.t, f.StreamID)
			return h2DefaultWindow + int(f.Increment), stream
		}
	}
}

// An origin that does not take an upload must not hold up the others on the
// connection.
func TestHTTP2UploadWindow(t *testing.T) {
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, strconv.FormatInt(n, 10))
	})
	for _, tc := range []struct{ setting, conn, stream int }{
		{0, 1 << 20, 1 << 20}, // like Go's server
		{2 << 20, 2 << 20, 1 << 20},
		{4 << 20, 4 << 20, 1 << 20},
		{16 << 20, 16 << 20, 4 << 20},
		{math.MaxInt32, math.MaxInt32, math.MaxInt32 / 4},
	} {
		for name, standard := range map[string]bool{"standard": true, "direct": false} {
			t.Run(fmt.Sprintf("%s/%d", name, tc.setting), func(t *testing.T) {
				d := &hangingDialer{release: make(chan struct{})}
				defer close(d.release)
				d.hang.Store(true) // so that nothing takes the first uploads
				_, addr, roots := startBackend(t, host, port, backendOptions{
					standard: standard, window: tc.setting, transport: &http.Transport{DialContext: d.dial},
				})
				c := newRawH2Client(t, addr, roots)
				conn, stream := c.recvWindows()
				require.Equal(t, tc.conn, conn)
				require.Equal(t, tc.stream, stream)
				if stream > 4<<20 {
					return // too much to send
				}

				frame := make([]byte, h2MinMaxFrameSize)
				stalled := int32(conn/stream - 1)
				for range stalled {
					id := c.send(h2Req("POST", "/"), false)
					for range stream / len(frame) {
						require.NoError(t, c.fr.WriteData(id, false, frame))
					}
				}
				eventually(t, "the origin to stall", func() bool { return d.active.Load() == stalled })
				d.hang.Store(false)
				id := c.send(h2Req("POST", "/"), false)
				for left := stream; left > 0; left -= len(frame) {
					require.NoError(t, c.fr.WriteData(id, left == len(frame), frame))
				}
				require.Equal(t, strconv.Itoa(stream), string(c.wait(id).body))
			})
		}
	}
}

// unevenReader returns data in pieces of many sizes, each of which becomes a
// DATA frame. It calls atEnd, if set, before the last one.
type unevenReader struct {
	data  []byte
	seed  int
	atEnd func()
}

func (r *unevenReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	r.seed = r.seed*31%20011 + 1
	n := copy(p[:min(len(p), r.seed)], r.data)
	if r.data = r.data[n:]; len(r.data) == 0 && r.atEnd != nil {
		r.atEnd()
	}
	return n, nil
}

// Many small DATA frames need few WINDOW_UPDATE frames, also when the origin
// reads each at once.
func TestDirectH2SmallUploadChunksShareWindowUpdates(t *testing.T) {
	const chunks, size = 500, 100
	var got atomic.Int64
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buf)
			got.Add(int64(n))
			if err != nil {
				return
			}
		}
	})
	_, addr, roots := startBackend(t, host, port, backendOptions{})
	c := newRawH2Client(t, addr, roots)
	id := c.send(h2Req("POST", "/"), false)
	for i := range chunks {
		require.NoError(t, c.fr.WriteData(id, i == chunks-1, make([]byte, size)))
		for got.Load() < int64(i+1)*size {
			time.Sleep(20 * time.Microsecond)
		}
	}
	updates := 0
	for done := false; !done; {
		f, err := c.fr.ReadFrame()
		require.NoError(t, err)
		if f.Header().Type == http2.FrameWindowUpdate && f.Header().StreamID == id {
			updates++
		}
		done = f.Header().StreamID == id && f.Header().Flags.Has(http2.FlagDataEndStream)
	}
	require.LessOrEqual(t, updates, chunks*size/h2WindowUpdateBatch)
}

// allocatedPerByte returns how much memory f allocates per byte transferred.
// The client and the origin are included.
func allocatedPerByte(size int, f func()) float64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return float64(after.TotalAlloc-before.TotalAlloc) / float64(size)
}

// Transfers reuse their buffers.
func TestDirectH2TransferAllocations(t *testing.T) {
	origin := func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 64<<10)
		if r.Method == http.MethodPost {
			for {
				if _, err := r.Body.Read(buf); err != nil {
					return
				}
			}
		}
		n, _ := strconv.Atoi(r.URL.Path[1:])
		w.Header().Set("Content-Length", strconv.Itoa(n))
		for ; n > 0; n -= len(buf) {
			_, _ = w.Write(buf[:min(n, len(buf))])
		}
	}
	host, port := startHTTPOrigin(t, origin)
	_, addr, roots := startBackend(t, host, port, backendOptions{})
	c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})
	require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<30))
	c.fr.SetReuseFrames()

	upload := func(size int) {
		id := c.send(h2Req("POST", "/"), false)
		frame := make([]byte, h2MinMaxFrameSize)
		conn, stream := h2MinRecvWindow, h2MinRecvWindow
		for sent, done := 0, false; !done; {
			for sent < size && conn >= len(frame) && stream >= len(frame) {
				sent += len(frame)
				conn, stream = conn-len(frame), stream-len(frame)
				require.NoError(t, c.fr.WriteData(id, sent == size, frame))
			}
			f, err := c.fr.ReadFrame()
			require.NoError(t, err)
			switch f := f.(type) {
			case *http2.WindowUpdateFrame:
				if f.StreamID == 0 {
					conn += int(f.Increment)
				} else {
					stream += int(f.Increment)
				}
			case *http2.MetaHeadersFrame:
				done = f.StreamEnded()
			case *http2.DataFrame:
				done = f.StreamEnded()
			}
		}
	}
	download := func(streams, size int) {
		for range streams {
			c.get("/" + strconv.Itoa(size))
		}
		for done := 0; done < streams; {
			f, err := c.fr.ReadFrame()
			require.NoError(t, err)
			if d, ok := f.(*http2.DataFrame); ok && d.StreamEnded() {
				done++
			}
		}
	}
	const size = 64 << 20
	upload(1 << 20)
	up := allocatedPerByte(size, func() { upload(size) })
	download(64, 1<<20)
	down := allocatedPerByte(size, func() { download(64, size/64) })
	t.Logf("%.3f bytes per byte uploaded, %.3f for 64 downloads at a time", up, down)
	maxUp, maxDown := 0.5, 0.5
	if raceEnabled {
		maxUp, maxDown = 1, 1.5 // sync.Pool drops some of the buffers on purpose
	}
	require.Less(t, up, maxUp)
	require.Less(t, down, maxDown)
}

// goroutineRuns returns how often goroutines of this process were scheduled, as
// far as the runtime counts it (every eighth time).
func goroutineRuns() (n uint64) {
	s := []metrics.Sample{{Name: "/sched/latencies:seconds"}}
	metrics.Read(s)
	for _, count := range s[0].Value.Float64Histogram().Counts {
		n += count
	}
	return n
}

// Credit for one stream, or credit that only one can use, does not wake all the
// others that wait.
func TestDirectH2CreditWakesFewStreams(t *testing.T) {
	const waiting, updates = 200, 400
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 100_000))
	})
	for _, test := range []struct {
		name   string
		window uint32 // of each stream; the connection has the default
	}{
		{"stream", 10},
		{"connection", 1 << 20},
	} {
		t.Run(test.name, func(t *testing.T) {
			b, addr, roots := startBackend(t, host, port, backendOptions{})
			c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: test.window})
			c.autoWindow = false
			var id uint32
			for range waiting {
				id = c.get("/")
			}
			sc := onlyH2Conn(t, b)
			eventually(t, "all streams to wait for credit", func() bool {
				sc.mu.Lock()
				defer sc.mu.Unlock()
				return len(sc.windowWait)+len(creditWaiters(sc)) == waiting && !sc.flushing
			})
			total := func() (n int) {
				for _, r := range c.resps {
					n += len(r.body)
				}
				return n
			}
			c.ping()
			if test.name == "connection" {
				id = 0
			}
			got := total()
			// The garbage collector's goroutines would count as well.
			defer debug.SetGCPercent(debug.SetGCPercent(-1))
			runtime.GC()
			before := goroutineRuns()
			for range updates {
				require.NoError(t, c.fr.WriteWindowUpdate(id, 1))
				for got++; total() < got; {
					require.True(t, c.readFrame())
				}
			}
			runs := float64(goroutineRuns()-before) * 8 / updates
			t.Logf("%.1f goroutine runs per WINDOW_UPDATE", runs)
			require.Less(t, runs, waiting/4.0)
		})
	}
}

// Whatever order credit arrives in, every stream that can go on does. The
// client below returns credit late and in pieces, changes its window all the
// time and cancels some streams.
func TestDirectH2CreditInAnyOrder(t *testing.T) {
	const streams = 40
	body := func(seed uint32) []byte { return numberedBody(seed, []int{160_000, 300, 60_000}[seed%3]) }
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		seed, _ := strconv.Atoi(r.URL.Path[1:])
		b := body(uint32(seed))
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		_, _ = w.Write(b)
	})
	b, addr, roots := startBackend(t, host, port, backendOptions{})
	for round := range 6 {
		rng := rand.New(rand.NewPCG(uint64(round), 7))
		window := int64(5000)
		c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: uint32(window)})
		_ = c.conn.SetDeadline(time.Now().Add(30 * time.Second))
		c.autoWindow = false
		sc := onlyH2Conn(t, b)
		type credit struct {
			id   uint32
			have int64 // less window for a stream
			owed uint32
			seen int
		}
		conn := &credit{have: h2DefaultWindow}
		var open []*credit
		grant := func(cr *credit) {
			if n := cr.owed; n > 0 {
				if n > 1 && rng.IntN(2) == 0 {
					n = 1 + rng.Uint32N(n-1)
				}
				cr.owed -= n
				cr.have += int64(n)
				require.NoError(t, c.fr.WriteWindowUpdate(cr.id, n))
			}
		}
		setWindow := func(n int64) {
			window = n
			require.NoError(t, c.fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: uint32(n)}))
		}
		for i := range streams {
			extra := [][2]string{}
			if i%2 == 0 {
				extra = append(extra, [2]string{"te", "trailers"}) // takes the handler path
			}
			open = append(open, &credit{id: c.get("/"+strconv.Itoa(i+1), extra...)})
		}
		for seen := 0; len(open) > 0; {
			// Do not wait for the server while it may be waiting for credit.
			for conn.have <= 0 || !slices.ContainsFunc(open, func(cr *credit) bool { return window+cr.have > 0 }) {
				grant(conn)
				for _, cr := range open {
					grant(cr)
				}
				if window < 5000 {
					setWindow(5000)
				}
			}
			require.True(t, c.readFrame(), "round %d: %d streams did not finish", round, len(open))
			all := 0
			for _, r := range c.resps {
				all += len(r.body)
			}
			n := all - seen // from one frame, maybe of a canceled stream
			seen = all
			conn.have -= int64(n)
			conn.owed += uint32(n)
			open = slices.DeleteFunc(open, func(cr *credit) bool {
				r := c.resp(cr.id)
				n := len(r.body) - cr.seen
				cr.seen += n
				cr.have -= int64(n)
				cr.owed += uint32(n)
				if r.done {
					require.False(t, r.rst)
					require.True(t, bytes.Equal(body((cr.id+1)/2), r.body))
				}
				return r.done
			})
			if len(open) == 0 {
				break
			}
			i := rng.IntN(len(open))
			switch rng.IntN(60) {
			case 0:
				require.NoError(t, c.fr.WriteRSTStream(open[i].id, http2.ErrCodeCancel))
				open = slices.Delete(open, i, i+1)
			case 1, 2, 3:
				setWindow(rng.Int64N(20_000))
			default:
				if rng.IntN(3) == 0 {
					grant(conn)
				} else {
					grant(open[i])
				}
			}
		}
		eventually(t, "every stream to end, canceled ones too", func() bool {
			sc.mu.Lock()
			defer sc.mu.Unlock()
			return sc.handlers == 0 && len(creditWaiters(sc))+len(roomWaiters(sc))+len(sc.windowWait) == 0
		})
		_ = c.conn.Close()
		eventually(t, "the connection to end", func() bool { return len(h2Conns(b)) == 0 })
	}
}

// A stream that has credit, but has to wait until the client takes other
// output, does not count as stalled any more.
func TestDirectH2WaitingForRoomIsNoStall(t *testing.T) {
	for name, late := range map[string]bool{"credit for the stream last": false, "credit for the connection last": true} {
		t.Run(name, func(t *testing.T) {
			host, port := startHTTPOrigin(t, echoRequest)
			b, addr, roots := startBackend(t, host, port, backendOptions{})
			b.ClientStallTimeout = time.Hour
			c := newRawH2Client(t, addr, roots)
			c.autoWindow = false // Its credit could arrive during the test.
			require.Equal(t, 200, c.wait(c.get("/")).status)
			sc := onlyH2Conn(t, b)
			check := func(f func() bool) func() bool {
				return func() bool {
					sc.mu.Lock()
					defer sc.mu.Unlock()
					return f()
				}
			}
			eventually(t, "the connection to go quiet", check(func() bool { return !sc.flushing && sc.handlers == 0 }))

			sc.mu.Lock()
			st := addTestStreamLocked(sc, 999)
			st.sendDelta = -sc.peerInitWindow
			if late {
				sc.connSendWindow = 0
			}
			sc.mu.Unlock()
			done := make(chan error, 1)
			go func() {
				sc.mu.Lock()
				defer sc.mu.Unlock()
				_, err := sc.acquireSendLocked(st, 100)
				done <- err
			}()
			eventually(t, "the stream to wait for credit", check(func() bool { return len(sc.windowWait) == 1 && !st.blockedSince.IsZero() }))
			sc.mu.Lock()
			sc.flushing = true // a write that the client holds up
			sc.pendingOutput = h2NoRoom
			sc.mu.Unlock()
			require.NoError(t, sc.processWindowUpdate(999, []byte{0, 0, 0, 100}))
			eventually(t, "the stream to wait for room", check(func() bool { return len(roomWaiters(sc)) == 1 }))
			if late {
				require.NoError(t, sc.processWindowUpdate(0, []byte{0, 0, 0, 100}))
			}
			sc.mu.Lock()
			reset := sc.resetStalledLocked(time.Now().Add(100 * time.Hour))
			sc.pendingOutput = [h2Kinds]int{}
			sc.flushing = false
			sc.wakeStreamsLocked()
			sc.mu.Unlock()
			require.Zero(t, reset)
			require.NoError(t, <-done)
		})
	}
}

// creditTest is a client that has used up the credit of its connection and grants
// more only when a test tells it to. Nothing else limits what the server sends.
type creditTest struct {
	*rawH2Client
	sc *directH2Conn
	wg sync.WaitGroup // writers
}

func newCreditTest(t *testing.T, origin http.HandlerFunc) *creditTest {
	host, port := startHTTPOrigin(t, origin)
	b, addr, roots := startBackend(t, host, port, backendOptions{})
	c := &creditTest{rawH2Client: newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})}
	c.autoWindow = false
	c.ping()
	c.sc = onlyH2Conn(t, b)
	t.Cleanup(func() {
		c.sc.forceClose()
		c.wg.Wait()
	})
	c.write(999, h2DefaultWindow, c.once)
	c.readAll(h2DefaultWindow)
	return c
}

// write starts a response that has sent more than h2StartBytes. It sends size
// bytes at a time until send fails or returns false.
func (c *creditTest) write(id uint32, size int, send func(st *h2Stream, b []byte) bool) *h2Stream {
	c.sc.mu.Lock()
	defer c.sc.mu.Unlock()
	st := addTestStreamLocked(c.sc, id)
	c.wg.Go(func() {
		b := make([]byte, h2FrameHeaderLen+size)
		c.sc.mu.Lock()
		defer c.sc.mu.Unlock()
		for send(st, b) {
		}
	})
	return st
}

// endless sends large responses like streamBody, short pieces like a handler.
func (c *creditTest) endless(st *h2Stream, b []byte) bool {
	if len(b) > h2ShortPiece {
		return c.sc.sendBodyLocked(st, b, false) == nil
	}
	return c.sc.writeDataLocked(st, b[h2FrameHeaderLen:], false) == nil
}

func (c *creditTest) once(st *h2Stream, b []byte) bool {
	_ = c.sc.writeDataLocked(st, b[h2FrameHeaderLen:], true)
	return false
}

func (c *creditTest) onceBody(st *h2Stream, b []byte) bool {
	_ = c.sc.sendBodyLocked(st, b, true)
	return false
}

func (c *creditTest) eventually(what string, f func(sc *directH2Conn) bool) {
	c.t.Helper()
	eventually(c.t, what, func() bool {
		c.sc.mu.Lock()
		defer c.sc.mu.Unlock()
		return f(c.sc)
	})
}

// waiting returns once the connection has no credit left and so many streams
// wait for it.
func (c *creditTest) waiting(short, others int) {
	c.t.Helper()
	c.eventually("the streams to wait for credit", func(sc *directH2Conn) bool {
		return sc.connSendWindow == 0 && len(sc.creditWait[h2Short]) == short && len(creditWaiters(sc)) == short+others
	})
}

func (c *creditTest) received() (n int) {
	for _, r := range c.resps {
		n += len(r.body)
	}
	return n
}

// readAll reads what the server sends with the credit that it has.
func (c *creditTest) readAll(n int) {
	c.t.Helper()
	for n += c.received(); c.received() < n; {
		require.True(c.t, c.readFrame())
	}
}

func (c *creditTest) grant(n int) {
	c.t.Helper()
	require.NoError(c.t, c.fr.WriteWindowUpdate(0, uint32(n)))
	c.readAll(n)
}

// Many clients grant a connection only 64 KiB, which downloads use up at once.
// Small responses, and the messages of old ones, get the next credit there is.
func TestDirectH2SmallResponsesGetCreditFirst(t *testing.T) {
	c := newCreditTest(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(make([]byte, 500)) })
	const large = 8
	for i := range large {
		c.write(uint32(1001+2*i), h2LargeFrames*h2DataChunk, c.endless)
	}
	c.waiting(0, large)

	small := []uint32{c.get("/"), c.get("/", [2]string{"te", "trailers"}), 2001}
	c.write(2001, 500, c.once)
	c.write(2003, 10_000, c.once)
	c.waiting(len(small), large+1)
	c.grant(500*len(small) + 10_000)
	for i, id := range append(small, 2003) {
		require.True(t, c.resp(id).done, "small response %d waits behind large ones", i)
	}
	c.waiting(0, large)
}

// Credit that nobody else waited for does not count against short pieces later.
func TestDirectH2CreditWithoutOthersIsFree(t *testing.T) {
	c := newCreditTest(t, echoRequest)
	const size = 1000
	c.write(2001, size, c.endless)
	for range 6 {
		c.waiting(1, 0)
		c.grant(64 * size) // whole pieces
	}
	c.waiting(1, 0)
	c.write(1001, h2DataChunk, c.endless)
	c.write(1003, h2DataChunk, c.endless)
	c.waiting(1, 2)
	before := len(c.resp(2001).body)
	c.grant(h2DataChunk + size)
	require.Len(t, c.resp(2001).body, before+size)
}

// A large write that need not wait for credit counts as large output, although the
// stream last sent a short header block.
func TestDirectH2CreditOfDirectWrite(t *testing.T) {
	const size = h2LargeFrames * h2DataChunk
	c := newCreditTest(t, echoRequest)
	require.NoError(t, c.fr.WriteWindowUpdate(0, size))
	c.eventually("the credit", func(sc *directH2Conn) bool { return sc.connSendWindow == size && !sc.flushing })
	c.write(1001, size, func(st *h2Stream, b []byte) bool {
		st.next = 100
		return c.onceBody(st, b)
	})
	c.readAll(size)
	c.eventually("the write to end", func(sc *directH2Conn) bool { return !sc.flushing })
	require.Equal(t, [h2Kinds]int{h2Short: -h2CreditLead[h2Short], h2Part: -h2CreditLead[h2Part]}, c.sc.creditUsed)
}

// Small responses and messages go first, but only so far, also if there have been
// none for long. However many streams there are of each kind, all then get their
// share of the credit.
func TestDirectH2CreditIsShared(t *testing.T) {
	c := newCreditTest(t, echoRequest)
	kinds := [h2Kinds]struct{ streams, size, share int }{
		h2Short: {80, 1000, 2}, h2Part: {20, 10_000, 1}, h2Full: {3, h2LargeFrames * h2DataChunk, 1},
	}
	start := func(kind int) {
		for i := range kinds[kind].streams {
			c.write(uint32(1001+1000*kind+2*i), kinds[kind].size, c.endless)
		}
	}
	// grant returns how much more each kind has sent after so many round trips.
	grant := func(rounds, short, others int) (sent [h2Kinds]int) {
		add := func(sign int) {
			for id, r := range c.resps {
				if id > 1000 {
					sent[id/1000-1] += sign * len(r.body)
				}
			}
		}
		add(-1)
		for range rounds {
			c.waiting(short, others)
			c.grant(64 << 10)
		}
		add(1)
		return sent
	}
	start(h2Full)
	grant(8, 0, kinds[h2Full].streams)
	start(h2Short)
	start(h2Part)
	const rounds = 20
	short, others := kinds[h2Short].streams, kinds[h2Part].streams+kinds[h2Full].streams
	sent := grant(1, short, others)
	require.Zero(t, sent[h2Full])
	require.Greater(t, sent[h2Short], sent[h2Part])
	sent = grant(rounds, short, others)
	for kind, n := range sent {
		require.InDelta(t, rounds*(64<<10)*kinds[kind].share/4, n, 100_000, "kind %d", kind)
	}
}

// A turn is worth a frame, also for a stream that sends less at a time, and if the
// client splits up its credit. After 32 KiB, two frames and a few bytes, the third
// stream must not wait for another round.
func TestDirectH2CreditTurnIsWorthAFrame(t *testing.T) {
	for _, sizes := range [][]int{{5000, 8000}, {h2DataChunk, h2LargeFrames * h2DataChunk}} {
		c := newCreditTest(t, echoRequest)
		for i, size := range sizes {
			c.write(uint32(1001+2*i), size, c.endless)
			c.waiting(0, i+1)
		}
		for range 3 {
			for i, size := range sizes {
				r := c.resp(uint32(1001 + 2*i))
				size = min(size, h2DataChunk)
				before, sent := len(r.body), 0
				for credit := 35; sent < h2DataChunk; credit = size - sent%size {
					c.grant(credit)
					sent += credit
					require.Len(t, r.body, before+sent)
					c.waiting(0, len(sizes))
				}
			}
		}
	}
}

// A few bytes must not bring their stream another turn, however the client splits its
// credit. They can be the rest of a piece that is a little longer than a frame, or a
// short piece between large ones.
func TestDirectH2CreditFewBytesAreNoTurn(t *testing.T) {
	for _, size := range []int{h2DataChunk + 1, 2*h2DataChunk + 100, 0} {
		c := newCreditTest(t, echoRequest)
		if size > 0 {
			c.write(1001, size, c.endless)
		} else {
			c.write(1001, h2DataChunk, func(st *h2Stream, b []byte) bool {
				return c.endless(st, b) && c.sc.writeDataLocked(st, []byte("."), false) == nil
			})
		}
		c.waiting(0, 1)
		c.write(1003, h2DataChunk, c.endless)
		const rounds = 40
		for range rounds {
			c.eventually("both to wait for credit", func(sc *directH2Conn) bool {
				return sc.connSendWindow == 0 && len(creditWaiters(sc)) == 2
			})
			c.grant(4096)
		}
		for _, id := range []uint32{1001, 1003} {
			require.InDelta(t, rounds*4096/2, len(c.resp(id).body), h2DataChunk+100, "stream %d, pieces of %d bytes", id, size)
		}
	}
}

// If a stream need not wait because there is a lot of credit, that can make it the
// turn of another one than the one that has been woken.
func TestDirectH2CreditTurnCanChange(t *testing.T) {
	c := newCreditTest(t, echoRequest)
	const size = h2LargeFrames * h2DataChunk
	c.write(1001, 20_000, func(st *h2Stream, b []byte) bool {
		st.sent = 0 // the start of a response
		return c.once(st, b)
	})
	c.write(1003, size, c.once)
	c.waiting(1, 1)
	c.sc.mu.Lock()
	c.sc.creditUsed = [h2Kinds]int{h2Short: -200, h2Full: -300}
	c.sc.connSendWindow = 2*size + 500 // The next one has not run since.
	c.sc.wakeCreditLocked()
	n := c.sc.takeCreditLocked(addTestStreamLocked(c.sc, 1005), 500)
	c.sc.mu.Unlock()
	require.Equal(t, 500, n)
	c.readAll(20_000 + size)
}

// A stream does not take the credit that one before it is about to take, whatever
// it has to send. If there is a lot, it need not wait.
func TestDirectH2CreditGoesToWhoWaits(t *testing.T) {
	get := func(extra ...[2]string) func(c *creditTest) uint32 {
		return func(c *creditTest) uint32 { return c.get("/", extra...) }
	}
	for _, test := range []struct {
		name string
		size int // of what both send
		send func(c *creditTest) uint32
	}{
		{"fast response", 500, get()},
		{"handler response", 500, get([2]string{"te", "trailers"})},
		{"message", 500, func(c *creditTest) uint32 { return c.write(2001, 500, c.once).id }},
		{"part of a large response", h2DataChunk, func(c *creditTest) uint32 { return c.write(2001, h2DataChunk, c.onceBody).id }},
	} {
		for _, plenty := range []bool{false, true} {
			t.Run(test.name+", plenty="+strconv.FormatBool(plenty), func(t *testing.T) {
				c := newCreditTest(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(make([]byte, 500)) })
				c.write(1001, test.size, c.once)
				c.eventually("the first to wait", func(sc *directH2Conn) bool { return len(creditWaiters(sc)) == 1 })
				credit := test.size
				if plenty {
					credit = 1 << 20
				}
				c.sc.mu.Lock()
				c.sc.connSendWindow = int64(credit) // The first has not run since.
				c.sc.mu.Unlock()
				id := test.send(c)
				c.eventually("the second to wait or to be sent", func(sc *directH2Conn) bool {
					return len(creditWaiters(sc)) == 2 || sc.connSendWindow < int64(credit)
				})
				if !plenty {
					c.sc.mu.Lock()
					c.sc.wakeCreditLocked()
					c.sc.mu.Unlock()
					id = 1001
				}
				c.readAll(test.size)
				require.Len(t, c.resp(id).body, test.size)
			})
		}
	}
}

// block fills the pending output, as if the client had stopped reading, until the
// test calls the function that it returns.
func (c *creditTest) block() (unblock func()) {
	c.eventually("the output to end", func(sc *directH2Conn) bool { return !sc.flushing })
	c.sc.mu.Lock()
	defer c.sc.mu.Unlock()
	c.sc.flushing = true
	c.sc.wbuf = append(c.sc.wbuf, make([]byte, h2MaxPendingWrite)...)
	c.sc.pendingOutput = h2NoRoom
	return func() {
		c.sc.mu.Lock()
		defer c.sc.mu.Unlock()
		c.sc.flushing = false
		c.sc.wbuf = c.sc.wbuf[:0]
		c.sc.pendingOutput = [h2Kinds]int{}
		c.sc.wakeStreamsLocked()
	}
}

// The stream whose turn it is can have to wait for room. Meanwhile it can be reset
// or lose its own window or the credit.
func TestDirectH2CreditTurnWithoutRoom(t *testing.T) {
	for _, size := range []int{500, h2DataChunk} {
		for name, test := range map[string]struct {
			meanwhile func(sc *directH2Conn, first *h2Stream)
			next      bool // the other one gets credit first
		}{
			"nothing": {func(*directH2Conn, *h2Stream) {}, false},
			"reset": {func(sc *directH2Conn, first *h2Stream) {
				sc.resetStreamLocked(first, h2ErrCancel, false)
			}, true},
			"no window": {func(sc *directH2Conn, first *h2Stream) {
				first.sendDelta = -sc.peerInitWindow
			}, true},
			"no credit": {func(sc *directH2Conn, first *h2Stream) {
				sc.connSendWindow = 0 // A small response could take it.
			}, false},
		} {
			t.Run(name+"/"+strconv.Itoa(size), func(t *testing.T) {
				c := newCreditTest(t, echoRequest)
				first := c.write(1001, size, c.once)
				c.eventually("the first to wait", func(sc *directH2Conn) bool { return len(creditWaiters(sc)) == 1 })
				second := c.write(1003, h2DataChunk, c.once)
				c.eventually("both to wait", func(sc *directH2Conn) bool { return len(creditWaiters(sc)) == 2 })
				hasNoRoom := func(st *h2Stream) func(sc *directH2Conn) bool {
					return func(sc *directH2Conn) bool { return slices.Equal(roomWaiters(sc), []*h2Stream{st}) }
				}
				unblock := c.block()
				require.NoError(t, c.fr.WriteWindowUpdate(0, uint32(size)))
				c.eventually("the first to wait for room", hasNoRoom(first))
				c.sc.mu.Lock()
				test.meanwhile(c.sc, first)
				noCredit := c.sc.connSendWindow == 0
				first.cond.Broadcast()
				c.sc.mu.Unlock()
				if test.next {
					first = second
				}
				if name == "reset" { // The second does not have to wait until there is room.
					c.eventually("the second to wait for room", hasNoRoom(second))
				}
				unblock()
				if noCredit {
					require.NoError(t, c.fr.WriteWindowUpdate(0, uint32(size)))
				}
				c.readAll(size)
				require.Len(t, c.resp(first.id).body, size)
			})
		}
	}
}

// If the stream whose turn it is has to wait for room for long, those behind it
// are not stalled either. They could not have used the credit before.
func TestDirectH2WaitingBehindOthersIsNoStall(t *testing.T) {
	c := newCreditTest(t, echoRequest)
	c.sc.mu.Lock()
	c.sc.b.ClientStallTimeout = time.Hour
	c.sc.mu.Unlock()
	c.write(1001, h2DataChunk, c.once)
	c.waiting(0, 1)
	second := c.write(1003, h2DataChunk, c.once)
	c.waiting(0, 2)
	unblock := c.block()
	require.NoError(t, c.fr.WriteWindowUpdate(0, h2DataChunk))
	c.eventually("the first to wait for room", func(sc *directH2Conn) bool { return len(roomWaiters(sc)) == 1 })
	c.sc.mu.Lock()
	long := time.Now().Add(-10 * time.Hour)
	second.blockedSince, c.sc.connCreditAt, c.sc.nextStall = long, long, long
	c.sc.mu.Unlock()
	unblock()
	c.readAll(h2DataChunk)
	c.sc.mu.Lock()
	defer c.sc.mu.Unlock()
	require.Zero(t, c.sc.resetStalledLocked(time.Now()))
}

// Small responses, and the messages of old ones, reach the pending output
// although large ones wait for room there. A client on a slow link would
// otherwise wait for a frame of each.
func TestDirectH2SmallResponsesPassLargeOnes(t *testing.T) {
	const largeSize, oldSize = 2 << 20, h2StartBytes + 200
	next := make(chan struct{})
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		seed, _ := strconv.Atoi(r.URL.Query().Get("seed"))
		size, _ := strconv.Atoi(r.URL.Query().Get("size"))
		body := numberedBody(uint32(seed), size)
		w.Header().Set("X-Pad", r.Header.Get("X-Pad"))
		switch r.URL.Path {
		case "/trailers":
			w.Header().Set("Trailer", "X-End")
			defer w.Header().Set("X-End", "1")
			w.(http.Flusher).Flush()
		case "/chunked":
			w.(http.Flusher).Flush()
		default:
			w.Header().Set("Content-Length", strconv.Itoa(size))
		}
		if size > h2StartBytes && size < largeSize {
			_, _ = w.Write(body[:h2StartBytes])
			w.(http.Flusher).Flush()
			<-next
			body = body[h2StartBytes:]
		}
		_, _ = w.Write(body)
	})
	gates := make(chan *writeGate, 1)
	b, addr, roots := startBackend(t, host, port, backendOptions{wrapConn: func(c net.Conn) net.Conn {
		g := newWriteGate(c)
		gates <- g
		return g
	}})
	// None can finish before the client stops reading.
	c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: h2StartBytes})
	c.autoWindow = false
	require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<30))
	c.ping()
	sc, gate := onlyH2Conn(t, b), <-gates
	sizes := map[uint32]int{}
	get := func(path string, size int, extra ...[2]string) uint32 {
		id := c.get(path+"?seed="+strconv.Itoa(len(sizes)+1)+"&size="+strconv.Itoa(size), extra...)
		sizes[id] = size
		return id
	}
	quiet := 0 // handlers that wait for the origin
	allWait := func() bool {
		writing := countStacks("(*directH2Conn).runStream", "writePassLocked")
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return sc.maxClientStreamID == c.nextID-2 && len(sc.wbuf) >= h2MaxPendingWrite &&
			sc.handlers == len(roomWaiters(sc))+writing+quiet
	}
	finished := func(id uint32) func() bool {
		return func() bool {
			sc.mu.Lock()
			defer sc.mu.Unlock()
			return sc.maxClientStreamID >= id && sc.streams[id] == nil
		}
	}

	handler := [2]string{"te", "trailers"}
	old := []uint32{
		get("/", oldSize), get("/chunked", oldSize, handler), get("/trailers", oldSize, handler),
		get("/", h2StartBytes+10_000), // longer, but less than a frame
	}
	const large = 12
	for range large {
		get("/", largeSize)
	}
	for id := range sizes {
		for len(c.resp(id).body) < h2StartBytes {
			require.True(t, c.readFrame())
		}
	}
	// An old one must not be the one that writes when the client stops reading.
	eventually(t, "the output to end", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return len(sc.windowWait) == large && !sc.flushing
	})
	gate.hold(true)
	require.NoError(t, c.fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 4 << 20}))
	quiet = len(old)
	eventually(t, "the large responses to wait for the client", func() bool {
		if !allWait() {
			return false
		}
		sc.mu.Lock()
		defer sc.mu.Unlock()
		full := sc.pendingOutput[h2Full] == len(sc.wbuf) && len(sc.roomWait[h2Full]) == len(roomWaiters(sc))
		if !full {
			gate.let(1) // One had little to write. Its next piece is likely larger.
		}
		return full
	})

	close(next)
	quiet = 0
	for i, id := range old {
		eventually(t, "a message and the end of old response "+strconv.Itoa(i), finished(id))
	}
	for _, test := range []struct {
		name, path string
		size       int
		extra      [][2]string
	}{
		{"small", "/", 500, nil},
		{"empty", "/", 0, nil},
		{"handler", "/", 500, [][2]string{handler}},
		{"handler in pieces", "/trailers", 200, [][2]string{handler}},
		{"larger than the origin reader's buffer", "/", 10_000, nil},
	} {
		id := get(test.path, test.size, test.extra...)
		eventually(t, "a response to be ready to go out: "+test.name, finished(id))
	}

	// There is an end to it. The rest wait, but each takes only one turn, so
	// that nothing separates its HEADERS and DATA. The size of the HEADERS makes
	// sure that there is no more room after them.
	small := map[uint32]bool{}
	for i := range 60 {
		extra := [][2]string{{"x-pad", strings.Repeat("p", 3000)}}
		if i%2 == 0 {
			extra = append(extra, handler)
		}
		small[get("/", 100, extra...)] = true
	}
	eventually(t, "all responses to wait for the client", allWait)
	sc.mu.Lock()
	pending := len(sc.wbuf)
	sc.mu.Unlock()
	require.LessOrEqual(t, pending, h2MaxUnread)
	gate.hold(false)
	begun := uint32(0)
	for id, size := range sizes {
		for !c.resp(id).done {
			require.True(t, c.readFrame())
			if begun != 0 {
				require.True(t, c.resp(begun).done, "another frame between HEADERS and DATA of stream %d", begun)
				begun = 0
			}
			for id := range small {
				if r := c.resp(id); r.status != 0 {
					delete(small, id)
					begun = id
				}
			}
		}
		require.Equal(t, 200, c.resp(id).status)
		require.True(t, bytes.Equal(numberedBody((id+1)/2, size), c.resp(id).body))
	}
}

// newTestWriter returns a connection that only the test uses. What it writes is lost.
func newTestWriter(t *testing.T) *directH2Conn {
	host, port := startHTTPOrigin(t, echoRequest)
	conns := make(chan *refillConn, 1)
	b, addr, roots := startBackend(t, host, port, backendOptions{wrapConn: func(c net.Conn) net.Conn {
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
	discard := func() {}
	rc.refill.Store(&discard)
	return sc
}

// The output buffer must be used again, also if all kinds of output fill their room.
func TestDirectH2OutputBufferIsKept(t *testing.T) {
	sc := newTestWriter(t)
	sc.mu.Lock()
	defer sc.mu.Unlock()
	sc.flushing = true // The test writes.
	st := addTestStreamLocked(sc, 1001)
	for range 10 {
		for kind, size := range [h2Kinds]int{h2Short: h2DataChunk - 1, h2Part: h2DataChunk - 1, h2Full: h2DataChunk} {
			st.sent, st.next = h2StartBytes, size
			if kind == h2Short {
				st.sent = -1 << 30 // the start of a response
			}
			for sc.hasRoomLocked(st) {
				sc.appendDataLocked(st, make([]byte, size), false)
			}
		}
		pending := len(sc.wbuf)
		sc.writePassLocked(nil, 0, false)
		require.NotZero(t, cap(sc.wspare), "after %d bytes, the buffer is made again", pending)
	}
	sc.flushing = false
}

// While short pieces wait, others have room for only one frame. Once the last one
// has its place, they must learn that they have all of their room again.
func TestDirectH2RoomAfterShortPieces(t *testing.T) {
	for name, size := range map[string]int{"parts": 6000, "frames": h2DataChunk} {
		t.Run(name, func(t *testing.T) { testRoomAfterShortPieces(t, size) })
	}
}

func testRoomAfterShortPieces(t *testing.T, size int) {
	sc := newTestWriter(t)
	sc.mu.Lock()
	sc.flushing = true // The test writes.
	sc.pendingOutput = h2NoRoom
	sc.mu.Unlock()
	var wg sync.WaitGroup
	defer func() {
		sc.closeConn()
		wg.Wait()
	}()
	write := func(id uint32, size int, once bool) {
		wg.Go(func() {
			sc.mu.Lock()
			defer sc.mu.Unlock()
			st := addTestStreamLocked(sc, id)
			st.next = size
			for sc.waitRoomLocked(st) == nil {
				sc.appendDataLocked(st, make([]byte, size), false)
				if once {
					break
				}
			}
		})
	}
	waiting := func(kind, n int) {
		eventually(t, "the streams to wait", func() bool {
			sc.mu.Lock()
			defer sc.mu.Unlock()
			return len(sc.roomWait[kind]) == n
		})
	}
	const large = 6
	kind := h2Full
	if size < h2DataChunk {
		kind = h2Part
	}
	for i := range uint32(large) {
		write(1001+2*i, size, false)
	}
	waiting(kind, large)
	for i := range uint32(20) {
		sc.mu.Lock()
		sc.pendingOutput[h2Short] = h2MaxPendingWrite
		sc.mu.Unlock()
		write(2001+2*i, h2ShortPiece, true)
		waiting(h2Short, 1)
		sc.mu.Lock()
		sc.writePassLocked(nil, 0, false)
		sc.mu.Unlock()
		eventually(t, "large pieces to use all of their room", func() bool {
			sc.mu.Lock()
			defer sc.mu.Unlock()
			return sc.pendingOutput[kind] >= h2MaxPendingWrite
		})
	}
}

// Streams add to the pending output strictly in turn, also when one is woken for
// another reason. In each pass, every kind of output has its own room, but while
// short pieces wait, the others have room for only one frame.
func TestDirectH2StreamsTakeTurns(t *testing.T) {
	const streams, passes = 23, 20 // Not all have a turn in each pass.
	sc := newTestWriter(t)

	sc.mu.Lock()
	sc.flushing = true // The test writes.
	sc.pendingOutput = h2NoRoom
	sc.mu.Unlock()
	var turns [h2Kinds][]int // guarded by sc.mu
	var wg sync.WaitGroup
	stop := func() {
		sc.closeConn()
		wg.Wait()
	}
	defer stop()
	waiting := 0
	start := func(kind int) {
		waiting += streams
		for i := range streams {
			wg.Go(func() {
				sc.mu.Lock()
				defer sc.mu.Unlock()
				st := addTestStreamLocked(sc, uint32(1001+1000*kind+2*i))
				st.next = []int{h2Short: h2ShortPiece, h2Part: 6000, h2Full: h2DataChunk}[kind]
				if kind == h2Short && i%2 == 0 {
					st.sent, st.next = -1<<30, 5000 // the start of a response
				}
				for sc.waitRoomLocked(st) == nil {
					turns[kind] = append(turns[kind], i)
					sc.appendDataLocked(st, make([]byte, st.next), false)
				}
			})
			eventually(t, "a stream to wait", func() bool {
				sc.mu.Lock()
				defer sc.mu.Unlock()
				return len(sc.roomWait[kind]) == i+1
			})
		}
	}
	pass := func(room [h2Kinds]int) (kept int) {
		sc.mu.Lock()
		sc.writePassLocked(nil, 0, false)
		kept = cap(sc.wspare)
		sc.mu.Unlock()
		var used [h2Kinds]int
		eventually(t, "all room to be used", func() bool {
			sc.mu.Lock()
			defer sc.mu.Unlock()
			used = sc.pendingOutput
			for kind := range used {
				if used[kind] < room[kind] {
					return false
				}
			}
			return len(roomWaiters(sc)) == waiting
		})
		for kind := range used {
			require.Less(t, used[kind], room[kind]+h2MinMaxFrameSize)
		}
		return kept
	}
	const all = h2MaxPendingWrite
	start(h2Full)
	start(h2Part)
	pass([h2Kinds]int{h2Part: all, h2Full: all})
	sc.mu.Lock()
	sc.pendingOutput[h2Short] = all
	sc.mu.Unlock()
	start(h2Short)
	for i := range passes {
		if i%2 == 1 {
			sc.mu.Lock()
			sc.wakeStreamsLocked() // as WINDOW_UPDATE frames could
			sc.mu.Unlock()
		}
		kept := pass([h2Kinds]int{h2Short: all, h2Part: h2DataChunk, h2Full: h2DataChunk})
		require.NotZero(t, kept, "the buffer is made again for each write")
	}
	stop()
	for kind := range turns {
		for i, n := range turns[kind] {
			require.Equal(t, i%streams, n, "turn %d of kind %d", i, kind)
		}
	}
}

// Whatever a response consists of waits while the pending output is full.
func TestDirectH2AllOutputWaitsForRoom(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	b, addr, roots := startBackend(t, host, port, backendOptions{})
	c := newRawH2Client(t, addr, roots)
	require.Equal(t, 200, c.wait(c.get("/")).status)
	sc := onlyH2Conn(t, b)
	eventually(t, "the connection to go quiet", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return !sc.flushing && sc.handlers == 0
	})
	locked := func(f func(st *h2Stream) error) func(st *h2Stream) {
		return func(st *h2Stream) {
			sc.mu.Lock()
			defer sc.mu.Unlock()
			_ = f(st)
		}
	}
	block := []byte{0x88}
	for i, test := range []struct {
		name string
		send func(st *h2Stream)
	}{
		{"header", locked(func(st *h2Stream) error { return sc.sendHeadersLocked(st, block, false) })},
		{"response", locked(func(st *h2Stream) error { return sc.sendResponseLocked(st, block, []byte("ok"), true) })},
		{"data", locked(func(st *h2Stream) error { return sc.writeDataLocked(st, []byte("ok"), true) })},
		{"end", locked(func(st *h2Stream) error { return sc.writeDataLocked(st, nil, true) })},
		{"body", locked(func(st *h2Stream) error {
			return sc.sendBodyLocked(st, make([]byte, h2FrameHeaderLen+h2DataChunk), true)
		})},
		{"handler", func(st *h2Stream) { _ = sc.writeHeaderBlock(st, 200, nil, nil, []byte("ok"), true, "2", "") }},
		{"error", func(st *h2Stream) { sc.writeOriginError(st, io.EOF, false) }},
		{"error for HEAD", func(st *h2Stream) { sc.writeOriginError(st, io.EOF, true) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			sc.mu.Lock()
			st := addTestStreamLocked(sc, uint32(1001+2*i))
			st.sent = 0
			st.remoteClosed = true
			sc.pendingOutput = h2NoRoom
			sc.flushing = true // a write that the client holds up
			sc.wbuf = append(sc.wbuf[:0], make([]byte, h2MaxPendingWrite)...)
			sc.mu.Unlock()
			done := make(chan struct{})
			go func() {
				defer close(done)
				test.send(st)
			}()
			eventually(t, "it to wait or to be sent", func() bool {
				sc.mu.Lock()
				defer sc.mu.Unlock()
				return len(roomWaiters(sc)) == 1 || len(sc.wbuf) != h2MaxPendingWrite
			})
			sc.mu.Lock()
			pending := len(sc.wbuf)
			sc.wbuf = sc.wbuf[:0]
			sc.pendingOutput = [h2Kinds]int{}
			sc.wakeStreamsLocked()
			sc.mu.Unlock()
			require.Equal(t, h2MaxPendingWrite, pending)
			<-done
			sc.mu.Lock()
			defer sc.mu.Unlock()
			require.NotEmpty(t, sc.wbuf)
			require.EqualValues(t, len(sc.wbuf), st.sent)
			sc.wbuf = sc.wbuf[:0]
			sc.flushing = false
		})
	}
}

// A goroutine that a handler has left behind must not wait for ever for credit
// that no longer comes.
func TestDirectH2WriterEndsWithHandler(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	b, addr, roots := startBackend(t, host, port, backendOptions{})
	c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
	c.ping()
	sc := onlyH2Conn(t, b)
	sc.mu.Lock()
	st := addTestStreamLocked(sc, 999)
	st.remoteClosed = true
	sc.handlers++
	sc.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		done <- sc.writeDataLocked(st, []byte("late"), true)
	}()
	eventually(t, "the writer to wait", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return len(sc.windowWait) == 1
	})
	st.noPool = true
	require.Nil(t, sc.handlerDone(st))
	select {
	case err := <-done:
		require.ErrorIs(t, err, errH2StreamReset)
	case <-time.After(10 * time.Second):
		t.Fatal("the writer is still waiting")
	}
}
