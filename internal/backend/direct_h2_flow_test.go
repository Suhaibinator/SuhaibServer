package backend

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strconv"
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
				return sc.windowWaits+len(sc.creditWait) == waiting && !sc.flushing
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
	const streams, size = 40, 60_000
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		seed, _ := strconv.Atoi(r.URL.Path[1:])
		w.Header().Set("Content-Length", strconv.Itoa(size))
		_, _ = w.Write(numberedBody(uint32(seed), size))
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
					require.True(t, bytes.Equal(numberedBody((cr.id+1)/2, size), r.body))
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
			return sc.handlers == 0 && len(sc.creditWait)+len(sc.roomWait)+sc.windowWaits == 0
		})
		_ = c.conn.Close()
		eventually(t, "the connection to end", func() bool { return len(h2Conns(b)) == 0 })
	}
}

// A stream that has credit, but has to wait until the client takes other
// output, does not count as stalled any more.
func TestDirectH2WaitingForRoomIsNoStall(t *testing.T) {
	host, port := startHTTPOrigin(t, echoRequest)
	b, addr, roots := startBackend(t, host, port, backendOptions{})
	b.ClientStallTimeout = time.Hour
	c := newRawH2Client(t, addr, roots)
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
	sc.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		_, err := sc.acquireSendLocked(st, 100)
		done <- err
	}()
	eventually(t, "the stream to wait for credit", check(func() bool { return sc.windowWaits == 1 && !st.blockedSince.IsZero() }))
	sc.mu.Lock()
	sc.flushing = true // a write that the client holds up
	sc.wbuf = append(sc.wbuf, make([]byte, h2MaxPendingWrite)...)
	sc.mu.Unlock()
	require.NoError(t, sc.processWindowUpdate(999, []byte{0, 0, 0, 100}))
	eventually(t, "the stream to wait for room", check(func() bool { return len(sc.roomWait) == 1 }))
	require.True(t, check(st.blockedSince.IsZero)())

	sc.mu.Lock()
	sc.wbuf = sc.wbuf[:0]
	sc.flushing = false
	sc.roomWait.wakeFirst()
	sc.mu.Unlock()
	require.NoError(t, <-done)
}
