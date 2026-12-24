package backend

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// writeCounter records the socket writes below TLS.
type writeCounter struct {
	net.Conn
	writes atomic.Int64
}

func (c *writeCounter) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(p)
}

// bufferConn keeps what is written to it, one entry per write.
type bufferConn struct {
	net.Conn
	writes [][]byte
	err    error
}

func (c *bufferConn) Write(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	c.writes = append(c.writes, bytes.Clone(p))
	return len(p), nil
}

func TestCorkConn(t *testing.T) {
	record := func(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }
	bc := &bufferConn{}
	c := &corkConn{Conn: bc}
	write := func(p []byte) {
		t.Helper()
		n, err := c.Write(p)
		require.NoError(t, err)
		require.Equal(t, len(p), n)
	}

	write(record('a', 10))
	require.Equal(t, [][]byte{record('a', 10)}, bc.writes, "not corked")

	bc.writes = nil
	c.corked.Store(true)
	write(record('b', 10))
	write(record('c', 20))
	require.Empty(t, bc.writes, "corked")
	c.corked.Store(false)
	write(record('d', 30))
	require.Equal(t, [][]byte{append(append(record('b', 10), record('c', 20)...), record('d', 30)...)}, bc.writes)
	require.Nil(t, c.buf, "the buffer goes back to the pool")

	// A full buffer is written out, and the order is kept.
	bc.writes = nil
	c.corked.Store(true)
	write(record('e', corkBufferSize-5))
	write(record('f', 10))
	require.Equal(t, [][]byte{record('e', corkBufferSize-5)}, bc.writes)
	write(record('g', corkBufferSize+1))
	c.corked.Store(false)
	write(record('h', 10))
	require.Equal(t, [][]byte{
		record('e', corkBufferSize-5), record('f', 10), record('g', corkBufferSize+1), record('h', 10),
	}, bc.writes)

	c.corked.Store(true)
	write(record('i', 10))
	c.corked.Store(false)
	bc.err = net.ErrClosed
	_, err := c.Write(record('j', 10))
	require.ErrorIs(t, err, net.ErrClosed)
	require.Nil(t, c.buf)
}

// numberedBody never repeats within a TLS record, so misplaced or overwritten
// bytes show.
func numberedBody(seed uint32, n int) []byte {
	b := make([]byte, 0, n+4)
	for i := uint32(0); len(b) < n; i++ {
		b = binary.BigEndian.AppendUint32(b, seed<<20|i)
	}
	return b[:n]
}

// Bodies of many sizes on concurrent streams, sent by an origin in uneven
// pieces and to clients with large and small windows, arrive intact.
func TestDirectH2LargeBodies(t *testing.T) {
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		seed, _ := strconv.Atoi(r.URL.Query().Get("seed"))
		size, _ := strconv.Atoi(r.URL.Query().Get("size"))
		w.Header().Set("Content-Length", strconv.Itoa(size))
		body := numberedBody(uint32(seed), size)
		for piece := 1; len(body) > 0; piece = piece*3 + seed {
			n := min(piece, len(body))
			_, _ = w.Write(body[:n])
			w.(http.Flusher).Flush()
			body = body[n:]
		}
	})
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	const full = h2LargeFrames * h2DataChunk
	sizes := []int{
		h2DataChunk, h2DataChunk + 1, 2*h2DataChunk - 1, 64 << 10, full - 1, full, full + 1,
		2*full + h2DataChunk, 1 << 20,
	}
	for _, window := range []uint32{100_000, 5000, 1 << 20} {
		t.Run(strconv.Itoa(int(window)), func(t *testing.T) {
			c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: window})
			defer c.conn.Close()
			sc := onlyH2Conn(t, b)
			ids := make(map[uint32][]byte)
			for i, size := range sizes {
				id := c.get("/?seed=" + strconv.Itoa(i+1) + "&size=" + strconv.Itoa(size))
				ids[id] = numberedBody(uint32(i+1), size)
			}
			for id, want := range ids {
				r := c.wait(id)
				require.False(t, r.rst)
				require.True(t, bytes.Equal(want, r.body), "body of %d bytes differs", len(want))
			}
			require.LessOrEqual(t, c.maxData, h2DataChunk)
			fast, slow := h2PathCounts(b, c.conn)
			require.Equal(t, uint64(len(sizes)), fast)
			require.Zero(t, slow)
			eventually(t, "the large buffers to be returned", func() bool {
				sc.mu.Lock()
				defer sc.mu.Unlock()
				return sc.largeBuffers == 0
			})
			_ = c.conn.Close()
			eventually(t, "the connection to end", func() bool { return len(h2Conns(b)) == 0 })
		})
	}
}

// Data the origin has sent is forwarded without waiting for the buffer to
// fill.
func TestDirectH2PartialBodyIsNotHeldBack(t *testing.T) {
	const first, size = 6000, 100_000 // first exceeds the origin reader's buffer
	body := numberedBody(1, size)
	more := make(chan struct{})
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(size))
		_, _ = w.Write(body[:first])
		w.(http.Flusher).Flush()
		<-more
		_, _ = w.Write(body[first:])
	})
	_, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{})
	c := newRawH2Client(t, addr, roots)
	id := c.get("/")
	require.NoError(t, c.conn.SetReadDeadline(time.Now().Add(10*time.Second)))
	for len(c.resp(id).body) < first {
		if !c.readFrame() {
			close(more)
			t.Fatalf("got %d bytes while the origin waits, want %d", len(c.resp(id).body), first)
		}
	}
	close(more)
	require.Equal(t, body, c.wait(id).body)
}

// Pending frames and a body reach the socket in one write.
func TestDirectH2LargeWriteIsOneSocketWrite(t *testing.T) {
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 256<<10)) // past crypto/tls's small first records
	})
	conns := make(chan *writeCounter, 1)
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{wrapConn: func(c net.Conn) net.Conn {
		wc := &writeCounter{Conn: c}
		conns <- wc
		return wc
	}})
	c := newRawH2Client(t, addr, roots)
	require.Len(t, c.wait(c.get("/")).body, 256<<10)
	sc, wc := onlyH2Conn(t, b), <-conns
	go func() { _, _ = io.Copy(io.Discard, c.conn) }()
	eventually(t, "the connection to go quiet", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return !sc.flushing && sc.handlers == 0
	})

	st := &h2Stream{c: sc, id: 1, sendWindow: 1 << 20}
	buf := make([]byte, h2FrameHeaderLen+h2LargeFrames*h2DataChunk)
	sc.mu.Lock()
	defer sc.mu.Unlock()
	sc.connSendWindow = 1 << 20
	before := wc.writes.Load()
	require.NoError(t, sc.appendHeadersLocked(st, []byte{0x88}, false))
	require.NoError(t, sc.sendBodyLocked(st, buf, false))
	require.EqualValues(t, 1, wc.writes.Load()-before)
	require.EqualValues(t, 1<<20-h2LargeFrames*h2DataChunk, st.sendWindow)

	before = wc.writes.Load()
	sc.wbuf = append(sc.wbuf, make([]byte, h2MaxPendingWrite)...)
	require.NoError(t, sc.flushLocked())
	require.EqualValues(t, 1, wc.writes.Load()-before)
}

// While the client does not read, streams hold a bounded amount of output,
// and a reset takes effect. Everything resumes once the client reads again.
func TestDirectH2UnreadBodiesAreBounded(t *testing.T) {
	const streams, size = 12, 1 << 20
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		seed, _ := strconv.Atoi(r.URL.Query().Get("seed"))
		w.Header().Set("Content-Length", strconv.Itoa(size))
		_, _ = w.Write(numberedBody(uint32(seed), size))
	})
	gates := make(chan *writeGate, 1)
	b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{wrapConn: func(c net.Conn) net.Conn {
		g := newWriteGate(c)
		gates <- g
		return g
	}})
	c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 4 << 20})
	require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<30))
	require.NoError(t, c.fr.WritePing(false, [8]byte{}))
	for len(c.pingAcks) == 0 {
		require.True(t, c.readFrame())
	}
	sc, gate := onlyH2Conn(t, b), <-gates
	gate.hold(true)
	ids := make([]uint32, streams)
	for i := range ids {
		ids[i] = c.get("/?seed=" + strconv.Itoa(i+1))
	}
	eventually(t, "every stream to wait for the client", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return sc.handlers == streams && sc.flushing && len(sc.wbuf) >= h2MaxPendingWrite
	})
	eventually(t, "all large buffers to be used", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return sc.largeBuffers == h2MaxLargeBuffers
	})
	require.NoError(t, c.fr.WriteRSTStream(ids[0], http2.ErrCodeCancel))
	eventually(t, "the reader to process the reset", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return sc.streams[ids[0]] == nil
	})
	sc.mu.Lock()
	pending := len(sc.wbuf)
	sc.mu.Unlock()
	require.LessOrEqual(t, pending, h2MaxPendingWrite+streams*h2MinMaxFrameSize)

	gate.hold(false)
	for i, id := range ids[1:] {
		require.True(t, bytes.Equal(numberedBody(uint32(i+2), size), c.wait(id).body))
	}
	eventually(t, "every stream to finish", func() bool {
		sc.mu.Lock()
		defer sc.mu.Unlock()
		return sc.handlers == 0 && sc.largeBuffers == 0
	})
}
