package backend

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Direct HTTP/2 connection loop.
//
// For backends that qualify for direct forwarding (see servesDirectly), a
// connection that negotiates ALPN "h2" is served here instead of being handed
// to net/http's HTTP/2 server. One reader goroutine parses frames and keeps
// connection state. Streams run on a small set of reusable per-connection
// worker goroutines. Simple bodyless GET/HEAD requests are forwarded straight
// to the origin over the direct HTTP/1.1 pool with no per-request allocations;
// every other stream is served in-process through an http.ResponseWriter
// adapter that calls the backend's normal handler. An HTTP/2 connection cannot
// be handed to another server partway through (HPACK state would be lost), so
// both kinds of stream share this connection.
//
// Frames from all streams are appended to one pending buffer. The first
// goroutine to find no write in progress becomes the flusher and writes the
// buffer, and any frames appended meanwhile, to the TLS connection. Under load
// this coalesces frames from many streams into large writes. When the buffer is
// full, streams wait for their turn before they add to it. There is separate room
// for those that have little to send, so that small responses and messages need
// not wait for large responses. If the client grants little connection-level
// credit, they are the first to get it. A stream with a large body that finds no
// write in progress becomes the flusher and sends its DATA frames from its own buffer,
// after the pending ones. Either way, the TLS records of one pass share a socket
// write (see corkConn). The reader never writes to or waits for the socket
// itself: a client may finish sending before it reads, so blocking the reader on
// output could deadlock both ends.

const (
	h2ClientPreface        = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	h2FrameHeaderLen       = 9
	h2MinMaxFrameSize      = 16384
	h2MaxFrameSizeLimit    = 1<<24 - 1
	h2MaxWindow            = 1<<31 - 1
	h2DefaultWindow        = 65535
	h2MaxConcurrentStreams = 250
	h2MinRecvWindow        = 1 << 20 // of connections and streams; see h2RecvWindows
	// HPACK lets a client repeat a large field for one byte each time, and the
	// server copies every field. The first limit is for one request, the second
	// for all requests of a connection: 16 KiB for each stream on average.
	h2MaxHeaderListSize  = 64 << 10
	h2MaxConnHeaderBytes = 4 << 20
	// Encoded header blocks larger than this end the connection; it bounds
	// the memory a CONTINUATION sequence can pin. Smaller ones get status 431.
	h2MaxHeaderBlock = http.DefaultMaxHeaderBytes + 64<<10
	// Requests whose decoded header list exceeds this take the handler path,
	// matching the direct HTTP/1.1 4 KiB header limit in spirit.
	h2MaxFastHeaderList = 8 << 10
	// Streams do not add to pending output of the same kind (see h2Kinds) beyond
	// this. They wait for the flusher to take it. The last one of each kind can
	// exceed it by a frame and a header block.
	h2MaxPendingWrite = 64 << 10
	// All that a stream sends is short until it has sent h2StartBytes. Later, pieces
	// of up to h2ShortPiece are, such as the messages of an event stream.
	h2StartBytes  = 64 << 10
	h2ShortPiece  = 4 << 10
	h2ReadBufSize = h2MinMaxFrameSize + h2FrameHeaderLen + 4096
	// DATA payload per frame so a frame fills exactly one 16 KiB TLS record.
	h2DataChunk = h2MinMaxFrameSize - h2FrameHeaderLen
	// Bodies longer than one frame are read from the origin and sent several
	// frames at a time, if the connection has a large buffer to spare.
	h2LargeFrames       = 5
	h2MaxLargeBuffers   = 4
	h2PrefaceTimeout    = directH1ReadHeaderTimeout
	h2WindowUpdateBatch = 16 << 10

	// The next three match net/http's HTTP/2 server.
	h2MaxHeaderFields  = 500
	h2MaxSettings      = 100
	h2MaxQueuedControl = 10000
	// After the last frame the server keeps reading this long (or until the
	// client closes) before closing the socket. Closing with client frames
	// still in flight would make the kernel reset the connection and discard
	// response bytes the client has not read yet. net/http waits as long.
	h2LingerTimeout = time.Second
	// After a graceful end, it goes on for up to this long while the client sends
	// something. The server allows as much time for a shutdown.
	h2MaxLinger = 30 * time.Second
	// A stream that flushes for the others stops after this many writes and
	// hands the rest to a separate goroutine, so its own work can continue.
	h2MaxInlineFlushes = 4
)

const (
	h2FrameData         = 0x0
	h2FrameHeaders      = 0x1
	h2FramePriority     = 0x2
	h2FrameRSTStream    = 0x3
	h2FrameSettings     = 0x4
	h2FramePushPromise  = 0x5
	h2FramePing         = 0x6
	h2FrameGoAway       = 0x7
	h2FrameWindowUpdate = 0x8
	h2FrameContinuation = 0x9
)

const (
	h2FlagEndStream  = 0x1
	h2FlagAck        = 0x1
	h2FlagEndHeaders = 0x4
	h2FlagPadded     = 0x8
	h2FlagPriority   = 0x20
)

const (
	h2SettingHeaderTableSize       = 0x1
	h2SettingEnablePush            = 0x2
	h2SettingMaxConcurrentStreams  = 0x3
	h2SettingInitialWindowSize     = 0x4
	h2SettingMaxFrameSize          = 0x5
	h2SettingMaxHeaderListSize     = 0x6
	h2SettingEnableConnectProtocol = 0x8
	h2SettingNoRFC7540Priorities   = 0x9
)

type h2ErrCode uint32

const (
	h2ErrNo              h2ErrCode = 0x0
	h2ErrProtocol        h2ErrCode = 0x1
	h2ErrInternal        h2ErrCode = 0x2
	h2ErrFlowControl     h2ErrCode = 0x3
	h2ErrStreamClosed    h2ErrCode = 0x5
	h2ErrFrameSize       h2ErrCode = 0x6
	h2ErrRefusedStream   h2ErrCode = 0x7
	h2ErrCancel          h2ErrCode = 0x8
	h2ErrCompression     h2ErrCode = 0x9
	h2ErrEnhanceYourCalm h2ErrCode = 0xb
)

type h2ConnError struct {
	code   h2ErrCode
	reason string
}

func (e h2ConnError) Error() string { return "http2: connection error: " + e.reason }

var (
	errH2StreamReset = errors.New("http2: stream reset")
	errH2ConnClosed  = errors.New("http2: connection closed")
)

// directH2Conn owns one HTTP/2 client connection on the direct path.
type directH2Conn struct {
	b          *Backend
	tlsConn    *tls.Conn
	cork       *corkConn // the socket under tlsConn; corked only by the flusher
	state      tls.ConnectionState
	ctx        context.Context // canceled when the connection is torn down
	cancel     context.CancelFunc
	baseCtx    context.Context // ctx plus the values net/http handlers expect
	remoteIP   []byte
	trusted    bool // remoteIP is one of the backend's TrustedProxies
	remoteAddr string
	altSvc     []byte
	handler    http.Handler

	// Owned by the reader goroutine.
	rbuf      []byte
	rstart    int
	rend      int
	dec       hpackDecoder
	hdrBlock  []byte
	hdrStream uint32
	hdrFlags  byte
	hdrSelfDp bool

	mu       sync.Mutex
	wrCond   sync.Cond // flusher finished
	doneCond sync.Cond // last handler finished
	// Guarded by mu.
	streams           map[uint32]*h2Stream // open or half-closed streams
	maxClientStreamID uint32               // highest accepted or refused; final once goAwaySent
	resetStreams      []uint32             // ring of streams reset while the client was sending
	resetNext         int                  // oldest entry once the ring is full
	handlers          int                  // running handlers, including reset streams
	pending           []*h2Stream
	headerBytes       int // sum over handlers and pending
	connSendWindow    int64
	sent              int64                // body bytes of all streams
	creditWait        [h2Kinds]h2WaitQueue // for connSendWindow
	creditUsed        [h2Kinds]int         // compared to the kind that has had most of it lately
	windowWait        h2WaitQueue          // for their own window, which has not grown since
	peerInitWindow    int64
	maxSendDelta      int64 // at least the highest sendDelta of any stream
	peerMaxFrame      int
	connRecvWindow    int64 // what the client may send without credit; constant
	streamRecvWindow  int64 // likewise, on one stream
	connRecvAvail     int64
	connRecvUnsent    int64
	goAwaySent        bool
	lingering         bool // output finished; reading until the client closes
	closed            bool
	sentTableUpdate   bool
	wbuf              []byte
	wspare            []byte
	roomWait          [h2Kinds]h2WaitQueue // for room in wbuf
	pendingOutput     [h2Kinds]int         // bytes of streams in wbuf
	flushing          bool
	queuedControl     int   // control frames and 100 Continue queued since a flusher took wbuf
	werr              error // output is over: failed, closed or lingering
	workClosed        bool
	largeBuffers      int       // in use by streams; at most h2MaxLargeBuffers
	nextStall         time.Time // when to look for stalled streams, or zero
	connCreditAt      time.Time // last use of connection credit while streams waited for any

	// Streams served by each path; read by tests and diagnostics.
	fastStreams atomic.Uint64
	slowStreams atomic.Uint64

	work        chan *h2Stream
	idleWorkers atomic.Int32
	workers     sync.WaitGroup
	idleTicks   uint8     // owned by the backend monitor goroutine
	lastServed  uint64    // likewise
	idleSince   time.Time // likewise
}

func (b *Backend) serveDirectH2(parent context.Context, connCtx context.Context, cancelConn context.CancelFunc, tlsConn *tls.Conn, cork *corkConn, state tls.ConnectionState, remoteIP string) {
	connWindow, streamWindow := b.h2RecvWindows()
	c := &directH2Conn{
		b:              b,
		tlsConn:        tlsConn,
		cork:           cork,
		state:          state,
		ctx:            connCtx,
		cancel:         cancelConn,
		remoteIP:       []byte(remoteIP),
		trusted:        b.trusts(remoteIP),
		streams:        make(map[uint32]*h2Stream),
		connSendWindow: h2DefaultWindow,
		peerInitWindow: h2DefaultWindow,
		peerMaxFrame:   h2MinMaxFrameSize,
		connRecvAvail:  int64(connWindow),
		work:           make(chan *h2Stream),

		connRecvWindow:   int64(connWindow),
		streamRecvWindow: int64(streamWindow),
	}
	c.wrCond.L = &c.mu
	c.doneCond.L = &c.mu
	c.dec.init(hpackDefaultTableSize)
	if ra := tlsConn.RemoteAddr(); ra != nil {
		c.remoteAddr = ra.String()
	}
	la := tlsConn.LocalAddr()
	if b.AdvertiseHTTP3 && la != nil {
		if _, port, err := net.SplitHostPort(la.String()); err == nil && port != "" {
			c.altSvc = []byte(`h3=":` + port + `"; ma=86400`)
		}
	}
	c.handler = b.newHTTPHandler(la)
	base := context.WithValue(connCtx, http.ServerContextKey, directH2ServerIdentity)
	c.baseCtx = context.WithValue(base, http.LocalAddrContextKey, la)

	b.directMu.Lock()
	if b.draining.Load() {
		b.directMu.Unlock()
		_ = tlsConn.Close()
		return
	}
	if b.directH2Conns == nil {
		b.directH2Conns = make(map[*directH2Conn]struct{})
	}
	b.directH2Conns[c] = struct{}{}
	b.ensureDirectMonitorLocked()
	b.directMu.Unlock()

	stop := context.AfterFunc(parent, c.forceClose)
	graceful := c.serve()
	stop()

	c.teardown(graceful)
	b.directMu.Lock()
	delete(b.directH2Conns, c)
	b.directMu.Unlock()
}

// directH2ServerIdentity marks requests as served by an HTTP server, so code
// that checks http.ServerContextKey (for example to panic with
// http.ErrAbortHandler) behaves as it does under net/http.
var directH2ServerIdentity = &http.Server{}

// serve runs the reader loop. It reports true when the connection finished
// gracefully (all output sent, then closed by the client or the linger
// timeout) rather than through an error.
func (c *directH2Conn) serve() bool {
	c.mu.Lock()
	c.wbuf = appendH2ServerPreface(c.wbuf[:0], c.connRecvWindow, c.streamRecvWindow)
	err := c.flushLocked()
	c.mu.Unlock()
	if err != nil {
		return false
	}

	c.rbuf = make([]byte, h2ReadBufSize)
	_ = c.tlsConn.SetReadDeadline(time.Now().Add(h2PrefaceTimeout))
	if err := c.fill(len(h2ClientPreface)); err != nil {
		return false
	}
	if string(c.rbuf[c.rstart:c.rstart+len(h2ClientPreface)]) != h2ClientPreface {
		c.goAway(h2ErrProtocol)
		return false
	}
	c.rstart += len(h2ClientPreface)

	first := true
	for {
		typ, flags, sid, payload, err := c.readFrame()
		if err != nil {
			var ce h2ConnError
			if errors.As(err, &ce) {
				c.goAway(ce.code)
				return false
			}
			if !c.isLingering() {
				return false
			}
			c.drainInput(c.rend > c.rstart) // part of a frame
			return true
		}
		if first {
			if typ != h2FrameSettings || flags&h2FlagAck != 0 {
				c.goAway(h2ErrProtocol)
				return false
			}
			first = false
			c.mu.Lock()
			if !c.lingering {
				_ = c.tlsConn.SetReadDeadline(time.Time{})
			}
			c.mu.Unlock()
		}
		if stop, graceful := c.shouldStop(); stop {
			if graceful {
				c.drainInput(true) // This frame has just arrived.
			}
			return graceful
		}
		if err := c.processFrame(typ, flags, sid, payload); err != nil {
			var ce h2ConnError
			if errors.As(err, &ce) {
				c.goAway(ce.code)
			}
			return false
		}
	}
}

// shouldStop reports whether the reader should stop processing frames, and
// whether that is because all output has been sent.
func (c *directH2Conn) shouldStop() (stop, graceful bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return true, false
	}
	if c.lingering {
		return true, true
	}
	// A client that makes the server queue replies without reading them is
	// trying to exhaust memory. Like net/http, just close.
	return c.queuedControl > h2MaxQueuedControl, false
}

func (c *directH2Conn) isLingering() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lingering
}

// drainInput discards input after a graceful end until the client closes the
// connection or sends nothing for h2LingerTimeout. While it sends something, such
// as WINDOW_UPDATE, it may still be receiving a response. active tells whether
// anything has arrived since finishOutput set the first deadline.
//
// On Linux, stallConn then goes on waiting for a silent client that has yet to
// receive something. Other systems cannot tell.
func (c *directH2Conn) drainInput(active bool) {
	start := time.Now()
	for {
		n, err := c.tlsConn.Read(c.rbuf)
		active = active || n > 0
		if err == nil {
			continue
		}
		if !active || !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) >= h2MaxLinger {
			return
		}
		active = false
		_ = c.tlsConn.SetReadDeadline(time.Now().Add(h2LingerTimeout))
	}
}

// unlockFlush releases c.mu after writing queued frames. It may wait for the
// socket, so the reader and request-body readers use unlockQueued instead.
func (c *directH2Conn) unlockFlush() {
	_ = c.flushLocked()
	c.mu.Unlock()
}

// unlockQueued releases c.mu and leaves queued frames to another goroutine.
func (c *directH2Conn) unlockQueued() {
	c.startFlusherLocked()
	c.mu.Unlock()
}

// fill ensures at least need bytes are buffered after rstart.
func (c *directH2Conn) fill(need int) error {
	for c.rend-c.rstart < need {
		if len(c.rbuf)-c.rstart < need {
			copy(c.rbuf, c.rbuf[c.rstart:c.rend])
			c.rend -= c.rstart
			c.rstart = 0
		}
		n, err := c.tlsConn.Read(c.rbuf[c.rend:])
		c.rend += n
		if err != nil {
			if c.rend-c.rstart >= need {
				return nil
			}
			return err
		}
	}
	return nil
}

// readFrame returns the next frame. The payload is valid until the next call.
func (c *directH2Conn) readFrame() (typ, flags byte, sid uint32, payload []byte, err error) {
	if c.rstart == c.rend {
		c.rstart, c.rend = 0, 0
	}
	if err = c.fill(h2FrameHeaderLen); err != nil {
		return
	}
	hdr := c.rbuf[c.rstart : c.rstart+h2FrameHeaderLen]
	length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
	typ, flags = hdr[3], hdr[4]
	sid = binary.BigEndian.Uint32(hdr[5:]) & 0x7fffffff
	if length > h2MinMaxFrameSize {
		err = h2ConnError{h2ErrFrameSize, "frame too large"}
		return
	}
	if err = c.fill(h2FrameHeaderLen + length); err != nil {
		return
	}
	start := c.rstart + h2FrameHeaderLen
	payload = c.rbuf[start : start+length]
	c.rstart = start + length
	return
}

func (c *directH2Conn) processFrame(typ, flags byte, sid uint32, p []byte) error {
	if c.hdrStream != 0 && (typ != h2FrameContinuation || sid != c.hdrStream) {
		return h2ConnError{h2ErrProtocol, "expected CONTINUATION"}
	}
	switch typ {
	case h2FrameData:
		return c.processData(flags, sid, p)
	case h2FrameHeaders:
		return c.processHeaders(flags, sid, p)
	case h2FrameContinuation:
		if c.hdrStream == 0 {
			return h2ConnError{h2ErrProtocol, "unexpected CONTINUATION"}
		}
		if len(c.hdrBlock)+len(p) > h2MaxHeaderBlock {
			return h2ConnError{h2ErrEnhanceYourCalm, "header block too large"}
		}
		c.hdrBlock = append(c.hdrBlock, p...)
		if flags&h2FlagEndHeaders == 0 {
			return nil
		}
		id := c.hdrStream
		c.hdrStream = 0
		err := c.onHeaderBlock(id, c.hdrFlags&h2FlagEndStream != 0, c.hdrSelfDp, c.hdrBlock)
		if cap(c.hdrBlock) > 64<<10 {
			c.hdrBlock = nil
		} else {
			c.hdrBlock = c.hdrBlock[:0]
		}
		return err
	case h2FramePriority:
		if sid == 0 {
			return h2ConnError{h2ErrProtocol, "PRIORITY on stream 0"}
		}
		if len(p) != 5 {
			c.resetStreamByID(sid, h2ErrFrameSize)
			return nil
		}
		if binary.BigEndian.Uint32(p)&0x7fffffff == sid {
			c.resetStreamByID(sid, h2ErrProtocol)
		}
		return nil
	case h2FrameRSTStream:
		if sid == 0 {
			return h2ConnError{h2ErrProtocol, "RST_STREAM on stream 0"}
		}
		if len(p) != 4 {
			return h2ConnError{h2ErrFrameSize, "bad RST_STREAM length"}
		}
		c.mu.Lock()
		defer c.unlockQueued()
		if c.isIdleLocked(sid) {
			return h2ConnError{h2ErrProtocol, "RST_STREAM on idle stream"}
		}
		if st := c.streams[sid]; st != nil {
			c.resetStreamLocked(st, h2ErrCode(binary.BigEndian.Uint32(p)), false)
		}
		return nil
	case h2FrameSettings:
		return c.processSettings(flags, sid, p)
	case h2FramePushPromise:
		return h2ConnError{h2ErrProtocol, "PUSH_PROMISE from client"}
	case h2FramePing:
		if sid != 0 {
			return h2ConnError{h2ErrProtocol, "PING on stream"}
		}
		if len(p) != 8 {
			return h2ConnError{h2ErrFrameSize, "bad PING length"}
		}
		if flags&h2FlagAck != 0 {
			return nil
		}
		c.mu.Lock()
		c.wbuf = appendH2FrameHeader(c.wbuf, 8, h2FramePing, h2FlagAck, 0)
		c.wbuf = append(c.wbuf, p...)
		c.queuedControl++
		c.unlockQueued()
		return nil
	case h2FrameGoAway:
		if sid != 0 {
			return h2ConnError{h2ErrProtocol, "GOAWAY on stream"}
		}
		if len(p) < 8 {
			return h2ConnError{h2ErrFrameSize, "bad GOAWAY length"}
		}
		// A client GOAWAY only rules out server-initiated streams, which
		// this server never opens. The client may still finish its streams
		// or open more, and closes the connection when it is done.
		return nil
	case h2FrameWindowUpdate:
		return c.processWindowUpdate(sid, p)
	}
	// Unknown and extension frame types (e.g. PRIORITY_UPDATE) are ignored.
	return nil
}

func (c *directH2Conn) processSettings(flags byte, sid uint32, p []byte) error {
	if sid != 0 {
		return h2ConnError{h2ErrProtocol, "SETTINGS on stream"}
	}
	if flags&h2FlagAck != 0 {
		if len(p) != 0 {
			return h2ConnError{h2ErrFrameSize, "SETTINGS ACK with payload"}
		}
		return nil
	}
	if len(p)%6 != 0 {
		return h2ConnError{h2ErrFrameSize, "bad SETTINGS length"}
	}
	if len(p)/6 > h2MaxSettings {
		// Not in the RFC, but the same limit as in net/http. Repeated parameters
		// are valid and apply in order.
		return h2ConnError{h2ErrProtocol, "oversized SETTINGS"}
	}
	c.mu.Lock()
	defer c.unlockQueued()
	initWindow := c.peerInitWindow
	for ; len(p) > 0; p = p[6:] {
		id := binary.BigEndian.Uint16(p)
		val := binary.BigEndian.Uint32(p[2:])
		switch id {
		case h2SettingEnablePush, h2SettingEnableConnectProtocol, h2SettingNoRFC7540Priorities:
			if val > 1 {
				return h2ConnError{h2ErrProtocol, "bad boolean setting"}
			}
		case h2SettingInitialWindowSize:
			if val > h2MaxWindow {
				return h2ConnError{h2ErrFlowControl, "bad INITIAL_WINDOW_SIZE"}
			}
			initWindow = int64(val)
		case h2SettingMaxFrameSize:
			if val < h2MinMaxFrameSize || val > h2MaxFrameSizeLimit {
				return h2ConnError{h2ErrProtocol, "bad MAX_FRAME_SIZE"}
			}
			c.peerMaxFrame = int(val)
		}
		// HEADER_TABLE_SIZE needs no action: the encoder never uses the
		// dynamic table and resets its size to zero in the first block.
	}
	// This must stay cheap with many streams, because SETTINGS frames are small
	// and unlimited. maxSendDelta can be too high, as streams end and send.
	if initWindow+c.maxSendDelta > h2MaxWindow {
		c.maxSendDelta = 0
		for _, st := range c.streams {
			c.maxSendDelta = max(c.maxSendDelta, st.sendDelta)
		}
		if initWindow+c.maxSendDelta > h2MaxWindow {
			return h2ConnError{h2ErrFlowControl, "window overflow"}
		}
	}
	grows := initWindow > c.peerInitWindow
	c.peerInitWindow = initWindow
	if grows {
		for _, st := range c.windowWait {
			st.cond.Broadcast()
		}
		clear(c.windowWait)
		c.windowWait = c.windowWait[:0]
	}
	c.wbuf = appendH2FrameHeader(c.wbuf, 0, h2FrameSettings, h2FlagAck, 0)
	c.queuedControl++
	return nil
}

func (c *directH2Conn) processWindowUpdate(sid uint32, p []byte) error {
	if len(p) != 4 {
		return h2ConnError{h2ErrFrameSize, "bad WINDOW_UPDATE length"}
	}
	inc := int64(binary.BigEndian.Uint32(p) & 0x7fffffff)
	c.mu.Lock()
	defer c.unlockQueued()
	if sid == 0 {
		if inc == 0 {
			return h2ConnError{h2ErrProtocol, "zero WINDOW_UPDATE"}
		}
		c.connSendWindow += inc
		if c.connSendWindow > h2MaxWindow {
			return h2ConnError{h2ErrFlowControl, "connection window overflow"}
		}
		c.wakeCreditLocked()
		return nil
	}
	st := c.streams[sid]
	if st == nil {
		if c.isIdleLocked(sid) {
			return h2ConnError{h2ErrProtocol, "WINDOW_UPDATE on idle stream"}
		}
		return nil
	}
	if inc == 0 {
		c.resetStreamLocked(st, h2ErrProtocol, true)
		return nil
	}
	st.sendDelta += inc
	if st.sendWindow() > h2MaxWindow {
		c.resetStreamLocked(st, h2ErrFlowControl, true)
		return nil
	}
	c.maxSendDelta = max(c.maxSendDelta, st.sendDelta)
	st.cond.Broadcast()
	return nil
}

// stripPadding validates and removes the PADDED and PRIORITY prefixes.
func stripH2Padding(flags byte, p []byte, hasPriority bool) ([]byte, []byte, error) {
	var pad int
	if flags&h2FlagPadded != 0 {
		if len(p) < 1 {
			return nil, nil, h2ConnError{h2ErrFrameSize, "padded frame too short"}
		}
		pad = int(p[0])
		p = p[1:]
	}
	var prio []byte
	if hasPriority && flags&h2FlagPriority != 0 {
		if len(p) < 5 {
			return nil, nil, h2ConnError{h2ErrFrameSize, "HEADERS priority too short"}
		}
		prio = p[:5]
		p = p[5:]
	}
	if pad > len(p) {
		return nil, nil, h2ConnError{h2ErrProtocol, "padding exceeds payload"}
	}
	return p[:len(p)-pad], prio, nil
}

func (c *directH2Conn) processHeaders(flags byte, sid uint32, p []byte) error {
	if sid == 0 || sid%2 == 0 {
		return h2ConnError{h2ErrProtocol, "bad HEADERS stream id"}
	}
	frag, prio, err := stripH2Padding(flags, p, true)
	if err != nil {
		return err
	}
	// A stream that depends on itself is reset once its block is decoded.
	selfDep := prio != nil && binary.BigEndian.Uint32(prio)&0x7fffffff == sid
	if flags&h2FlagEndHeaders == 0 {
		if len(frag) > h2MaxHeaderBlock {
			return h2ConnError{h2ErrEnhanceYourCalm, "header block too large"}
		}
		c.hdrBlock = append(c.hdrBlock[:0], frag...)
		c.hdrStream = sid
		c.hdrFlags = flags
		c.hdrSelfDp = selfDep
		return nil
	}
	return c.onHeaderBlock(sid, flags&h2FlagEndStream != 0, selfDep, frag)
}

// h2DiscardSink decodes and drops a header block to keep HPACK state in sync.
type h2DiscardSink struct{}

func (h2DiscardSink) hpackField(_, _ []byte) error { return nil }

var discardH2Fields hpackSink = h2DiscardSink{}

// isIdleLocked reports whether the client has not opened sid yet. After GOAWAY,
// frames for later streams are ignored: the client may not know of it yet.
func (c *directH2Conn) isIdleLocked(sid uint32) bool {
	return sid > c.maxClientStreamID && !c.goAwaySent
}

func (c *directH2Conn) onHeaderBlock(sid uint32, endStream, selfDep bool, block []byte) error {
	c.mu.Lock()
	existing := c.streams[sid]
	isNew := existing == nil && sid > c.maxClientStreamID
	late := existing == nil && !isNew && c.takeResetLocked(sid)
	c.mu.Unlock()

	if existing != nil {
		return c.onTrailers(sid, existing, endStream, block)
	}
	if late {
		if err := c.dec.decode(block, discardH2Fields); err != nil {
			return h2ConnError{h2ErrCompression, "bad header block"}
		}
		return nil
	}
	if !isNew {
		// Like net/http: a HEADERS frame that neither opens a new stream
		// nor carries trailers for an open one (a closed stream, or an
		// identifier lower than one already used) is a connection error.
		return h2ConnError{h2ErrProtocol, "HEADERS on closed or reused stream"}
	}

	st := h2StreamPool.Get().(*h2Stream)
	st.c = c
	st.cond.L = &c.mu
	st.id = sid
	if err := c.dec.decode(block, st); err != nil {
		st.release()
		return h2ConnError{h2ErrCompression, "bad header block"}
	}
	st.endStream = endStream

	c.mu.Lock()
	// GOAWAY may have been sent during decoding. It does not cover this stream,
	// so the client can safely send the request again on another connection.
	if c.closed || c.goAwaySent {
		c.mu.Unlock()
		st.release()
		return nil
	}
	c.maxClientStreamID = sid
	st.headerBytes = len(st.arena) + hpackEntryOverhead*len(st.fields)
	refuse := h2ErrNo
	if selfDep || st.malformed {
		refuse = h2ErrProtocol
	} else if len(c.streams) >= h2MaxConcurrentStreams || c.headerBytes+st.headerBytes > h2MaxConnHeaderBytes {
		refuse = h2ErrRefusedStream
	}
	if refuse != h2ErrNo {
		c.queueRSTLocked(sid, refuse)
		if !endStream {
			c.rememberResetLocked(sid)
		}
		c.unlockQueued()
		st.release()
		return nil
	}
	c.headerBytes += st.headerBytes
	st.recvAvail = c.streamRecvWindow
	st.remoteClosed = endStream
	st.declBodyLen = -1
	if !endStream {
		st.declBodyLen = st.declaredBodyLen()
		st.body = &h2Body{st: st}
		st.body.cond.L = &c.mu
	}
	c.streams[sid] = st
	if c.handlers >= h2MaxConcurrentStreams {
		if len(c.pending) >= 4*h2MaxConcurrentStreams {
			c.mu.Unlock()
			return h2ConnError{h2ErrEnhanceYourCalm, "too many early resets"}
		}
		c.pending = append(c.pending, st)
		c.mu.Unlock()
		return nil
	}
	c.handlers++
	c.mu.Unlock()
	c.dispatch(st)
	return nil
}

func (c *directH2Conn) processData(flags byte, sid uint32, p []byte) error {
	if sid == 0 {
		return h2ConnError{h2ErrProtocol, "DATA on stream 0"}
	}
	data, _, err := stripH2Padding(flags, p, false)
	if err != nil {
		return err
	}
	flowLen := int64(len(p))
	c.mu.Lock()
	defer c.unlockQueued()
	if flowLen > c.connRecvAvail {
		return h2ConnError{h2ErrFlowControl, "connection flow control exceeded"}
	}
	c.connRecvAvail -= flowLen
	st := c.streams[sid]
	if st == nil || st.remoteClosed {
		if c.isIdleLocked(sid) {
			return h2ConnError{h2ErrProtocol, "DATA on idle stream"}
		}
		c.refundLocked(nil, flowLen)
		if st != nil {
			c.resetStreamLocked(st, h2ErrStreamClosed, true)
		} else if sid <= c.maxClientStreamID {
			c.queueRSTLocked(sid, h2ErrStreamClosed)
		}
		return nil
	}
	if flowLen > st.recvAvail {
		c.refundLocked(nil, flowLen)
		c.resetStreamLocked(st, h2ErrFlowControl, true)
		return nil
	}
	st.recvAvail -= flowLen
	if pad := flowLen - int64(len(data)); pad > 0 {
		c.refundLocked(st, pad)
	}
	st.bodyBytes += int64(len(data))
	if st.declBodyLen >= 0 && st.bodyBytes > st.declBodyLen {
		c.refundLocked(nil, int64(len(data)))
		c.resetStreamLocked(st, h2ErrProtocol, true)
		return nil
	}
	if len(data) > 0 {
		if st.body.handlerClosed {
			c.refundLocked(st, int64(len(data)))
		} else {
			st.body.buf.write(data)
			st.body.cond.Broadcast()
		}
	}
	if flags&h2FlagEndStream != 0 {
		if st.declBodyLen >= 0 && st.bodyBytes != st.declBodyLen {
			c.resetStreamLocked(st, h2ErrProtocol, true)
			return nil
		}
		c.remoteEndLocked(st)
	}
	return nil
}

// remoteEndLocked records that the client finished sending the request.
func (c *directH2Conn) remoteEndLocked(st *h2Stream) {
	st.remoteClosed = true
	st.body.eof = true
	st.body.cond.Broadcast()
	c.forgetClosedLocked(st)
}

// localEndLocked records that END_STREAM has been queued for st.
func (c *directH2Conn) localEndLocked(st *h2Stream) {
	st.localClosed = true
	c.forgetClosedLocked(st)
}

// forgetClosedLocked stops counting st as open once both sides have finished.
// The client may open a replacement as soon as it sees END_STREAM, which can
// be well before the stream's worker returns.
func (c *directH2Conn) forgetClosedLocked(st *h2Stream) {
	if st.localClosed && st.remoteClosed && c.streams[st.id] == st {
		delete(c.streams, st.id)
	}
}

// refundLocked returns flow-control credit to the client. A nil stream
// refunds only the connection window. Like every *Locked helper that queues
// frames, it only appends; the caller flushes before releasing c.mu, so no
// helper ever drops the lock while the reader holds a stream pointer.
func (c *directH2Conn) refundLocked(st *h2Stream, n int64) {
	if n <= 0 || c.closed {
		return
	}
	c.connRecvAvail += n
	c.connRecvUnsent += n
	if c.connRecvUnsent >= h2WindowUpdateBatch || c.connRecvAvail < c.connRecvWindow/2 {
		c.wbuf = appendH2WindowUpdate(c.wbuf, 0, uint32(c.connRecvUnsent))
		c.queuedControl++
		c.connRecvUnsent = 0
	}
	if st != nil && !st.reset && !st.remoteClosed {
		st.recvAvail += n
		st.recvUnsent += n
		if st.recvUnsent >= h2WindowUpdateBatch || st.recvAvail < c.streamRecvWindow/2 {
			c.wbuf = appendH2WindowUpdate(c.wbuf, st.id, uint32(st.recvUnsent))
			c.queuedControl++
			st.recvUnsent = 0
		}
	}
}

func (c *directH2Conn) onTrailers(sid uint32, st *h2Stream, endStream bool, block []byte) error {
	sink := &h2TrailerSink{}
	if err := c.dec.decode(block, sink); err != nil {
		return h2ConnError{h2ErrCompression, "bad header block"}
	}
	c.mu.Lock()
	defer c.unlockQueued()
	// The handler may have finished while decoding, and st may already serve
	// another connection. Do not read it unless it is still registered here.
	if c.streams[sid] != st {
		return nil
	}
	if st.remoteClosed {
		c.resetStreamLocked(st, h2ErrStreamClosed, true)
		return nil
	}
	if !endStream || sink.malformed {
		c.resetStreamLocked(st, h2ErrProtocol, true)
		return nil
	}
	if st.declBodyLen >= 0 && st.bodyBytes != st.declBodyLen {
		c.resetStreamLocked(st, h2ErrProtocol, true)
		return nil
	}
	if c.headerBytes+sink.size > h2MaxConnHeaderBytes {
		c.resetStreamLocked(st, h2ErrEnhanceYourCalm, true)
		return nil
	}
	c.headerBytes += sink.size
	st.headerBytes += sink.size
	st.body.trailer = sink.header
	c.remoteEndLocked(st)
	return nil
}

// resetStreamLocked removes st from the connection, cancels any work in
// progress and optionally sends RST_STREAM.
func (c *directH2Conn) resetStreamLocked(st *h2Stream, code h2ErrCode, send bool) {
	if st.reset {
		return
	}
	st.reset = true
	if c.streams[st.id] == st {
		delete(c.streams, st.id)
	}
	if send && !(st.localClosed && st.remoteClosed) {
		c.queueRSTLocked(st.id, code)
		if !st.remoteClosed {
			c.rememberResetLocked(st.id)
		}
	}
	st.cancelWork()
	if st.body != nil {
		st.body.resetErr = errH2StreamReset
		// Nobody will read what is left, and a stream that was still queued
		// never gets a handler to do it. Return the credit now.
		c.discardBodyLocked(st.body)
		st.body.cond.Broadcast()
	}
	st.cond.Broadcast()
}

// discardBodyLocked drops unread request data and returns its credit.
func (c *directH2Conn) discardBodyLocked(b *h2Body) {
	c.refundLocked(nil, int64(b.buf.discard()))
}

func (c *directH2Conn) resetStreamByID(sid uint32, code h2ErrCode) {
	c.mu.Lock()
	defer c.unlockQueued()
	if st := c.streams[sid]; st != nil {
		c.resetStreamLocked(st, code, true)
		return
	}
	c.queueRSTLocked(sid, code)
}

func (c *directH2Conn) queueRSTLocked(sid uint32, code h2ErrCode) {
	if c.closed {
		return
	}
	c.wbuf = appendH2RST(c.wbuf, sid, code)
	c.queuedControl++
}

// rememberResetLocked records that the server reset sid before the client had
// finished the request. Its trailers may be on their way.
func (c *directH2Conn) rememberResetLocked(sid uint32) {
	if len(c.resetStreams) < h2MaxConcurrentStreams {
		c.resetStreams = append(c.resetStreams, sid)
		return
	}
	c.resetStreams[c.resetNext] = sid
	c.resetNext = (c.resetNext + 1) % h2MaxConcurrentStreams
}

// takeResetLocked reports whether sid was recorded, and forgets it: a request
// has trailers only once.
func (c *directH2Conn) takeResetLocked(sid uint32) bool {
	i := slices.Index(c.resetStreams, sid)
	if i < 0 {
		return false
	}
	c.resetStreams[i] = 0
	return true
}

// goAway ends the connection after a connection error: it cancels every
// stream, sends GOAWAY and lingers so the client can read it. Only the reader
// calls it.
func (c *directH2Conn) goAway(code h2ErrCode) {
	c.mu.Lock()
	if c.werr != nil {
		c.mu.Unlock()
		return
	}
	c.goAwaySent = true
	// The client may have stopped reading. Do not wait for it for long.
	_ = c.tlsConn.SetWriteDeadline(time.Now().Add(h2LingerTimeout))
	for _, st := range c.streams {
		c.resetStreamLocked(st, code, false)
	}
	c.wbuf = appendH2GoAway(c.wbuf, c.maxClientStreamID, code)
	c.mu.Unlock()
	c.finishOutput()
	_, _ = io.Copy(io.Discard, c.tlsConn) // finishOutput has set a deadline.
}

// startGracefulShutdown sends GOAWAY(NO_ERROR) and lets in-flight streams
// finish. The connection closes once the last handler returns.
func (c *directH2Conn) startGracefulShutdown() {
	c.mu.Lock()
	if c.closed || c.goAwaySent {
		c.mu.Unlock()
		return
	}
	c.goAwaySent = true
	idle := c.handlers == 0 && len(c.pending) == 0
	c.wbuf = appendH2GoAway(c.wbuf, c.maxClientStreamID, h2ErrNo)
	c.unlockFlush()
	if idle {
		c.finishOutput()
	}
}

// finishOutput writes every queued frame, including those another goroutine
// is flushing, and then closes the sending side. The reader goes on discarding
// input until the client closes too or drainInput gives up, and only then
// closes the socket.
func (c *directH2Conn) finishOutput() {
	c.mu.Lock()
	for c.werr == nil && (c.flushing || len(c.wbuf) > 0) {
		if c.flushing {
			c.wrCond.Wait()
		} else {
			_ = c.flushLocked()
		}
	}
	if c.werr != nil {
		c.mu.Unlock()
		return
	}
	c.lingering = true
	c.werr = errH2ConnClosed
	c.wakeStreamsLocked()
	c.wrCond.Broadcast()
	_ = c.tlsConn.SetReadDeadline(time.Now().Add(h2LingerTimeout))
	c.mu.Unlock()
	_ = c.tlsConn.CloseWrite()
}

// reclaimIdleBuffers drops oversized write buffers on a connection that
// has been idle, so idle connections do not pin up to 2x256 KiB each.
func (c *directH2Conn) reclaimIdleBuffers() {
	c.mu.Lock()
	if !c.flushing && len(c.wbuf) == 0 {
		if cap(c.wbuf) > 4<<10 {
			c.wbuf = nil
		}
		c.wspare = nil
	}
	c.mu.Unlock()
}

// closeConn closes the socket and fails every waiter. Handlers notice through
// their origin connections, contexts and write errors.
func (c *directH2Conn) closeConn() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	if c.werr == nil {
		c.werr = errH2ConnClosed
	}
	c.wakeStreamsLocked()
	c.wrCond.Broadcast()
	c.mu.Unlock()
	// A graceful end has already sent close_notify in finishOutput. Otherwise
	// skip it: tls.Conn.Close can wait seconds to write it to a full socket.
	_ = c.tlsConn.NetConn().Close()
}

func (c *directH2Conn) forceClose() {
	c.cancel()
	c.closeConn()
	c.mu.Lock()
	for _, st := range c.streams {
		c.resetStreamLocked(st, h2ErrCancel, false)
	}
	for _, st := range c.pending {
		st.cancelWork()
	}
	c.mu.Unlock()
}

// teardown runs after the reader exits. Unless the connection ended
// gracefully, it closes the socket and cancels every stream first, so running
// handlers fail fast; then it waits for them.
func (c *directH2Conn) teardown(graceful bool) {
	if !graceful {
		c.forceClose()
	}
	c.mu.Lock()
	// Queued streams never started and never will.
	for i, st := range c.pending {
		c.pending[i] = nil
		st.cancelWork()
	}
	c.pending = nil
	for c.handlers > 0 {
		c.doneCond.Wait()
	}
	c.workClosed = true
	close(c.work)
	c.mu.Unlock()
	c.closeConn()
	c.cancel()
	c.workers.Wait()
	c.rbuf = nil
	c.mu.Lock()
	c.wbuf, c.wspare = nil, nil
	c.mu.Unlock()
}

func (c *directH2Conn) dispatch(st *h2Stream) {
	select {
	case c.work <- st:
	default:
		c.workers.Add(1)
		go func() {
			defer c.workers.Done()
			c.worker(st)
		}()
	}
}

// worker runs streams until the connection ends or enough workers are idle.
func (c *directH2Conn) worker(st *h2Stream) {
	for {
		for st != nil {
			c.runStream(st)
			st = c.handlerDone(st)
		}
		c.idleWorkers.Add(1)
		next, ok := <-c.work
		c.idleWorkers.Add(-1)
		if !ok || next == nil {
			return
		}
		st = next
	}
}

// trimIdleWorkers asks all but one idle worker to exit.
func (c *directH2Conn) trimIdleWorkers() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.workClosed {
		return
	}
	// Workers leave the count only after they wake, so read it once.
	for range c.idleWorkers.Load() - 1 {
		select {
		case c.work <- nil:
		default:
			return
		}
	}
}

func (c *directH2Conn) runStream(st *h2Stream) {
	if st.isReset() {
		return
	}
	if st.fastEligible() {
		c.fastStreams.Add(1)
		c.serveFast(st)
	} else {
		c.slowStreams.Add(1)
		c.serveSlow(st)
	}
}

// handlerDone retires a finished stream and returns the next queued stream to
// run, if any.
func (c *directH2Conn) handlerDone(st *h2Stream) *h2Stream {
	c.mu.Lock()
	if !st.reset {
		if !st.remoteClosed && !c.closed {
			// The response is complete but the client is still sending a
			// body nobody will read. Tell it to stop (RFC 9113 section 8.1).
			c.queueRSTLocked(st.id, h2ErrNo)
			c.rememberResetLocked(st.id)
		}
		st.reset = true
		if c.streams[st.id] == st {
			delete(c.streams, st.id)
		}
		st.cond.Broadcast() // in case the handler left a goroutine that writes
	}
	if st.body != nil {
		st.body.closeLocked()
	}
	c.handlers--
	c.headerBytes -= st.headerBytes
	var next *h2Stream
	for len(c.pending) > 0 && next == nil {
		cand := c.pending[0]
		c.pending[0] = nil
		c.pending = c.pending[1:]
		if cand.reset {
			c.headerBytes -= cand.headerBytes
			cand.cancelWork()
			continue
		}
		next = cand
		c.handlers++
	}
	if len(c.pending) == 0 {
		c.pending = nil
	}
	if c.handlers == 0 {
		c.doneCond.Broadcast()
	}
	last := c.goAwaySent && c.handlers == 0
	c.unlockFlush()
	st.release()
	if last {
		c.finishOutput()
	}
	return next
}

// h2WaitQueue holds the streams that wait for something they share, in the
// order in which they came. Only the first one is woken, and wakes the next once
// it is gone. Waking all of them each time would cost more than sending the data.
type h2WaitQueue []*h2Stream

func (q h2WaitQueue) wakeFirst() {
	if len(q) > 0 {
		q[0].cond.Broadcast()
	}
}

func (q *h2WaitQueue) remove(st *h2Stream) {
	if i := slices.Index(*q, st); i >= 0 {
		*q = slices.Delete(*q, i, i+1)
	}
}

// wakeStreamsLocked makes all streams check again what they wait for.
func (c *directH2Conn) wakeStreamsLocked() {
	for _, st := range c.streams {
		st.cond.Broadcast()
	}
}

// sendErrLocked reports why st can send nothing more, if so.
func (c *directH2Conn) sendErrLocked(st *h2Stream) error {
	if st.reset {
		return errH2StreamReset
	}
	if c.closed || c.werr != nil {
		return errH2ConnClosed
	}
	return nil
}

// Kinds of output. Each has its own room in the pending output, where its streams
// take turns. So small responses and messages do not wait for large responses, and
// however many there are, large ones get their share.
const (
	h2Short = iota // the start of a response, and short pieces
	h2Part         // longer pieces that do not fill a frame: messages, or parts of large responses
	h2Full
	h2Kinds
)

// h2CreditLead is how much of the connection's flow-control credit a kind of
// output that has used none lately can use before others get their next turn.
var h2CreditLead = [h2Kinds]int{h2Short: 64 << 10, h2Part: 64 << 10, h2Full: h2DataChunk}

// kind returns the kind of what st writes next.
func (st *h2Stream) kind() int {
	switch {
	case st.sent < h2StartBytes || st.next <= h2ShortPiece:
		return h2Short
	case st.next < h2DataChunk:
		return h2Part
	}
	return h2Full
}

// isFullLocked reports whether there is no room for this kind of output. While
// short pieces have to wait, the other kinds have room for only one frame each.
func (c *directH2Conn) isFullLocked(kind int) bool {
	room := h2MaxPendingWrite
	if kind != h2Short && len(c.roomWait[h2Short]) > 0 {
		room = h2DataChunk
	}
	return c.pendingOutput[kind] >= room
}

// hasRoomLocked reports whether st may add to the pending output now.
func (c *directH2Conn) hasRoomLocked(st *h2Stream) bool {
	kind := st.kind()
	queue := c.roomWait[kind]
	return !c.isFullLocked(kind) && (len(queue) == 0 || queue[0] == st)
}

// waitRoomLocked waits until st may add a header block, a frame or both to the
// pending output. Streams take turns, so none is left behind while others fill
// the buffer again.
func (c *directH2Conn) waitRoomLocked(st *h2Stream) error {
	if c.hasRoomLocked(st) {
		return c.sendErrLocked(st)
	}
	kind := st.kind()
	queue := &c.roomWait[kind]
	*queue = append(*queue, st)
	defer func() {
		queue.remove(st)
		queue.wakeFirst()
		if kind == h2Short && len(*queue) == 0 { // The others have all of their room again.
			c.roomWait[h2Part].wakeFirst()
			c.roomWait[h2Full].wakeFirst()
		}
	}()
	for {
		if err := c.sendErrLocked(st); err != nil {
			return err
		}
		if c.hasRoomLocked(st) {
			return nil
		}
		if c.isFullLocked(kind) && !c.flushing {
			_ = c.flushLocked() // releases c.mu, so check again
			continue
		}
		st.cond.Wait()
	}
}

// spareCreditLocked returns how much of the connection's credit is left if each
// stream that waits for it takes as much as one can send at a time.
func (c *directH2Conn) spareCreditLocked() int64 {
	spare := c.connSendWindow
	for _, queue := range c.creditWait {
		spare -= int64(len(queue) * h2LargeFrames * h2DataChunk)
	}
	return spare
}

// nextCreditLocked returns the stream whose turn it is to take credit of the
// connection, if any wait. Streams of the same kind take turns, and the next turn
// goes to the kind that has used the least.
func (c *directH2Conn) nextCreditLocked() (next *h2Stream) {
	least := 0
	for kind, queue := range c.creditWait {
		if len(queue) > 0 && (next == nil || c.creditUsed[kind] < least) {
			next, least = queue[0], c.creditUsed[kind]
		}
	}
	return next
}

// hasCreditLocked reports whether st, which wants to send up to want bytes, may
// take credit of the connection now. Many clients grant little of it, 64 KiB for
// all streams together. If there is not enough for all, it must be its turn.
func (c *directH2Conn) hasCreditLocked(st *h2Stream, want int) bool {
	if c.spareCreditLocked() >= int64(want) {
		return true
	}
	next := c.nextCreditLocked()
	return c.connSendWindow > 0 && (next == nil || next == st)
}

// wakeCreditLocked wakes the stream whose turn it is, if there is credit.
func (c *directH2Conn) wakeCreditLocked() {
	if next := c.nextCreditLocked(); next != nil && c.connSendWindow > 0 {
		next.cond.Broadcast()
	}
}

// takeCreditLocked takes the flow-control credit there is for up to want bytes
// in one DATA frame.
func (c *directH2Conn) takeCreditLocked(st *h2Stream, want int) int {
	n := int(min(int64(want), int64(c.peerMaxFrame), st.sendWindow(), c.connSendWindow))
	if n <= 0 || !c.hasCreditLocked(st, want) {
		return 0
	}
	c.useCreditLocked(st, n)
	return n
}

// useCreditLocked records that st sends n bytes.
func (c *directH2Conn) useCreditLocked(st *h2Stream, n int) {
	st.sendDelta -= int64(n)
	c.connSendWindow -= int64(n)
	c.sent += int64(n)
	kind, used := st.kind(), n
	if kind == h2Short {
		used = (n + 1) / 2 // so that short pieces get twice as much as others
	}
	c.creditUsed[kind] += used
	most := slices.Max(c.creditUsed[:])
	for kind, used := range c.creditUsed {
		c.creditUsed[kind] = max(used-most, -h2CreditLead[kind])
	}
	if st.turnKind != kind {
		st.turn, st.turnKind = 0, kind
	}
	if st.turn += n; st.turn >= h2DataChunk {
		st.turn = 0
	}
	st.blockedSince = time.Time{}
	if !c.nextStall.IsZero() {
		c.connCreditAt = time.Now()
	}
}

// acquireSendLocked waits for room in the pending output and flow-control
// credit for up to want bytes. A stream that waits for the connection's credit
// keeps its place until it takes some. It then comes first until it has sent a
// frame's worth: a client can grant two frames and a few bytes each time, and one
// of three streams would otherwise get only those.
func (c *directH2Conn) acquireSendLocked(st *h2Stream, want int) (int, error) {
	var queue *h2WaitQueue // in creditWait, if st is there
	leave := func() {
		if queue != nil {
			queue.remove(st)
			queue = nil
			c.wakeCreditLocked()
		}
	}
	defer leave()
	for {
		if err := c.waitRoomLocked(st); err != nil {
			return 0, err
		}
		if n := c.takeCreditLocked(st, want); n > 0 {
			return n, nil
		}
		// Frames queued so far must reach the client before it can grant
		// more credit; flush, then re-check since the lock was released.
		if len(c.wbuf) > 0 && !c.flushing {
			if err := c.flushLocked(); err != nil {
				return 0, err
			}
			continue
		}
		c.blockedLocked(st)
		if st.sendWindow() <= 0 {
			leave()
			c.windowWait = append(c.windowWait, st)
			st.cond.Wait()
			c.windowWait.remove(st)
		} else {
			if queue == nil {
				kind := st.kind()
				queue = &c.creditWait[kind]
				if st.turn > 0 && st.turnKind == kind {
					*queue = slices.Insert(*queue, 0, st)
				} else {
					*queue = append(*queue, st)
				}
			}
			for !c.hasCreditLocked(st, want) && c.sendErrLocked(st) == nil {
				c.wakeCreditLocked() // It can be the turn of another one meanwhile.
				st.cond.Wait()
			}
		}
		if st.sendWindow() > 0 && c.connSendWindow > 0 {
			st.blockedSince = time.Time{} // even if it has to wait for room now
		}
	}
}

// writeDataLocked appends DATA frames carrying p, waiting for flow control.
func (c *directH2Conn) writeDataLocked(st *h2Stream, p []byte, endStream bool) error {
	st.next = len(p)
	if len(p) == 0 {
		if !endStream {
			return nil
		}
		if err := c.waitRoomLocked(st); err != nil {
			return err
		}
		c.appendDataLocked(st, nil, true)
		return c.flushLocked()
	}
	for len(p) > 0 {
		n, err := c.acquireSendLocked(st, len(p))
		if err != nil {
			return err
		}
		c.appendDataLocked(st, p[:n], endStream && n == len(p))
		p = p[n:]
	}
	return c.flushLocked()
}

// sendHeadersLocked appends a header block once there is room for it.
func (c *directH2Conn) sendHeadersLocked(st *h2Stream, block []byte, endStream bool) error {
	st.next = len(block)
	if err := c.waitRoomLocked(st); err != nil {
		return err
	}
	return c.appendHeadersLocked(st, block, endStream)
}

// sendResponseLocked appends a header block and body. The first DATA frame, which
// is all of a small response, does not wait for another turn.
func (c *directH2Conn) sendResponseLocked(st *h2Stream, block, body []byte, endStream bool) error {
	if err := c.sendHeadersLocked(st, block, endStream && len(body) == 0); err != nil {
		return err
	}
	if n := c.takeCreditLocked(st, len(body)); n > 0 {
		c.appendDataLocked(st, body[:n], endStream && n == len(body))
		body = body[n:]
	}
	if len(body) == 0 {
		return c.flushLocked()
	}
	return c.writeDataLocked(st, body, endStream)
}

// appendDataLocked appends one DATA frame. The caller has taken the credit.
func (c *directH2Conn) appendDataLocked(st *h2Stream, p []byte, endStream bool) {
	var fl byte
	if endStream {
		fl = h2FlagEndStream
	}
	before := len(c.wbuf)
	c.wbuf = appendH2FrameHeader(c.wbuf, len(p), h2FrameData, fl, st.id)
	c.wbuf = append(c.wbuf, p...)
	c.countPendingLocked(st, len(c.wbuf)-before)
	if endStream {
		c.localEndLocked(st)
	}
}

// countPendingLocked records that st has added n bytes to the pending output.
func (c *directH2Conn) countPendingLocked(st *h2Stream, n int) {
	c.pendingOutput[st.kind()] += n
	st.sent += int64(n)
}

// appendHeadersLocked appends a header block as HEADERS plus CONTINUATION
// frames. The first block on the connection starts with a dynamic table size
// update to zero, since the encoder never indexes.
func (c *directH2Conn) appendHeadersLocked(st *h2Stream, block []byte, endStream bool) error {
	if err := c.sendErrLocked(st); err != nil {
		return err
	}
	var first byte
	extra := 0
	if !c.sentTableUpdate {
		c.sentTableUpdate = true
		first = 0x20
		extra = 1
	}
	var flags byte
	if endStream {
		flags = h2FlagEndStream
	}
	total := len(block) + extra
	n := min(total, c.peerMaxFrame)
	if n == total {
		flags |= h2FlagEndHeaders
	}
	before := len(c.wbuf)
	c.wbuf = appendH2FrameHeader(c.wbuf, n, h2FrameHeaders, flags, st.id)
	if extra == 1 {
		c.wbuf = append(c.wbuf, first)
	}
	c.wbuf = append(c.wbuf, block[:n-extra]...)
	block = block[n-extra:]
	for len(block) > 0 {
		n = min(len(block), c.peerMaxFrame)
		var fl byte
		if n == len(block) {
			fl = h2FlagEndHeaders
		}
		c.wbuf = appendH2FrameHeader(c.wbuf, n, h2FrameContinuation, fl, st.id)
		c.wbuf = append(c.wbuf, block[:n]...)
		block = block[n:]
	}
	c.countPendingLocked(st, len(c.wbuf)-before)
	if endStream {
		c.localEndLocked(st)
	}
	return nil
}

// flushLocked writes pending frames unless another goroutine is already
// doing so, in which case that goroutine also writes what was just appended.
// Called and returns with c.mu held.
func (c *directH2Conn) flushLocked() error {
	if c.flushing {
		return c.werr
	}
	if c.werr != nil {
		c.wbuf = c.wbuf[:0]
		return c.werr
	}
	c.flushing = true
	return c.writePendingLocked(h2MaxInlineFlushes)
}

// flushSmallLocked is flushLocked for a complete small response. It lets
// workers whose origin replies have also arrived run first, so that their
// responses share one TLS record and one socket write.
func (c *directH2Conn) flushSmallLocked() error {
	if c.flushing || c.werr != nil || c.handlers < 2 || len(c.wbuf) >= h2DataChunk {
		return c.flushLocked()
	}
	c.flushing = true
	c.mu.Unlock()
	runtime.Gosched()
	c.mu.Lock()
	return c.writePendingLocked(h2MaxInlineFlushes)
}

// startFlusherLocked has pending frames written by a separate goroutine
// unless one is already writing.
func (c *directH2Conn) startFlusherLocked() {
	if c.werr != nil {
		c.wbuf = c.wbuf[:0]
		return
	}
	if c.flushing || len(c.wbuf) == 0 {
		return
	}
	c.flushing = true
	c.spawnFlusherLocked()
}

// spawnFlusherLocked requires c.flushing, which passes to the new goroutine,
// and c.werr == nil, which means teardown is not waiting for c.workers yet.
func (c *directH2Conn) spawnFlusherLocked() {
	c.workers.Add(1)
	go func() {
		defer c.workers.Done()
		c.mu.Lock()
		_ = c.writePendingLocked(-1)
		c.mu.Unlock()
	}()
}

// writePendingLocked writes until nothing is pending. After limit writes it
// hands over to a new goroutine; a negative limit means never. The caller has
// set c.flushing.
func (c *directH2Conn) writePendingLocked(limit int) error {
	for ; len(c.wbuf) > 0 && c.werr == nil; limit-- {
		if limit == 0 {
			c.spawnFlusherLocked()
			return nil
		}
		c.writePassLocked(nil, 0, false)
	}
	c.flushing = false
	if c.werr != nil {
		c.wbuf = c.wbuf[:0]
		c.wakeStreamsLocked()
	}
	c.wrCond.Broadcast()
	return c.werr
}

// writePassLocked takes the pending frames and writes them to the client,
// followed by body, if any, as DATA frames of stream sid (see writeBody). It
// releases c.mu while writing. The caller has set c.flushing.
func (c *directH2Conn) writePassLocked(body []byte, sid uint32, endStream bool) {
	buf := c.wbuf
	c.wbuf = c.wspare[:0]
	c.wspare = nil
	c.pendingOutput = [h2Kinds]int{}
	c.queuedControl = 0
	// There is room again. Do not wait for the write, which can block for as long
	// as the client does not read.
	for _, queue := range c.roomWait {
		queue.wakeFirst()
	}
	c.mu.Unlock()
	err := c.writeRecords(buf, len(body) == 0)
	if err == nil && len(body) > 0 {
		err = c.writeBody(body, sid, endStream)
	}
	c.mu.Lock()
	// All kinds together take less than 4*h2MaxPendingWrite, and append adds up to a
	// quarter. Only large header blocks need more.
	if cap(buf) <= 5*h2MaxPendingWrite {
		c.wspare = buf[:0]
	}
	if err != nil && c.werr == nil {
		c.werr = err
		go c.closeConn()
	}
}

// writeRecords writes p one TLS record at a time. The records reach the
// socket together, with the last one, or with a later write if last is false.
func (c *directH2Conn) writeRecords(p []byte, last bool) error {
	for len(p) > 0 {
		n := min(len(p), tlsMaxPlaintext)
		c.cork.corked.Store(!last || n < len(p))
		if _, err := c.tlsConn.Write(p[:n]); err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

// writeBody writes the payload that follows the first h2FrameHeaderLen bytes
// of b as DATA frames that fill one TLS record each. To avoid copying the
// payload, it writes each frame header over the bytes before the frame's
// payload, which have been sent by then.
func (c *directH2Conn) writeBody(b []byte, sid uint32, endStream bool) error {
	for len(b) > h2FrameHeaderLen {
		n := min(len(b)-h2FrameHeaderLen, h2DataChunk)
		last := n == len(b)-h2FrameHeaderLen
		var fl byte
		if last && endStream {
			fl = h2FlagEndStream
		}
		appendH2FrameHeader(b[:0], n, h2FrameData, fl, sid)
		if err := c.writeRecords(b[:h2FrameHeaderLen+n], last); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// sendBodyLocked sends the payload that follows the first h2FrameHeaderLen
// bytes of b, waiting for flow control. It overwrites b. Unless another
// goroutine is writing, the payload goes out without a copy through wbuf.
func (c *directH2Conn) sendBodyLocked(st *h2Stream, b []byte, endStream bool) error {
	for len(b) > h2FrameHeaderLen {
		rest := len(b) - h2FrameHeaderLen
		n := int(min(int64(rest), st.sendWindow(), c.spareCreditLocked()))
		if c.flushing || n <= 0 || st.reset || c.closed || c.werr != nil {
			// Queue one frame, or wait, or fail.
			n = min(rest, h2DataChunk)
			if err := c.writeDataLocked(st, b[h2FrameHeaderLen:h2FrameHeaderLen+n], endStream && n == rest); err != nil {
				return err
			}
			b = b[n:]
			continue
		}
		st.next = rest // so that the credit counts for the right kind of output
		c.useCreditLocked(st, n)
		st.sent += int64(n)
		fin := endStream && n == rest
		if fin {
			c.localEndLocked(st)
		}
		c.flushing = true
		c.writePassLocked(b[:h2FrameHeaderLen+n], st.id, fin)
		if err := c.writePendingLocked(h2MaxInlineFlushes - 1); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func appendH2FrameHeader(dst []byte, length int, typ, flags byte, sid uint32) []byte {
	return append(dst,
		byte(length>>16), byte(length>>8), byte(length),
		typ, flags,
		byte(sid>>24), byte(sid>>16), byte(sid>>8), byte(sid))
}

func appendH2RST(dst []byte, sid uint32, code h2ErrCode) []byte {
	dst = appendH2FrameHeader(dst, 4, h2FrameRSTStream, 0, sid)
	return binary.BigEndian.AppendUint32(dst, uint32(code))
}

func appendH2WindowUpdate(dst []byte, sid uint32, inc uint32) []byte {
	dst = appendH2FrameHeader(dst, 4, h2FrameWindowUpdate, 0, sid)
	return binary.BigEndian.AppendUint32(dst, inc)
}

func appendH2GoAway(dst []byte, last uint32, code h2ErrCode) []byte {
	dst = appendH2FrameHeader(dst, 8, h2FrameGoAway, 0, 0)
	dst = binary.BigEndian.AppendUint32(dst, last)
	return binary.BigEndian.AppendUint32(dst, uint32(code))
}

func appendH2Setting(dst []byte, id uint16, val uint32) []byte {
	dst = binary.BigEndian.AppendUint16(dst, id)
	return binary.BigEndian.AppendUint32(dst, val)
}

func appendH2ServerPreface(dst []byte, connWindow, streamWindow int64) []byte {
	dst = appendH2FrameHeader(dst, 18, h2FrameSettings, 0, 0)
	dst = appendH2Setting(dst, h2SettingMaxConcurrentStreams, h2MaxConcurrentStreams)
	dst = appendH2Setting(dst, h2SettingInitialWindowSize, uint32(streamWindow))
	dst = appendH2Setting(dst, h2SettingMaxHeaderListSize, h2MaxHeaderListSize)
	return appendH2WindowUpdate(dst, 0, uint32(connWindow-h2DefaultWindow))
}

// h2Body is a request body fed by DATA frames. Guarded by st.c.mu.
type h2Body struct {
	st            *h2Stream
	cond          sync.Cond
	buf           h2BodyBuffer
	eof           bool
	resetErr      error
	handlerClosed bool
	trailer       map[string][]string
	needsContinue bool
	req           *http.Request
}

func (b *h2Body) Read(p []byte) (int, error) {
	c := b.st.c
	if b.needsContinue {
		b.needsContinue = false
		c.write100Continue(b.st)
	}
	c.mu.Lock()
	// Queue WINDOW_UPDATE without waiting: an upload must not stall because
	// the same client is slow to read its downloads.
	defer c.unlockQueued()
	for {
		if b.handlerClosed {
			return 0, http.ErrBodyReadAfterClose
		}
		if b.buf.size > 0 {
			n := b.buf.read(p)
			c.refundLocked(b.st, int64(n))
			return n, nil
		}
		if b.resetErr != nil {
			return 0, b.resetErr
		}
		if b.eof {
			if b.trailer != nil && b.req != nil && b.req.Trailer != nil {
				for k, vv := range b.trailer {
					if _, ok := b.req.Trailer[k]; ok {
						b.req.Trailer[k] = vv
					}
				}
				b.trailer = nil
			}
			return 0, io.EOF
		}
		if c.closed {
			return 0, errH2ConnClosed
		}
		b.cond.Wait()
	}
}

func (b *h2Body) Close() error {
	c := b.st.c
	c.mu.Lock()
	defer c.unlockQueued()
	b.closeLocked()
	return nil
}

// closeLocked ends reads and wakes a blocked one. net/http's Transport can
// still be reading the body in its write loop after the handler returned, for
// example when the origin answers before the upload is complete.
func (b *h2Body) closeLocked() {
	if b.handlerClosed {
		return
	}
	b.handlerClosed = true
	b.st.c.discardBodyLocked(b)
	b.cond.Broadcast()
}

// h2BodyBuffer holds the request data that the handler has not read yet. Its
// chunks come from pools, since an upload uses up new ones all the time. A chunk
// goes back once it has been read, so a quiet stream holds none.
type h2BodyBuffer struct {
	first, last *h2BodyChunk
	size        int
}

type h2BodyChunk struct {
	next *h2BodyChunk
	r, w int // buf[r:w] has not been read; never empty while in use
	buf  []byte
}

// The chunk sizes are those of net/http: 1, 2, 4, 8 and 16 KiB. Many streams
// with little data each must not hold much more memory than data.
const h2MinBodyChunk = 1 << 10

var h2BodyChunkPools [5]sync.Pool

// h2BodyChunkClass returns the pool of the smallest chunks that hold n bytes.
// No DATA frame is longer than the largest.
func h2BodyChunkClass(n int) int {
	class := 0
	for class < len(h2BodyChunkPools)-1 && h2MinBodyChunk<<class < n {
		class++
	}
	return class
}

func (b *h2BodyBuffer) write(p []byte) {
	b.size += len(p)
	for len(p) > 0 {
		if b.last == nil || b.last.w == len(b.last.buf) {
			class := h2BodyChunkClass(len(p))
			ch, _ := h2BodyChunkPools[class].Get().(*h2BodyChunk)
			if ch == nil {
				ch = &h2BodyChunk{buf: make([]byte, h2MinBodyChunk<<class)}
			}
			if b.last == nil {
				b.first = ch
			} else {
				b.last.next = ch
			}
			b.last = ch
		}
		n := copy(b.last.buf[b.last.w:], p)
		b.last.w += n
		p = p[n:]
	}
}

func (b *h2BodyBuffer) read(p []byte) (n int) {
	for n < len(p) && b.size > 0 {
		ch := b.first
		m := copy(p[n:], ch.buf[ch.r:ch.w])
		ch.r += m
		n += m
		b.size -= m
		if ch.r == ch.w {
			b.dropFirst()
		}
	}
	return n
}

// discard drops all data and returns how much it was.
func (b *h2BodyBuffer) discard() int {
	n := b.size
	for b.first != nil {
		b.dropFirst()
	}
	b.size = 0
	return n
}

func (b *h2BodyBuffer) dropFirst() {
	ch := b.first
	if b.first = ch.next; b.first == nil {
		b.last = nil
	}
	clear(ch.buf[:ch.w]) // of request data, before another connection gets it
	ch.next, ch.r, ch.w = nil, 0, 0
	h2BodyChunkPools[h2BodyChunkClass(len(ch.buf))].Put(ch)
}
