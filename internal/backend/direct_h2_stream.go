package backend

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	h2PseudoMethod = iota
	h2PseudoScheme
	h2PseudoAuthority
	h2PseudoPath
	h2PseudoProtocol
	h2PseudoCount
)

// h2Span locates bytes in a stream's arena.
type h2Span struct{ off, n int32 }

type h2Field struct{ name, value h2Span }

type h2KV struct{ key, val []byte }

// h2Stream is one client stream. The reader fills the request fields before
// dispatch; afterwards only the handler goroutine reads them. Fields marked
// as guarded are shared with the reader under c.mu.
type h2Stream struct {
	c  *directH2Conn
	id uint32

	arena      []byte
	fields     []h2Field
	pseudo     [h2PseudoCount]h2Span
	pseudoSet  uint8
	listSize   int
	clField    int // index of the first content-length field, or -1
	cookies    int
	endStream  bool
	truncated  bool
	malformed  bool
	sawRegular bool
	slow       bool // needs net/http handler semantics
	sawAE      bool
	hasAE      bool
	sawRange   bool
	addGzip    bool // the proxy, not the client, asks the origin for gzip
	numFields  int
	numTrailer int
	noPool     bool // referenced by an http.Request; leave it to the GC

	// Guarded by c.mu.
	sendDelta    int64 // send window less the connection's peerInitWindow
	recvAvail    int64
	recvUnsent   int64
	remoteClosed bool // client sent END_STREAM
	localClosed  bool // END_STREAM queued
	reset        bool
	body         *h2Body
	sentFinal    bool // final response headers queued
	sentAny      bool // response headers queued, final or informational
	headerBytes  int  // decoded request header and trailer fields
	declBodyLen  int64
	bodyBytes    int64
	blockedSince time.Time // when it ran out of flow-control credit, or zero
	cancel       func()

	canceled     atomic.Bool
	activeOrigin atomic.Pointer[directConn]

	// Fast-path scratch, owned by the handler goroutine.
	originReq  []byte
	block      []byte
	out        []byte
	canon      []byte
	kvs        []h2KV
	lname      []byte
	respFields []rawHeaderField
}

var h2StreamPool = sync.Pool{New: func() any {
	return &h2Stream{
		arena:      make([]byte, 0, 1024),
		fields:     make([]h2Field, 0, 32),
		kvs:        make([]h2KV, 0, 40),
		respFields: make([]rawHeaderField, 0, 32),
		clField:    -1,
	}
}}

func shrinkBuf(b []byte, limit int) []byte {
	if cap(b) > limit {
		return nil
	}
	clear(b[:cap(b)])
	return b[:0]
}

func (st *h2Stream) release() {
	if st.noPool {
		return
	}
	arena := shrinkBuf(st.arena, 16<<10)
	if arena == nil {
		arena = make([]byte, 0, 1024)
	}
	fields := st.fields[:0]
	if cap(fields) > 256 {
		fields = make([]h2Field, 0, 32)
	}
	kvs := st.kvs
	clear(kvs[:cap(kvs)])
	if cap(kvs) > 256 {
		kvs = make([]h2KV, 0, 40)
	}
	rf := st.respFields
	clear(rf[:cap(rf)])
	*st = h2Stream{
		arena:      arena,
		fields:     fields,
		kvs:        kvs[:0],
		respFields: rf[:0],
		clField:    -1,
		originReq:  shrinkBuf(st.originReq, 16<<10),
		block:      shrinkBuf(st.block, 16<<10),
		out:        shrinkBuf(st.out, responseBufferSize),
		canon:      shrinkBuf(st.canon, 16<<10),
		lname:      shrinkBuf(st.lname, 1024),
	}
	h2StreamPool.Put(st)
}

func (st *h2Stream) bytesOf(s h2Span) []byte {
	return st.arena[s.off : s.off+s.n]
}

func (st *h2Stream) pseudoBytes(i int) []byte {
	if st.pseudoSet&(1<<i) == 0 {
		return nil
	}
	return st.bytesOf(st.pseudo[i])
}

func (st *h2Stream) addSpan(b []byte) h2Span {
	off := len(st.arena)
	st.arena = append(st.arena, b...)
	return h2Span{int32(off), int32(len(b))}
}

// noteHEAD looks for the method in what is left out of a header that is too large.
// It can come after that, and the answer to HEAD must have no body.
func (st *h2Stream) noteHEAD(name, value []byte) {
	if string(name) == ":method" && string(value) == http.MethodHead && st.pseudoSet&(1<<h2PseudoMethod) == 0 {
		st.pseudoSet |= 1 << h2PseudoMethod
		st.pseudo[h2PseudoMethod] = st.addSpan(value)
	}
}

// hpackField receives decoded request fields from the connection's decoder.
func (st *h2Stream) hpackField(name, value []byte) error {
	if st.truncated {
		st.noteHEAD(name, value)
		return nil
	}
	st.listSize += len(name) + len(value) + hpackEntryOverhead
	// Like net/http, count names listed in Trailer separately.
	if string(name) == "trailer" {
		st.numTrailer += bytes.Count(value, []byte{','}) + 1
	} else {
		st.numFields++
	}
	if st.listSize > h2MaxHeaderListSize || st.numFields > h2MaxHeaderFields || st.numTrailer > h2MaxHeaderFields {
		st.truncated = true
		st.noteHEAD(name, value)
		return nil
	}
	if st.malformed {
		return nil
	}
	if len(name) == 0 || !validHeaderValueBytes(value) {
		st.malformed = true
		return nil
	}
	if name[0] == ':' {
		idx := -1
		switch string(name) {
		case ":method":
			idx = h2PseudoMethod
		case ":scheme":
			idx = h2PseudoScheme
		case ":authority":
			idx = h2PseudoAuthority
		case ":path":
			idx = h2PseudoPath
		case ":protocol":
			idx = h2PseudoProtocol
		}
		if st.sawRegular || idx < 0 || st.pseudoSet&(1<<idx) != 0 {
			st.malformed = true
			return nil
		}
		st.pseudoSet |= 1 << idx
		st.pseudo[idx] = st.addSpan(value)
		return nil
	}
	st.sawRegular = true
	for _, ch := range name {
		if !validTokenByte[ch] || (ch >= 'A' && ch <= 'Z') {
			st.malformed = true
			return nil
		}
	}
	if found, exact := forwardingHeader(name); found {
		if !exact || !st.c.trusted {
			return nil // The proxy adds its own.
		}
		st.slow = true
	}
	switch string(name) {
	case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade",
		"te", "host", "expect", "trailer",
		"proxy-authenticate", "proxy-authorization":
		st.slow = true
	case "content-length":
		st.slow = true
		if st.clField < 0 {
			st.clField = len(st.fields)
		}
	case "cookie":
		st.cookies++
	case "range":
		st.sawRange = true
	case "accept-encoding":
		if !st.sawAE {
			st.sawAE = true
			st.hasAE = len(value) > 0
		}
	}
	st.fields = append(st.fields, h2Field{st.addSpan(name), st.addSpan(value)})
	return nil
}

// declaredBodyLen mirrors net/http: a request with a body and a parseable
// Content-Length must carry exactly that many bytes.
func (st *h2Stream) declaredBodyLen() int64 {
	if st.clField < 0 {
		return -1
	}
	v := st.bytesOf(st.fields[st.clField].value)
	n, err := strconv.ParseUint(string(v), 10, 63)
	if err != nil {
		return 0
	}
	return int64(n)
}

// sendWindow is how much the stream may send. Called with c.mu held.
func (st *h2Stream) sendWindow() int64 {
	return st.c.peerInitWindow + st.sendDelta
}

func (st *h2Stream) isReset() bool {
	c := st.c
	c.mu.Lock()
	defer c.mu.Unlock()
	return st.reset
}

// cancelWork aborts whatever the handler is waiting on. Called with c.mu held.
func (st *h2Stream) cancelWork() {
	st.canceled.Store(true)
	if st.cancel != nil {
		st.cancel() // first, to explain why reads from the origin fail
	}
	if oc := st.activeOrigin.Swap(nil); oc != nil {
		_ = oc.Close()
	}
}

// attachOrigin makes oc cancelable by a client reset. If the stream was
// already reset, the untouched connection goes back to the pool: under a
// rapid-reset flood, closing freshly dialed sockets would churn ports.
func (st *h2Stream) attachOrigin(oc *directConn, dt *directTransport) bool {
	st.activeOrigin.Store(oc)
	if st.canceled.Load() {
		if st.activeOrigin.Swap(nil) != nil {
			dt.put(oc)
		}
		return false
	}
	return true
}

func (st *h2Stream) discardOrigin(oc *directConn) {
	st.activeOrigin.CompareAndSwap(oc, nil)
	_ = oc.Close()
}

func (st *h2Stream) releaseOrigin(oc *directConn, dt *directTransport) {
	if !st.activeOrigin.CompareAndSwap(oc, nil) || st.canceled.Load() || oc.br.Buffered() != 0 {
		_ = oc.Close()
		return
	}
	dt.put(oc)
}

// fastEligible reports whether the stream is a simple bodyless GET or HEAD
// that can be forwarded byte for byte without net/http.
func (st *h2Stream) fastEligible() bool {
	const required = 1<<h2PseudoMethod | 1<<h2PseudoScheme | 1<<h2PseudoAuthority | 1<<h2PseudoPath
	if st.slow || st.truncated || !st.endStream || st.listSize > h2MaxFastHeaderList ||
		st.pseudoSet != required {
		return false
	}
	method := st.pseudoBytes(h2PseudoMethod)
	isGET := string(method) == http.MethodGet
	if !isGET && string(method) != http.MethodHead {
		return false
	}
	if string(st.pseudoBytes(h2PseudoScheme)) != "https" ||
		!validFastHostBytes(st.pseudoBytes(h2PseudoAuthority)) ||
		!st.c.b.servesHost(st.pseudoBytes(h2PseudoAuthority)) ||
		!validFastRequestURI(st.pseudoBytes(h2PseudoPath)) {
		return false
	}
	dt := st.c.b.direct
	if dt == nil {
		return false
	}
	if isGET && !st.hasAE && !dt.base.DisableCompression {
		if st.sawAE {
			return false // empty value: leave the odd case to http.Transport
		}
		// Like http.Transport, ask for gzip on the client's behalf and
		// decompress the reply, except for range requests.
		st.addGzip = !st.sawRange
	}
	return true
}

var (
	h2KeyXForwardedFor   = []byte("X-Forwarded-For")
	h2KeyXForwardedHost  = []byte("X-Forwarded-Host")
	h2KeyXForwardedProto = []byte("X-Forwarded-Proto")
	h2KeyXOriginalIP     = []byte("X-Original-Remote-Ip")
	h2KeyXRealIP         = []byte("X-Real-Ip")
	h2KeyCookie          = []byte("Cookie")
	h2ValHTTPS           = []byte("https")
)

// appendCanonicalKey appends the canonical MIME form of a lowercase token.
func appendCanonicalKey(dst, lower []byte) []byte {
	upper := true
	for _, ch := range lower {
		if upper && ch >= 'a' && ch <= 'z' {
			ch -= 'a' - 'A'
		}
		dst = append(dst, ch)
		upper = ch == '-'
	}
	return dst
}

// stageOriginRequest writes the HTTP/1.1 origin request into st.originReq in
// the same form net/http's HTTP/2 path produces through
// writeBodylessOriginRequest: request line, Host, User-Agent, then the
// remaining fields sorted by canonical key with the forwarding headers.
func (st *h2Stream) stageOriginRequest(ip []byte) []byte {
	// First pass: canonical keys and the joined cookie value go into canon,
	// which is not appended to afterwards, so later slices stay valid.
	canon := st.canon[:0]
	var agent []byte
	sawAgent := false
	cookieKey := -1
	var cookieVal h2Span
	for i := range st.fields {
		f := &st.fields[i]
		name := st.bytesOf(f.name)
		switch string(name) {
		case "user-agent":
			if !sawAgent {
				sawAgent = true
				agent = st.bytesOf(f.value)
			}
			continue
		case "cookie":
			if st.cookies > 1 {
				if cookieKey < 0 {
					cookieKey = i
					start := len(canon)
					canon = append(canon, st.bytesOf(f.value)...)
					cookieVal = h2Span{int32(start), 0}
				} else {
					canon = append(canon, ';', ' ')
					canon = append(canon, st.bytesOf(f.value)...)
				}
				cookieVal.n = int32(len(canon)) - cookieVal.off
			}
		}
	}
	keyStart := len(canon)
	for i := range st.fields {
		f := &st.fields[i]
		name := st.bytesOf(f.name)
		switch string(name) {
		case "user-agent":
			continue
		case "cookie":
			if st.cookies > 1 {
				continue
			}
		}
		canon = appendCanonicalKey(canon, name)
	}
	st.canon = canon

	kvs := st.kvs[:0]
	pos := keyStart
	for i := range st.fields {
		f := &st.fields[i]
		name := st.bytesOf(f.name)
		switch string(name) {
		case "user-agent":
			continue
		case "cookie":
			if st.cookies > 1 {
				continue
			}
		}
		k := canon[pos : pos+int(f.name.n)]
		pos += int(f.name.n)
		kvs = append(kvs, h2KV{key: k, val: st.bytesOf(f.value)})
	}
	if cookieKey >= 0 {
		kvs = append(kvs, h2KV{key: h2KeyCookie, val: canon[cookieVal.off : cookieVal.off+cookieVal.n]})
	}
	kvs = append(kvs,
		h2KV{key: h2KeyXForwardedFor, val: ip},
		h2KV{key: h2KeyXForwardedHost, val: st.pseudoBytes(h2PseudoAuthority)},
		h2KV{key: h2KeyXForwardedProto, val: h2ValHTTPS},
		h2KV{key: h2KeyXOriginalIP, val: ip},
		h2KV{key: h2KeyXRealIP, val: ip},
	)
	// Stable insertion sort keeps repeated keys in arrival order, like
	// http.Header values.
	for i := 1; i < len(kvs); i++ {
		cur := kvs[i]
		j := i - 1
		for j >= 0 && bytes.Compare(cur.key, kvs[j].key) < 0 {
			kvs[j+1] = kvs[j]
			j--
		}
		kvs[j+1] = cur
	}
	st.kvs = kvs

	out := st.originReq[:0]
	out = append(out, st.pseudoBytes(h2PseudoMethod)...)
	out = append(out, ' ')
	out = append(out, st.pseudoBytes(h2PseudoPath)...)
	out = append(out, " HTTP/1.1\r\nHost: "...)
	out = append(out, st.pseudoBytes(h2PseudoAuthority)...)
	if len(agent) > 0 {
		out = append(out, "\r\nUser-Agent: "...)
		out = append(out, trimOWSBytes(agent)...)
	}
	out = append(out, '\r', '\n')
	for _, kv := range kvs {
		out = append(out, kv.key...)
		out = append(out, ':', ' ')
		out = append(out, trimOWSBytes(kv.val)...)
		out = append(out, '\r', '\n')
	}
	if st.addGzip {
		out = append(out, implicitGzipLine...)
	}
	out = append(out, '\r', '\n')
	st.originReq = out
	return out
}

func bodyAllowedForStatus(code int) bool {
	switch {
	case code >= 100 && code <= 199:
		return false
	case code == http.StatusNoContent, code == http.StatusNotModified:
		return false
	}
	return true
}

// dialOrigin opens an origin connection for st. A client reset cancels the
// dial, which could otherwise hold one of the connection's handler slots until
// the dialer's own timeout.
func (c *directH2Conn) dialOrigin(st *h2Stream, dt *directTransport) (*directConn, error) {
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	c.mu.Lock()
	st.cancel = cancel
	if st.reset {
		cancel()
	}
	c.mu.Unlock()
	oc, err := dt.dialDirect(ctx, dt.originAddr)
	c.mu.Lock()
	st.cancel = nil
	c.mu.Unlock()
	return oc, err
}

// serveFast forwards a simple GET or HEAD over the direct origin pool and
// writes the response as HTTP/2 frames without building net/http objects.
func (c *directH2Conn) serveFast(st *h2Stream) {
	dt := c.b.direct
	isHEAD := string(st.pseudoBytes(h2PseudoMethod)) == http.MethodHead
	req := st.stageOriginRequest(c.remoteIP)
	limit := dt.base.MaxResponseHeaderBytes
	if limit <= 0 {
		limit = 10 << 20
	}

	var oc *directConn
	var lastErr error
	for attempt := range 2 {
		if st.canceled.Load() {
			return
		}
		reused := false
		if attempt == 0 {
			oc = dt.takeLive()
			reused = oc != nil
		} else {
			oc = nil
		}
		if oc == nil {
			var err error
			oc, err = c.dialOrigin(st, dt)
			if err != nil {
				lastErr = err
				break
			}
		}
		if !st.attachOrigin(oc, dt) {
			return
		}
		oc.in.N = limit
		_, err := oc.Conn.Write(req)
		if err == nil {
			err = oc.awaitResponse()
		}
		if err == nil {
			lastErr = nil
			break
		}
		st.discardOrigin(oc)
		oc = nil
		lastErr = err
		if st.canceled.Load() {
			return
		}
		if reused && attempt == 0 && canRetry(err) {
			continue
		}
		break
	}
	if lastErr != nil {
		// When the connection ends, so does the dial, maybe before the stream
		// is marked as canceled.
		if !st.canceled.Load() && c.ctx.Err() == nil {
			c.writeOriginError(st, lastErr, isHEAD)
		}
		return
	}

	buffered, _ := oc.br.Peek(oc.br.Buffered())
	parsed, fields, ok := parseOriginResponseHeader(buffered, isHEAD, st.respFields[:0])
	if !ok || int64(parsed.headerEnd+4) > limit || (st.addGzip && parsed.gzip) {
		c.serveReceived(st, oc, limit)
		return
	}

	blk := appendHpackStatus(st.block[:0], parsed.statusCode)
	if len(c.altSvc) > 0 {
		blk = appendHpackField(blk, h2NameAltSvc, c.altSvc)
	}
	hasCT, hasCE := false, false
	lname := st.lname
	for _, f := range fields {
		lname = appendLowerASCII(lname[:0], f.name)
		switch string(lname) {
		case "content-type":
			hasCT = true
		case "content-encoding":
			hasCE = len(f.val) > 0
		}
		blk = appendHpackField(blk, lname, f.val)
	}
	st.lname = lname
	st.respFields = fields[:0]
	if !parsed.hasDate {
		d := cachedDateHeader()
		blk = appendHpackField(blk, h2NameDate, d[6:len(d)-2])
	}

	_, _ = oc.br.Discard(parsed.headerEnd + 4)
	oc.headerDone()
	rem := parsed.bodyLen

	if !hasCT && !hasCE && rem > 0 && bodyAllowedForStatus(parsed.statusCode) {
		// net/http sniffs a Content-Type from the first body bytes.
		sniff, err := oc.br.Peek(int(min(rem, 512)))
		if err != nil {
			st.discardOrigin(oc)
			st.block = blk
			st.logCutResponse(err)
			c.resetStream(st, h2ErrInternal)
			return
		}
		blk = appendHpackFieldS(blk, "content-type", http.DetectContentType(sniff))
	}
	st.block = blk

	if rem == 0 {
		st.releaseOrigin(oc, dt)
		c.mu.Lock()
		if c.appendHeadersLocked(st, blk, true) == nil {
			_ = c.flushSmallLocked()
		}
		c.mu.Unlock()
		return
	}

	// Small body already buffered: one HEADERS and one DATA frame in a
	// single write when flow control allows.
	if rem <= int64(oc.br.Buffered()) && rem <= h2DataChunk {
		body, _ := oc.br.Peek(int(rem))
		c.mu.Lock()
		if !st.reset && st.sendWindow() >= rem && c.connSendWindow >= rem && rem <= int64(c.peerMaxFrame) {
			if c.appendHeadersLocked(st, blk, false) == nil {
				c.useCreditLocked(st, rem)
				c.wbuf = appendH2FrameHeader(c.wbuf, int(rem), h2FrameData, h2FlagEndStream, st.id)
				c.wbuf = append(c.wbuf, body...)
				c.localEndLocked(st)
				_, _ = oc.br.Discard(int(rem))
				st.releaseOrigin(oc, dt)
				_ = c.flushSmallLocked()
				c.mu.Unlock()
				return
			}
			c.mu.Unlock()
			st.discardOrigin(oc)
			return
		}
		c.mu.Unlock()
	}

	c.mu.Lock()
	err := c.appendHeadersLocked(st, blk, false)
	c.mu.Unlock()
	if err != nil {
		st.discardOrigin(oc)
		return
	}
	if large := c.takeLargeBuffer(rem); large != nil {
		c.putLargeBuffer(large, c.streamBody(st, oc, dt, large[:], rem))
		return
	}
	if cap(st.out) < h2FrameHeaderLen+h2DataChunk {
		st.out = make([]byte, h2FrameHeaderLen+h2DataChunk)
	}
	c.streamBody(st, oc, dt, st.out[:h2FrameHeaderLen+h2DataChunk], rem)
}

// h2LargeBuffer holds the payload of h2LargeFrames DATA frames, after room for
// the first frame's header.
type h2LargeBuffer [h2FrameHeaderLen + h2LargeFrames*h2DataChunk]byte

var h2LargeBufferPool = sync.Pool{New: func() any { return new(h2LargeBuffer) }}

// takeLargeBuffer returns a large buffer for a body of size bytes, or nil if
// one frame holds the body or the connection already uses its share.
func (c *directH2Conn) takeLargeBuffer(size int64) *h2LargeBuffer {
	if size <= h2DataChunk {
		return nil
	}
	c.mu.Lock()
	ok := c.largeBuffers < h2MaxLargeBuffers
	if ok {
		c.largeBuffers++
	}
	c.mu.Unlock()
	if !ok {
		return nil
	}
	return h2LargeBufferPool.Get().(*h2LargeBuffer)
}

// putLargeBuffer returns b, of which the first used bytes were written.
func (c *directH2Conn) putLargeBuffer(b *h2LargeBuffer, used int) {
	clear(b[:used])
	h2LargeBufferPool.Put(b)
	c.mu.Lock()
	c.largeBuffers--
	c.mu.Unlock()
}

// streamBody forwards the rem body bytes that follow the response header on
// oc, then releases oc. buf has room for a frame header and then the data. It
// returns how many bytes at the start of buf it used.
func (c *directH2Conn) streamBody(st *h2Stream, oc *directConn, dt *directTransport, buf []byte, rem int64) (used int) {
	for rem > 0 {
		data := buf[h2FrameHeaderLen:]
		data = data[:min(rem, int64(len(data)))]
		n := 0
		var rerr error
		if oc.br.Buffered() > 0 {
			// Add what else has arrived, but do not hold back data to wait
			// for more.
			n, _ = oc.br.Read(data)
			n += readAvailable(oc.Conn, data[n:])
		} else {
			n, rerr = oc.Conn.Read(data)
		}
		if n > 0 {
			used = max(used, h2FrameHeaderLen+n)
			rem -= int64(n)
			c.mu.Lock()
			werr := c.sendBodyLocked(st, buf[:h2FrameHeaderLen+n], rem == 0)
			c.mu.Unlock()
			if werr != nil {
				st.discardOrigin(oc)
				return used
			}
		}
		if rerr != nil {
			st.discardOrigin(oc)
			if rem > 0 && !st.canceled.Load() {
				// Truncated or failed origin body: abort like ReverseProxy.
				st.logCutResponse(rerr)
				c.resetStream(st, h2ErrInternal)
			}
			return used
		}
	}
	st.releaseOrigin(oc, dt)
	return used
}

var (
	h2NameDate          = []byte("date")
	h2NameAltSvc        = []byte("alt-svc")
	h2NameContentLength = []byte("content-length")
)

func (c *directH2Conn) resetStream(st *h2Stream, code h2ErrCode) {
	c.mu.Lock()
	defer c.unlockFlush()
	if !st.reset {
		c.resetStreamLocked(st, code, true)
	}
}

// logCutResponse reports a body that the origin did not finish.
func (st *h2Stream) logCutResponse(err error) {
	if st.canceled.Load() {
		return // The client has gone, or the server is stopping.
	}
	st.c.b.logCutResponse(err, string(st.pseudoBytes(h2PseudoAuthority)), string(st.pseudoBytes(h2PseudoPath)))
}

// writeOriginError mirrors writeProxyError (http.Error with 502 or 504) as
// net/http's HTTP/2 server would send it, including Content-Length on HEAD.
func (c *directH2Conn) writeOriginError(st *h2Stream, err error, isHEAD bool) {
	c.b.logRequestFailure(err, string(st.pseudoBytes(h2PseudoAuthority)), string(st.pseudoBytes(h2PseudoPath)))
	status := proxyErrorStatus(nil, err)
	msg := http.StatusText(status)
	blk := appendHpackStatus(st.block[:0], status)
	if len(c.altSvc) > 0 {
		blk = appendHpackField(blk, h2NameAltSvc, c.altSvc)
	}
	blk = appendHpackFieldS(blk, "content-type", "text/plain; charset=utf-8")
	blk = appendHpackFieldS(blk, "x-content-type-options", "nosniff")
	var clen [20]byte
	blk = appendHpackField(blk, h2NameContentLength, strconv.AppendInt(clen[:0], int64(len(msg)+1), 10))
	d := cachedDateHeader()
	blk = appendHpackField(blk, h2NameDate, d[6:len(d)-2])
	st.block = blk

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.appendHeadersLocked(st, blk, isHEAD) != nil {
		return
	}
	if isHEAD {
		_ = c.flushLocked()
		return
	}
	body := append(st.out[:0], msg...)
	body = append(body, '\n')
	st.out = body
	_ = c.writeDataLocked(st, body, true)
}
