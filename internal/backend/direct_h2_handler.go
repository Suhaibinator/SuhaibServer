package backend

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"
	"golang.org/x/net/http/httpguts"
)

// Handler path for streams the direct HTTP/2 loop does not forward itself.
// It reproduces the request and ResponseWriter semantics of the HTTP/2
// server bundled with net/http (Go 1.27, net/http/internal/http2) closely
// enough that the backend's normal handler, ReverseProxy included, behaves
// the same as before.

// h2TrailerSink collects request trailers.
type h2TrailerSink struct {
	header    http.Header
	size      int
	count     int
	malformed bool
}

func (s *h2TrailerSink) hpackField(name, value []byte) error {
	s.size += len(name) + len(value) + hpackEntryOverhead
	s.count++
	if s.malformed || s.size > h2MaxHeaderListSize || s.count > h2MaxHeaderFields {
		s.malformed = true
		return nil
	}
	if len(name) == 0 || name[0] == ':' || !validHeaderValueBytes(value) {
		s.malformed = true
		return nil
	}
	for _, ch := range name {
		if !validTokenByte[ch] || (ch >= 'A' && ch <= 'Z') {
			s.malformed = true
			return nil
		}
	}
	key := textproto.CanonicalMIMEHeaderKey(string(name))
	if !httpguts.ValidTrailerHeader(key) {
		s.malformed = true
		return nil
	}
	if s.header == nil {
		s.header = make(http.Header)
	}
	s.header[key] = append(s.header[key], string(value))
	return nil
}

// buildRequest converts the stream's header list into an *http.Request the
// way net/http's HTTP/2 server does. It returns nil for a malformed request,
// which is answered with RST_STREAM(PROTOCOL_ERROR).
func (c *directH2Conn) buildRequest(st *h2Stream, ctx context.Context) *http.Request {
	method := string(st.pseudoBytes(h2PseudoMethod))
	scheme := string(st.pseudoBytes(h2PseudoScheme))
	authority := string(st.pseudoBytes(h2PseudoAuthority))
	path := string(st.pseudoBytes(h2PseudoPath))
	if st.pseudoSet&(1<<h2PseudoProtocol) != 0 {
		// Extended CONNECT (RFC 8441) is not advertised.
		return nil
	}
	isConnect := method == http.MethodConnect
	if isConnect {
		if path != "" || scheme != "" || authority == "" {
			return nil
		}
	} else if method == "" || path == "" || (scheme != "https" && scheme != "http") {
		return nil
	}

	header := make(http.Header, len(st.fields))
	for i := range st.fields {
		f := &st.fields[i]
		key := textproto.CanonicalMIMEHeaderKey(string(st.bytesOf(f.name)))
		header[key] = append(header[key], string(st.bytesOf(f.value)))
	}
	if authority == "" {
		authority = header.Get("Host")
	}

	needsContinue := httpguts.HeaderValuesContainsToken(header["Expect"], "100-continue")
	if needsContinue {
		delete(header, "Expect")
	}
	if cookies := header["Cookie"]; len(cookies) > 1 {
		header["Cookie"] = []string{strings.Join(cookies, "; ")}
	}
	var trailer http.Header
	for _, v := range header["Trailer"] {
		for key := range strings.SplitSeq(v, ",") {
			key = textproto.CanonicalMIMEHeaderKey(textproto.TrimString(key))
			switch key {
			case "Transfer-Encoding", "Trailer", "Content-Length":
			default:
				if trailer == nil {
					trailer = make(http.Header)
				}
				trailer[key] = nil
			}
		}
	}
	delete(header, "Trailer")
	if strings.IndexByte(authority, '@') >= 0 && (scheme == "http" || scheme == "https") {
		return nil
	}

	var u *url.URL
	var requestURI string
	if isConnect {
		u = &url.URL{Host: authority}
		requestURI = authority
	} else {
		if path[0] != '/' && path != "*" {
			return nil
		}
		var err error
		if u, err = url.ParseRequestURI(path); err != nil {
			return nil
		}
		requestURI = path
	}

	req := &http.Request{
		Method:     method,
		URL:        u,
		RemoteAddr: c.remoteAddr,
		Header:     header,
		RequestURI: requestURI,
		Proto:      "HTTP/2.0",
		ProtoMajor: 2,
		ProtoMinor: 0,
		TLS:        &c.state,
		Host:       authority,
		Body:       http.NoBody,
		Trailer:    trailer,
	}
	bodyOpen := st.body != nil
	if clens, ok := header["Content-Length"]; ok {
		if cl, err := strconv.ParseUint(clens[0], 10, 63); err == nil {
			req.ContentLength = int64(cl)
		} else {
			req.ContentLength = 0
		}
		if !bodyOpen && req.ContentLength != 0 {
			return nil
		}
		if len(clens) > 1 {
			for _, dup := range clens[1:] {
				if clens[0] != dup {
					return nil
				}
			}
			header["Content-Length"] = clens[:1]
		}
	}
	if bodyOpen {
		if _, ok := header["Content-Length"]; !ok {
			req.ContentLength = -1
		}
		req.Body = st.body
		st.body.req = req
		st.body.needsContinue = needsContinue
	}
	return req.WithContext(ctx)
}

// streamContext gives the stream a cancelable request context that a client
// RST_STREAM or connection teardown cancels.
func (c *directH2Conn) streamContext(st *h2Stream) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(c.baseCtx)
	c.mu.Lock()
	st.cancel = cancel
	reset := st.reset
	c.mu.Unlock()
	if reset {
		cancel()
	}
	return ctx, cancel
}

func (c *directH2Conn) serveSlow(st *h2Stream) {
	st.noPool = true
	if st.truncated {
		// There may be no request to build: :path can be what is missing.
		isHEAD := string(st.pseudoBytes(h2PseudoMethod)) == http.MethodHead
		c.runHandler(st, &h2ResponseWriter{c: c, st: st, isHEAD: isHEAD}, nil, handleH2HeaderListTooLong)
		return
	}
	ctx, cancel := c.streamContext(st)
	defer cancel()
	req := c.buildRequest(st, ctx)
	if req == nil {
		c.resetStream(st, h2ErrProtocol)
		return
	}
	handler := c.handler.ServeHTTP
	if err := checkValidH2RequestHeaders(req.Header); err != nil {
		handler = func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
	} else if req.Method == http.MethodOptions && req.RequestURI == "*" {
		handler = handleServerOptions
	}
	rw := &h2ResponseWriter{c: c, st: st, req: req, isHEAD: req.Method == http.MethodHead}
	c.runHandler(st, rw, req, handler)
}

func (c *directH2Conn) runHandler(st *h2Stream, rw *h2ResponseWriter, req *http.Request, handler func(http.ResponseWriter, *http.Request)) {
	didPanic := true
	defer func() {
		if !didPanic {
			rw.handlerDone()
			return
		}
		e := recover()
		c.resetStream(st, h2ErrInternal)
		if e != nil && e != http.ErrAbortHandler {
			zap.L().Error("HTTP server panic", zap.String("remoteAddr", c.remoteAddr), zap.String("panic", fmt.Sprint(e)), zap.Stack("stack"))
		}
	}()
	handler(rw, req)
	didPanic = false
}

// serveReceived finishes a fast-path stream whose origin response needs
// net/http semantics (1xx, chunked, trailers, SSE, hop-by-hop headers, ...).
// The request was already sent, so the response in hand is handed to
// ReverseProxy, exactly as serveBodyless does, and never replayed.
func (c *directH2Conn) serveReceived(st *h2Stream, oc *directConn, limit int64) {
	st.noPool = true
	ctx, cancel := c.streamContext(st)
	defer cancel()
	req := c.buildRequest(st, ctx)
	if req == nil {
		st.discardOrigin(oc)
		c.resetStream(st, h2ErrInternal)
		return
	}
	rw := &h2ResponseWriter{c: c, st: st, req: req, isHEAD: req.Method == http.MethodHead}
	if len(c.altSvc) > 0 {
		rw.Header()["Alt-Svc"] = []string{string(c.altSvc)}
	}
	notify := func(code int, h textproto.MIMEHeader) error {
		hdr := rw.Header()
		for name, values := range h {
			for _, v := range values {
				hdr.Add(name, v)
			}
		}
		rw.WriteHeader(code)
		clear(hdr)
		return nil
	}
	resp, err := oc.readStandardResponse(req, limit, notify)
	if err != nil {
		st.discardOrigin(oc)
		if st.canceled.Load() {
			return
		}
		c.runHandler(st, rw, req, func(w http.ResponseWriter, r *http.Request) {
			c.b.writeProxyError(w, r, err)
		})
		return
	}
	resp.Body = &directBody{
		ReadCloser: resp.Body,
		ctx:        ctx,
		c:          oc,
		stop:       func() bool { return st.activeOrigin.CompareAndSwap(oc, nil) },
		keep:       !resp.Close,
	}
	if st.addGzip {
		decodeImplicitGzip(resp)
	}
	proxy := *c.b.ReverseProxy
	proxy.Director = func(*http.Request) {}
	proxy.Transport = receivedResponse{resp}
	c.runHandler(st, rw, req, func(w http.ResponseWriter, r *http.Request) {
		proxy.ServeHTTP(newOriginWriter(w, r), r)
	})
}

func handleH2HeaderListTooLong(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusRequestHeaderFieldsTooLarge)
	_, _ = io.WriteString(w, "<h1>HTTP Error 431</h1><p>Request Header Field(s) Too Large</p>")
}

// handleServerOptions answers "OPTIONS *", which asks about the server itself.
// net/http's server answers it the same way without calling its handler.
func handleServerOptions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Length", "0")
	if r.ContentLength != 0 {
		_, _ = io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 4<<10))
	}
}

var h2ConnHeaders = []string{"Connection", "Keep-Alive", "Proxy-Connection", "Transfer-Encoding", "Upgrade"}

func checkValidH2RequestHeaders(h http.Header) error {
	for _, k := range h2ConnHeaders {
		if _, ok := h[k]; ok {
			return fmt.Errorf("request header %q is not valid in HTTP/2", k)
		}
	}
	te := h["Te"]
	if len(te) > 0 && (len(te) > 1 || (te[0] != "trailers" && te[0] != "")) {
		return errors.New(`request header "TE" may only be "trailers" in HTTP/2`)
	}
	return nil
}

func (c *directH2Conn) write100Continue(st *h2Stream) {
	blk := appendHpackStatus(nil, http.StatusContinue)
	c.mu.Lock()
	// Like net/http: once the final response has begun, it is too late.
	if !st.sentFinal && c.appendHeadersLocked(st, blk, false) == nil {
		c.queuedControl++ // Nothing waits until the client has read it.
	}
	c.unlockQueued()
}

// writeHeaderBlock encodes a response or trailer header block the way
// x/net/http2 does: :status, then fields sorted by key, then the computed
// content-length and date. It sends the block and then body.
func (c *directH2Conn) writeHeaderBlock(st *h2Stream, status int, h http.Header, keys []string, body []byte, endStream bool, clen, date string) error {
	var blk []byte
	if status != 0 {
		blk = appendHpackStatus(blk, status)
	}
	if keys == nil {
		keys = slices.Sorted(maps.Keys(h))
	}
	for _, k := range keys {
		vv := h[k]
		lk, ok := lowerASCIIHeader(k)
		if !ok || !validHeaderNameString(lk) || strings.ToLower(lk) != lk {
			continue
		}
		isTE := lk == "transfer-encoding"
		for _, v := range vv {
			if !httpguts.ValidHeaderFieldValue(v) || (isTE && v != "trailers") {
				continue
			}
			blk = appendHpackFieldS(blk, lk, v)
		}
	}
	if clen != "" {
		blk = appendHpackFieldS(blk, "content-length", clen)
	}
	if date != "" {
		blk = appendHpackFieldS(blk, "date", date)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st.sentFinal = st.sentFinal || status >= http.StatusOK
	return c.sendResponseLocked(st, blk, body, endStream)
}

func lowerASCIIHeader(s string) (string, bool) {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return "", false
		}
	}
	return strings.ToLower(s), true
}

const h2HandlerChunkSize = 4 << 10

// h2ResponseWriter is the http.ResponseWriter for handler-path streams. Its
// buffering, Content-Length, Date and trailer rules follow x/net/http2's
// responseWriterState. It does not guess a Content-Type.
type h2ResponseWriter struct {
	c      *directH2Conn
	st     *h2Stream
	req    *http.Request
	isHEAD bool

	handlerHeader  http.Header
	snapHeader     http.Header
	status         int
	wroteHeader    bool
	sentHeader     bool
	done           bool
	sentContentLen int64
	wroteBytes     int64
	buf            []byte
	trailers       []string
}

func (w *h2ResponseWriter) Header() http.Header {
	if w.handlerHeader == nil {
		w.handlerHeader = make(http.Header)
	}
	return w.handlerHeader
}

func (w *h2ResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	if code < 100 || code > 999 {
		panic(fmt.Sprintf("invalid WriteHeader code %v", code))
	}
	if code >= 100 && code <= 199 {
		h := w.handlerHeader
		_, cl := h["Content-Length"]
		_, te := h["Transfer-Encoding"]
		if cl || te {
			h = h.Clone()
			h.Del("Content-Length")
			h.Del("Transfer-Encoding")
		}
		_ = w.c.writeHeaderBlock(w.st, code, h, nil, nil, w.done && len(w.trailers) == 0, "", "")
		return
	}
	w.wroteHeader = true
	w.status = code
	if len(w.handlerHeader) > 0 {
		w.snapHeader = w.handlerHeader.Clone()
	}
}

func (w *h2ResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if !bodyAllowedForStatus(w.status) {
		return 0, http.ErrBodyNotAllowed
	}
	w.wroteBytes += int64(len(p))
	if w.sentContentLen != 0 && w.wroteBytes > w.sentContentLen {
		return 0, errors.New("http2: handler wrote more than declared Content-Length")
	}
	// bufio.Writer semantics over a 4 KiB chunk buffer.
	written := 0
	for len(p) > h2HandlerChunkSize-len(w.buf) {
		var n int
		var err error
		if len(w.buf) == 0 {
			n, err = w.writeChunk(p)
		} else {
			n = copy(w.buf[len(w.buf):h2HandlerChunkSize], p)
			w.buf = w.buf[:len(w.buf)+n]
			err = w.flushBuf()
		}
		written += n
		p = p[n:]
		if err != nil {
			return written, err
		}
	}
	if w.buf == nil {
		w.buf = make([]byte, 0, h2HandlerChunkSize)
	}
	w.buf = append(w.buf, p...)
	return written + len(p), nil
}

func (w *h2ResponseWriter) WriteString(s string) (int, error) {
	return w.Write([]byte(s))
}

func (w *h2ResponseWriter) flushBuf() error {
	_, err := w.writeChunk(w.buf)
	w.buf = w.buf[:0]
	return err
}

func (w *h2ResponseWriter) Flush() { _ = w.FlushError() }

func (w *h2ResponseWriter) FlushError() error {
	if len(w.buf) > 0 {
		return w.flushBuf()
	}
	_, err := w.writeChunk(nil)
	return err
}

func (w *h2ResponseWriter) EnableFullDuplex() error { return nil }

func (w *h2ResponseWriter) handlerDone() {
	w.done = true
	_ = w.FlushError()
}

func (w *h2ResponseWriter) declareTrailer(k string) {
	k = http.CanonicalHeaderKey(k)
	if !httpguts.ValidTrailerHeader(k) {
		return
	}
	w.trailers = append(w.trailers, k)
}

func (w *h2ResponseWriter) promoteUndeclaredTrailers() {
	for k, vv := range w.handlerHeader {
		if !strings.HasPrefix(k, http.TrailerPrefix) {
			continue
		}
		trailerKey := strings.TrimPrefix(k, http.TrailerPrefix)
		w.declareTrailer(trailerKey)
		w.handlerHeader[http.CanonicalHeaderKey(trailerKey)] = vv
	}
}

func (w *h2ResponseWriter) hasNonemptyTrailers() bool {
	for _, t := range w.trailers {
		if _, ok := w.handlerHeader[t]; ok {
			return true
		}
	}
	return false
}

func (w *h2ResponseWriter) writeChunk(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.done {
		w.promoteUndeclaredTrailers()
	}
	sent := false // p, with the headers
	if !w.sentHeader {
		w.sentHeader = true
		var clen string
		if clen = w.snapHeader.Get("Content-Length"); clen != "" {
			w.snapHeader.Del("Content-Length")
			if cl, err := strconv.ParseUint(clen, 10, 63); err == nil {
				w.sentContentLen = int64(cl)
			} else {
				clen = ""
			}
		}
		_, hasContentLength := w.snapHeader["Content-Length"]
		if !hasContentLength && clen == "" && w.done && bodyAllowedForStatus(w.status) && (len(p) > 0 || !w.isHEAD) {
			clen = strconv.Itoa(len(p))
		}
		var date string
		if _, ok := w.snapHeader["Date"]; !ok {
			date = time.Now().UTC().Format(http.TimeFormat)
		}
		for _, v := range w.snapHeader["Trailer"] {
			for _, f := range strings.Split(v, ",") {
				if f = textproto.TrimString(f); f != "" {
					w.declareTrailer(f)
				}
			}
		}
		if _, ok := w.snapHeader["Connection"]; ok {
			v := w.snapHeader.Get("Connection")
			delete(w.snapHeader, "Connection")
			if v == "close" {
				go w.c.startGracefulShutdown()
			}
		}
		var body []byte
		endStream := (w.done && len(w.trailers) == 0 && len(p) == 0) || w.isHEAD
		if len(p) > 0 && !w.isHEAD {
			body, sent = p, true
			endStream = w.done && !w.hasNonemptyTrailers()
		}
		if err := w.c.writeHeaderBlock(w.st, w.status, w.snapHeader, nil, body, endStream, clen, date); err != nil {
			return 0, err
		}
		if endStream {
			return len(body), nil
		}
	}
	if w.isHEAD {
		return len(p), nil
	}
	if len(p) == 0 && !w.done {
		return 0, nil
	}
	hasNonemptyTrailers := w.done && w.hasNonemptyTrailers()
	endStream := w.done && !hasNonemptyTrailers
	if !sent && (len(p) > 0 || endStream) {
		c := w.c
		c.mu.Lock()
		err := c.writeDataLocked(w.st, p, endStream)
		c.mu.Unlock()
		if err != nil {
			return 0, err
		}
	}
	if hasNonemptyTrailers {
		if len(w.trailers) > 1 {
			slices.Sort(w.trailers)
			w.trailers = slices.Compact(w.trailers)
		}
		return len(p), w.c.writeHeaderBlock(w.st, 0, w.handlerHeader, w.trailers, nil, true, "", "")
	}
	return len(p), nil
}
