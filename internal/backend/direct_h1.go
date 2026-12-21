package backend

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	directH1ReadHeaderTimeout = 10 * time.Second
	directH1MaxFastHeader     = 4096
)

// directH1Conn owns one persistent TLS HTTP/1.1 client connection on the
// direct-forwarding fast path. All per-request buffers live on the connection
// so steady-state GET/HEAD forwarding allocates zero objects per request.
type directH1Conn struct {
	tlsConn      *tls.Conn
	rbuf         []byte
	originReqBuf []byte
	outBuf       []byte

	idle         atomic.Bool
	canceled     atomic.Bool
	activeOrigin atomic.Pointer[directConn]
}

func (h *directH1Conn) forceClose() {
	h.canceled.Store(true)
	_ = h.tlsConn.Close()
	if oc := h.activeOrigin.Swap(nil); oc != nil {
		_ = oc.Close()
	}
}

func (h *directH1Conn) attachOrigin(c *directConn) bool {
	h.activeOrigin.Store(c)
	if h.canceled.Load() {
		if h.activeOrigin.Swap(nil) != nil {
			_ = c.Close()
		}
		return false
	}
	return true
}

func (h *directH1Conn) discardOrigin(c *directConn) {
	h.activeOrigin.Swap(nil)
	_ = c.Close()
}

func (h *directH1Conn) releaseOrigin(c *directConn, dt *directTransport) {
	if h.activeOrigin.Swap(nil) != c || h.canceled.Load() || c.br.Buffered() != 0 {
		_ = c.Close()
		return
	}
	dt.put(c)
}

func (b *Backend) canServeDirectH1() bool {
	p := b.ReverseProxy
	dt := b.direct
	return dt != nil && p != nil &&
		p.Transport == dt.base &&
		p.Director != nil && b.defaultDirectorPtr != 0 &&
		reflect.ValueOf(p.Director).Pointer() == b.defaultDirectorPtr &&
		p.Rewrite == nil && p.ModifyResponse == nil &&
		p.ErrorHandler != nil && b.defaultErrorHandlerPtr != 0 &&
		reflect.ValueOf(p.ErrorHandler).Pointer() == b.defaultErrorHandlerPtr &&
		p.ErrorLog == nil &&
		p.BufferPool == &responseBuffers &&
		p.FlushInterval == 0 &&
		b.hasNoMTLS() &&
		b.metrics == nil &&
		len(b.hookPlan.Request) == 0 &&
		len(b.hookPlan.Completion) == 0
}

func (b *Backend) directTLSConfig() (*tls.Config, error) {
	b.directTLSOnce.Do(func() {
		cfg := b.InboundTLSConfig.Clone()
		if len(cfg.Certificates) == 0 && cfg.GetCertificate == nil && cfg.GetConfigForClient == nil {
			b.directTLSErr = errors.New("tls: neither Certificates, GetCertificate, nor GetConfigForClient set in Config")
			return
		}
		// Match net/http Server.ServeTLS ALPN defaults: advertise h2 then http/1.1.
		protos := slices.Clone(cfg.NextProtos)
		if !slices.Contains(protos, "h2") {
			protos = append(protos, "h2")
		}
		if !slices.Contains(protos, "http/1.1") {
			protos = append(protos, "http/1.1")
		}
		cfg.NextProtos = protos
		b.directTLS = cfg
	})
	return b.directTLS, b.directTLSErr
}

func (b *Backend) serveDirectConnection(ctx context.Context, conn net.Conn) error {
	tlsCfg, err := b.directTLSConfig()
	if err != nil {
		return err
	}

	tlsConn := tls.Server(conn, tlsCfg)
	h := &directH1Conn{tlsConn: tlsConn}

	b.directMu.Lock()
	if b.draining.Load() {
		b.directMu.Unlock()
		return http.ErrServerClosed
	}
	if b.directConns == nil {
		b.directConns = make(map[*directH1Conn]struct{})
	}
	b.directConns[h] = struct{}{}
	b.directWG.Add(1)
	b.directMu.Unlock()

	unregistered := false
	unregister := func() {
		if unregistered {
			return
		}
		unregistered = true
		b.directMu.Lock()
		delete(b.directConns, h)
		b.directMu.Unlock()
	}
	defer func() {
		unregister()
		b.directWG.Done()
	}()

	_ = tlsConn.SetDeadline(time.Now().Add(directH1ReadHeaderTimeout))
	err = tlsConn.HandshakeContext(ctx)
	if err != nil {
		var re tls.RecordHeaderError
		if errors.As(err, &re) && re.Conn != nil && looksLikePlainHTTP(re.RecordHeader) {
			_, _ = io.WriteString(re.Conn, "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
		}
		_ = tlsConn.Close()
		return nil
	}
	_ = tlsConn.SetDeadline(time.Time{})
	if ctx.Err() != nil || b.draining.Load() {
		_ = tlsConn.Close()
		return nil
	}

	state := tlsConn.ConnectionState()
	if state.NegotiatedProtocol == "h2" {
		unregister()
		return b.handoffToPlainHTTP(ctx, tlsConn, state, nil)
	}

	var remoteIP string
	if ra := tlsConn.RemoteAddr(); ra != nil {
		remoteIP, _, _ = net.SplitHostPort(ra.String())
	}
	if remoteIP == "" {
		unregister()
		return b.handoffToPlainHTTP(ctx, tlsConn, state, nil)
	}

	h.rbuf = make([]byte, directH1MaxFastHeader)
	h.originReqBuf = make([]byte, 0, directH1MaxFastHeader+256)
	h.outBuf = make([]byte, 0, directH1MaxFastHeader)

	stop := context.AfterFunc(ctx, h.forceClose)
	handoff := h.serveLoop(b, ctx, remoteIP)
	stop()
	unregister()

	clear(h.rbuf)
	clear(h.originReqBuf[:cap(h.originReqBuf)])
	clear(h.outBuf[:cap(h.outBuf)])

	if handoff != nil && !b.draining.Load() && ctx.Err() == nil {
		return b.handoffToPlainHTTP(ctx, tlsConn, state, handoff)
	}
	_ = tlsConn.Close()
	return nil
}

func looksLikePlainHTTP(hdr [5]byte) bool {
	switch string(hdr[:]) {
	case "GET /", "HEAD ", "POST ", "PUT /", "OPTIO":
		return true
	}
	return false
}

func (h *directH1Conn) serveLoop(b *Backend, ctx context.Context, remoteIP string) (handoff []byte) {
	dt := b.direct
	fwdSuffix := []byte("X-Forwarded-For: " + remoteIP + "\r\nX-Original-Remote-Ip: " + remoteIP + "\r\nX-Forwarded-Proto: https\r\n\r\n")
	var altSvcLine []byte
	if b.AdvertiseHTTP3 {
		if la := h.tlsConn.LocalAddr(); la != nil {
			if _, port, err := net.SplitHostPort(la.String()); err == nil && port != "" {
				altSvcLine = []byte(`Alt-Svc: h3=":` + port + `"; ma=86400` + "\r\n")
			}
		}
	}

	rstart, rend := 0, 0
	firstReq := true
	for {
		if b.draining.Load() || h.canceled.Load() {
			return nil
		}
		if rstart == rend {
			rstart, rend = 0, 0
		} else if rstart > 0 {
			copy(h.rbuf, h.rbuf[rstart:rend])
			rend -= rstart
			rstart = 0
		}

		hdrEnd := bytes.Index(h.rbuf[:rend], wireCRLFCRLF)
		if hdrEnd < 0 {
			deadlineSet := false
			if firstReq {
				_ = h.tlsConn.SetReadDeadline(time.Now().Add(directH1ReadHeaderTimeout))
				deadlineSet = true
			} else {
				h.idle.Store(true)
				if b.draining.Load() || h.canceled.Load() {
					h.idle.Store(false)
					return nil
				}
			}
			for hdrEnd < 0 {
				if rend == len(h.rbuf) {
					if deadlineSet {
						_ = h.tlsConn.SetReadDeadline(time.Time{})
					}
					h.idle.Store(false)
					return append([]byte(nil), h.rbuf[:rend]...)
				}
				n, err := h.tlsConn.Read(h.rbuf[rend:])
				if !firstReq {
					h.idle.Store(false)
				}
				if n > 0 {
					rend += n
					hdrEnd = bytes.Index(h.rbuf[:rend], wireCRLFCRLF)
					if hdrEnd < 0 && !deadlineSet {
						_ = h.tlsConn.SetReadDeadline(time.Now().Add(directH1ReadHeaderTimeout))
						deadlineSet = true
					}
				}
				if err != nil {
					if deadlineSet {
						_ = h.tlsConn.SetReadDeadline(time.Time{})
					}
					if hdrEnd >= 0 {
						break
					}
					return nil
				}
			}
			if deadlineSet {
				_ = h.tlsConn.SetReadDeadline(time.Time{})
			}
		}
		firstReq = false
		if b.draining.Load() || h.canceled.Load() {
			return nil
		}

		method, isHEAD, eligible := h.parseAndStageOriginReq(h.rbuf[:hdrEnd+4], fwdSuffix, dt.base.DisableCompression)
		if !eligible {
			// Hand off every buffered byte untouched to standard net/http before
			// touching any origin connection.
			return append([]byte(nil), h.rbuf[:rend]...)
		}
		rstart = hdrEnd + 4

		if !h.exchangeAndWrite(ctx, dt, method, isHEAD, altSvcLine) {
			return nil
		}
	}
}

// parseAndStageOriginReq strictly validates a bodyless HTTP/1.1 GET or HEAD
// request and serializes the outbound origin request into h.originReqBuf in one
// pass with zero allocations. Any non-standard syntax, smuggling risk,
// hop-by-hop header, body framing, prior X-Forwarded-For or implicit gzip
// returns eligible=false so the raw bytes are handed off to net/http.
func (h *directH1Conn) parseAndStageOriginReq(raw []byte, fwdSuffix []byte, disableCompression bool) (method string, isHEAD bool, eligible bool) {
	end := len(raw) - 4
	lineEnd := findCRLF(raw[:end+2])
	if lineEnd < 14 { // minimum "GET / HTTP/1.1"
		return "", false, false
	}

	var uriStart int
	if raw[0] == 'G' && raw[1] == 'E' && raw[2] == 'T' && raw[3] == ' ' {
		method = http.MethodGet
		uriStart = 4
	} else if raw[0] == 'H' && raw[1] == 'E' && raw[2] == 'A' && raw[3] == 'D' && raw[4] == ' ' {
		method = http.MethodHead
		isHEAD = true
		uriStart = 5
	} else {
		return "", false, false
	}

	// Strict " HTTP/1.1" suffix on the request line.
	if lineEnd < uriStart+1+9 ||
		raw[lineEnd-9] != ' ' || raw[lineEnd-8] != 'H' || raw[lineEnd-7] != 'T' || raw[lineEnd-6] != 'T' ||
		raw[lineEnd-5] != 'P' || raw[lineEnd-4] != '/' || raw[lineEnd-3] != '1' || raw[lineEnd-2] != '.' || raw[lineEnd-1] != '1' {
		return "", false, false
	}

	uri := raw[uriStart : lineEnd-9]
	if !validFastRequestURI(uri) {
		return "", false, false
	}

	dst := append(h.originReqBuf[:0], raw[:lineEnd+2]...)
	hostCount := 0
	hasAcceptEncoding := false
	headersLimit := end + 2

	for pos := lineEnd + 2; pos < headersLimit; {
		rel := findCRLF(raw[pos:headersLimit])
		if rel <= 0 {
			return "", false, false
		}
		line := raw[pos : pos+rel]
		pos += rel + 2

		if line[0] == ' ' || line[0] == '\t' {
			return "", false, false
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			return "", false, false
		}
		name := line[:colon]
		if !validHeaderNameBytes(name) {
			return "", false, false
		}
		val := trimOWSBytes(line[colon+1:])
		if !validHeaderValueBytes(val) {
			return "", false, false
		}

		switch len(name) {
		case 2:
			if equalFoldLower(name, "te") {
				return "", false, false
			}
		case 4:
			if equalFoldLower(name, "host") {
				hostCount++
				if hostCount > 1 || !validFastHostBytes(val) {
					return "", false, false
				}
				dst = append(dst, "Host: "...)
				dst = append(dst, val...)
				dst = append(dst, '\r', '\n')
				continue
			}
		case 6:
			if equalFoldLower(name, "expect") {
				return "", false, false
			}
		case 7:
			if equalFoldLower(name, "trailer") || equalFoldLower(name, "upgrade") {
				return "", false, false
			}
		case 10:
			if equalFoldLower(name, "connection") || equalFoldLower(name, "keep-alive") {
				return "", false, false
			}
		case 14:
			if equalFoldLower(name, "content-length") {
				return "", false, false
			}
		case 15:
			if equalFoldLower(name, "accept-encoding") {
				if len(val) > 0 {
					hasAcceptEncoding = true
				}
			} else if equalFoldLower(name, "x-forwarded-for") {
				return "", false, false
			}
		case 16:
			if equalFoldLower(name, "proxy-connection") {
				return "", false, false
			}
		case 17:
			if equalFoldLower(name, "transfer-encoding") {
				return "", false, false
			}
			if equalFoldLower(name, "x-forwarded-proto") {
				continue
			}
		case 18:
			if equalFoldLower(name, "proxy-authenticate") {
				return "", false, false
			}
		case 19:
			if equalFoldLower(name, "proxy-authorization") {
				return "", false, false
			}
		case 20:
			if equalFoldLower(name, "x-original-remote-ip") {
				continue
			}
		}

		dst = append(dst, name...)
		dst = append(dst, ':', ' ')
		dst = append(dst, val...)
		dst = append(dst, '\r', '\n')
	}

	if hostCount != 1 {
		return "", false, false
	}
	if !isHEAD && !hasAcceptEncoding && !disableCompression {
		return "", false, false
	}

	dst = append(dst, fwdSuffix...)
	h.originReqBuf = dst
	return method, isHEAD, true
}

func validFastRequestURI(uri []byte) bool {
	if len(uri) == 0 || uri[0] != '/' {
		return false
	}
	inQuery := false
	for i := 0; i < len(uri); i++ {
		c := uri[i]
		if c <= ' ' || c >= 0x7f || c == '#' {
			return false
		}
		if c == '?' {
			inQuery = true
		} else if c == '%' && !inQuery {
			if i+2 >= len(uri) || !isHexDigit(uri[i+1]) || !isHexDigit(uri[i+2]) {
				return false
			}
		}
	}
	return true
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func (h *directH1Conn) exchangeAndWrite(ctx context.Context, dt *directTransport, method string, isHEAD bool, altSvcLine []byte) bool {
	limit := dt.base.MaxResponseHeaderBytes
	if limit <= 0 {
		limit = 10 << 20
	}

	var c *directConn
	var lastErr error
	for attempt := range 2 {
		reused := false
		if attempt == 0 {
			c = dt.takeLive()
			reused = c != nil
		} else {
			c = nil
		}
		if c == nil {
			var err error
			c, err = dt.dialDirect(ctx, dt.originAddr)
			if err != nil {
				lastErr = err
				break
			}
		}
		if !h.attachOrigin(c) {
			return false
		}
		c.in.N = limit

		_, err := c.Conn.Write(h.originReqBuf)
		if err == nil {
			_, err = c.br.Peek(1)
		}
		if err == nil {
			lastErr = nil
			break
		}
		h.discardOrigin(c)
		c = nil
		lastErr = err
		if h.canceled.Load() {
			return false
		}
		if reused && attempt == 0 {
			continue
		}
		break
	}

	if lastErr != nil {
		if h.canceled.Load() {
			return false
		}
		return h.writeBadGateway(lastErr, altSvcLine)
	}

	buffered, _ := c.br.Peek(c.br.Buffered())
	parsed, _, ok := parseOriginResponseHeader(buffered, isHEAD, nil)
	if !ok || int64(parsed.headerEnd+4) > limit {
		return h.forwardSlowOriginResponse(dt, c, method, isHEAD, limit, altSvcLine)
	}

	hdrBytes := buffered[:parsed.headerEnd+2]
	out := h.outBuf[:0]
	if len(altSvcLine) == 0 && parsed.hasDate {
		out = append(out, hdrBytes...)
		out = append(out, '\r', '\n')
	} else {
		out = append(out, hdrBytes[:parsed.headersStart]...)
		if len(altSvcLine) > 0 {
			out = append(out, altSvcLine...)
		}
		if !parsed.hasDate {
			out = append(out, cachedDateHeader()...)
		}
		out = append(out, hdrBytes[parsed.headersStart:]...)
		out = append(out, '\r', '\n')
	}

	_, _ = c.br.Discard(parsed.headerEnd + 4)
	c.in.N = 1<<63 - 1
	rem := parsed.bodyLen

	// Fast path 1: empty body (HEAD, 204, 304, Content-Length: 0).
	if rem == 0 {
		h.releaseOrigin(c, dt)
		_, err := h.tlsConn.Write(out)
		h.outBuf = out[:0]
		return err == nil
	}

	// Fast path 2: entire small body is already buffered in c.br (e.g. 1 KiB).
	// Combine headers + body into one TLS 1.3 record and one write syscall.
	if avail := int64(c.br.Buffered()); rem <= avail {
		body, _ := c.br.Peek(int(rem))
		if len(out)+len(body) <= responseBufferSize {
			out = append(out, body...)
			_, _ = c.br.Discard(int(rem))
			h.releaseOrigin(c, dt)
			_, err := h.tlsConn.Write(out)
			h.outBuf = out[:0]
			return err == nil
		}
	}

	// Streaming path for larger responses (e.g. 64 KiB): grow outBuf once to
	// 16 KiB (one maximum TLS plaintext record) and stream directly from c.Conn.
	if cap(out) < responseBufferSize {
		grown := make([]byte, len(out), responseBufferSize)
		copy(grown, out)
		out = grown
	}
	if avail := int64(c.br.Buffered()); avail > 0 {
		for avail > 0 && rem > 0 {
			space := cap(out) - len(out)
			if space == 0 {
				if _, err := h.tlsConn.Write(out); err != nil {
					h.discardOrigin(c)
					h.outBuf = out[:0]
					return false
				}
				out = out[:0]
				space = cap(out)
			}
			take := min(min(avail, rem), int64(space))
			chunk, _ := c.br.Peek(int(take))
			out = append(out, chunk...)
			_, _ = c.br.Discard(int(take))
			avail -= take
			rem -= take
		}
	}
	if _, err := h.tlsConn.Write(out); err != nil {
		h.discardOrigin(c)
		h.outBuf = out[:0]
		return false
	}
	h.outBuf = out[:0]

	if rem == 0 {
		h.releaseOrigin(c, dt)
		return true
	}

	buf := h.outBuf[:cap(h.outBuf)]
	for rem > 0 {
		want := min(rem, int64(len(buf)))
		n, rerr := c.Conn.Read(buf[:want])
		if n > 0 {
			if _, werr := h.tlsConn.Write(buf[:n]); werr != nil {
				h.discardOrigin(c)
				return false
			}
			rem -= int64(n)
		}
		if rerr != nil {
			if rerr == io.EOF && rem == 0 {
				h.discardOrigin(c)
				return true
			}
			h.discardOrigin(c)
			return false
		}
	}
	h.releaseOrigin(c, dt)
	return true
}

func (h *directH1Conn) writeBadGateway(err error, altSvcLine []byte) bool {
	msg := err.Error()
	out := h.outBuf[:0]
	out = append(out, "HTTP/1.1 502 Bad Gateway\r\n"...)
	if len(altSvcLine) > 0 {
		out = append(out, altSvcLine...)
	}
	out = append(out, cachedDateHeader()...)
	out = append(out, "Content-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: "...)
	out = strconv.AppendInt(out, int64(len(msg)+1), 10)
	out = append(out, "\r\n\r\n"...)
	out = append(out, msg...)
	out = append(out, '\n')
	_, werr := h.tlsConn.Write(out)
	h.outBuf = out[:0]
	return werr == nil
}

// forwardSlowOriginResponse handles any origin response declined by
// parseOriginResponseHeader (1xx informational, hop-by-hop removal, chunked
// encoding, trailers, SSE streaming, Connection: close, or >4 KiB headers)
// without replaying the origin request.
func (h *directH1Conn) forwardSlowOriginResponse(
	dt *directTransport,
	c *directConn,
	method string,
	isHEAD bool,
	limit int64,
	altSvcLine []byte,
) bool {
	bw := bufio.NewWriterSize(h.tlsConn, 4096)
	dummyReq := &http.Request{Method: method}

	var resp *http.Response
	for {
		var err error
		resp, err = http.ReadResponse(c.br, dummyReq)
		if err != nil {
			h.discardOrigin(c)
			if h.canceled.Load() {
				return false
			}
			return h.writeBadGateway(err, altSvcLine)
		}
		if resp.StatusCode >= 200 {
			c.in.N = 1<<63 - 1
			break
		}
		if resp.StatusCode == http.StatusSwitchingProtocols || resp.StatusCode < 100 {
			_ = resp.Body.Close()
			h.discardOrigin(c)
			return h.writeBadGateway(errors.New("unexpected HTTP response"), altSvcLine)
		}
		// Forward 1xx informational response (e.g. 103 Early Hints).
		_, _ = fmt.Fprintf(bw, "HTTP/1.1 %03d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
		_ = resp.Header.Write(bw)
		_, _ = bw.WriteString("\r\n")
		if err := bw.Flush(); err != nil {
			_ = resp.Body.Close()
			h.discardOrigin(c)
			return false
		}
		_ = resp.Body.Close()
		c.in.N = limit
	}
	defer resp.Body.Close()

	// Strip hop-by-hop headers listed in Connection as well as standard hop headers.
	for _, connVal := range resp.Header["Connection"] {
		for token := range strings.SplitSeq(connVal, ",") {
			if token = strings.TrimSpace(token); token != "" {
				resp.Header.Del(textproto.CanonicalMIMEHeaderKey(token))
			}
		}
	}
	for _, hop := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		resp.Header.Del(hop)
	}

	ct, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	isSSE := strings.EqualFold(strings.TrimSpace(ct), "text/event-stream")

	statusText := http.StatusText(resp.StatusCode)
	_, _ = fmt.Fprintf(bw, "HTTP/1.1 %03d %s\r\n", resp.StatusCode, statusText)
	if len(altSvcLine) > 0 {
		_, _ = bw.Write(altSvcLine)
	}
	if resp.Header.Get("Date") == "" {
		_, _ = bw.Write(cachedDateHeader())
	}

	noBody := isHEAD || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified
	if noBody {
		_ = resp.Header.Write(bw)
		_, _ = bw.WriteString("\r\n")
		if err := bw.Flush(); err != nil {
			h.discardOrigin(c)
			return false
		}
		hitEOF := resp.Body == http.NoBody
		if !hitEOF {
			_, err := io.Copy(io.Discard, resp.Body)
			hitEOF = err == nil
		}
		if !resp.Close && hitEOF {
			h.releaseOrigin(c, dt)
		} else {
			h.discardOrigin(c)
		}
		return true
	}

	if resp.ContentLength >= 0 {
		if resp.Header.Get("Content-Length") == "" {
			resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
		}
		_ = resp.Header.Write(bw)
		_, _ = bw.WriteString("\r\n")
		if isSSE {
			if err := bw.Flush(); err != nil {
				h.discardOrigin(c)
				return false
			}
		}
		buf := responseBuffers.Get()
		defer responseBuffers.Put(buf)
		hitEOF := false
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				if _, werr := bw.Write(buf[:n]); werr != nil {
					h.discardOrigin(c)
					return false
				}
				if isSSE {
					if ferr := bw.Flush(); ferr != nil {
						h.discardOrigin(c)
						return false
					}
				}
			}
			if rerr != nil {
				if rerr == io.EOF {
					hitEOF = true
					break
				}
				h.discardOrigin(c)
				return false
			}
		}
		if err := bw.Flush(); err != nil {
			h.discardOrigin(c)
			return false
		}
		if !resp.Close && hitEOF {
			h.releaseOrigin(c, dt)
		} else {
			h.discardOrigin(c)
		}
		return true
	}

	// Unknown length / chunked / trailers: stream using HTTP/1.1 chunked encoding.
	resp.Header.Del("Content-Length")
	_, _ = bw.WriteString("Transfer-Encoding: chunked\r\n")
	if len(resp.Trailer) > 0 {
		trailerKeys := make([]string, 0, len(resp.Trailer))
		for k := range resp.Trailer {
			trailerKeys = append(trailerKeys, k)
		}
		slices.Sort(trailerKeys)
		_, _ = bw.WriteString("Trailer: ")
		_, _ = bw.WriteString(strings.Join(trailerKeys, ", "))
		_, _ = bw.WriteString("\r\n")
	}
	_ = resp.Header.Write(bw)
	_, _ = bw.WriteString("\r\n")
	if isSSE {
		if err := bw.Flush(); err != nil {
			h.discardOrigin(c)
			return false
		}
	}

	cw := httputil.NewChunkedWriter(bw)
	buf := responseBuffers.Get()
	defer responseBuffers.Put(buf)
	hitEOF := false
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := cw.Write(buf[:n]); werr != nil {
				h.discardOrigin(c)
				return false
			}
			if isSSE {
				if ferr := bw.Flush(); ferr != nil {
					h.discardOrigin(c)
					return false
				}
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				hitEOF = true
				break
			}
			h.discardOrigin(c)
			return false
		}
	}
	if err := cw.Close(); err != nil {
		h.discardOrigin(c)
		return false
	}
	if len(resp.Trailer) > 0 {
		if err := resp.Trailer.Write(bw); err != nil {
			h.discardOrigin(c)
			return false
		}
	}
	_, _ = bw.WriteString("\r\n")
	if err := bw.Flush(); err != nil {
		h.discardOrigin(c)
		return false
	}
	if !resp.Close && hitEOF {
		h.releaseOrigin(c, dt)
	} else {
		h.discardOrigin(c)
	}
	return true
}

// replayTLSConn hands an already-handshaked *tls.Conn (plus any unconsumed
// plaintext prefix) to net/http.Server.Serve. Implementing ConnectionState
// causes both net/http's HTTP/1.1 and HTTP/2 servers to populate Request.TLS
// and dispatch ALPN "h2" without repeating the TLS handshake.
type replayTLSConn struct {
	net.Conn
	tlsConn *tls.Conn
	peeked  []byte
	state   tls.ConnectionState
	ctx     context.Context
	done    chan struct{}
	once    sync.Once
}

func (c *replayTLSConn) ConnectionState() tls.ConnectionState { return c.state }

func (c *replayTLSConn) Read(b []byte) (int, error) {
	if len(c.peeked) == 0 {
		return c.Conn.Read(b)
	}
	n := copy(b, c.peeked)
	c.peeked = c.peeked[n:]
	if len(c.peeked) == 0 {
		c.peeked = nil
	}
	return n, nil
}

func (c *replayTLSConn) CloseWrite() error {
	return c.tlsConn.CloseWrite()
}

func (c *replayTLSConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}
