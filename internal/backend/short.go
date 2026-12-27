package backend

import (
	"context"
	"io"
	"maps"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
)

// serveBodyless handles a simple request to a single HTTP origin. Decline
// before sending anything if the standard proxy or transport is needed.
func (b *Backend) serveBodyless(w http.ResponseWriter, r *http.Request, ip string) bool {
	p := b.ReverseProxy
	dt := b.direct
	if dt == nil || (r.Method != http.MethodGet && r.Method != http.MethodHead) || r.ContentLength != 0 ||
		r.Trailer != nil || r.TransferEncoding != nil || r.Form != nil || r.PostForm != nil || r.MultipartForm != nil ||
		r.Header == nil || ip == "" || r.Context().Done() == nil || httptrace.ContextClientTrace(r.Context()) != nil {
		return false
	}
	// Check implicit gzip negotiation, what a trusted proxy says about the
	// client, and hop-by-hop headers in one pass over r.Header.
	hasAcceptEncoding, trusted := false, b.trusts(ip)
	for name, values := range r.Header {
		switch name {
		case "Connection":
			for _, v := range values {
				if !onlyKeepAliveTokens([]byte(v)) {
					return false
				}
			}
		case "Keep-Alive":
			// Like Connection, it is left out of the origin's request.
		case "Proxy-Connection", "Proxy-Authenticate",
			"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade":
			return false
		case "Accept-Encoding":
			if len(values) > 0 && values[0] != "" {
				hasAcceptEncoding = true
			}
		default:
			if trusted {
				if _, exact := forwardingHeader(name); exact {
					return false
				}
			}
		}
	}
	if r.Method == http.MethodGet && !hasAcceptEncoding && !dt.base.DisableCompression {
		return false
	}

	// Only this synchronous transport borrows request storage. Go's regular
	// Transport can retain references after RoundTrip, e.g. on cancellation.
	s := directRequests.Get().(*directRequest)
	defer s.release()
	s.w, s.r, s.ip, s.director = w, r, ip, p.Director

	handled, resp, err, wroteHeaders := dt.forwardBodyless(s)
	if handled {
		if err != nil {
			if !wroteHeaders {
				p.ErrorHandler(w, s.outRequest(), err)
				return true
			}
			b.abortCopy(s, r, err)
		}
		return true
	}

	contentType, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	if resp.ContentLength < 0 ||
		resp.Trailer != nil || hopHeaders(resp.Header) || strings.EqualFold(strings.TrimSpace(contentType), "text/event-stream") {
		// Let ReverseProxy handle streaming, trailers, upgrades and header
		// removal. The response is already in hand, never dial a second time.
		proxy := *p
		proxy.Director = func(*http.Request) {}
		proxy.Transport = receivedResponse{resp}
		proxy.ServeHTTP(newOriginWriter(w, r), r)
		return true
	}

	defer resp.Body.Close()
	if err := s.writeResponse(resp); err != nil {
		b.abortCopy(s, r, err)
	}
	return true
}

// outRequest returns the request as ReverseProxy would send it, for what
// writeBodylessOriginRequest declines.
func (s *directRequest) outRequest() *http.Request {
	r, out := s.r, &s.request
	if out.URL != nil {
		return out // from an earlier call
	}
	*out = *r
	out.Header = s.header
	clear(out.Header)
	maps.Copy(out.Header, r.Header) // Request.Write only reads the value slices.
	for name := range out.Header {
		if found, _ := forwardingHeader(name); found {
			delete(out.Header, name)
		}
	}
	s.target = *r.URL
	s.values = [4]string{s.ip, "https", r.Host, ""}
	out.Body, out.Close = nil, false
	out.URL = &s.target
	out.Header["X-Original-Remote-Ip"] = s.values[:1:1]
	out.Header["X-Real-Ip"] = s.values[:1:1]
	out.Header["X-Forwarded-Proto"] = s.values[1:2:2]
	out.Header["X-Forwarded-Host"] = s.values[2:3:3]
	s.director(out)
	delete(out.Header, "Connection")
	delete(out.Header, "Keep-Alive")
	out.Header["X-Forwarded-For"] = s.values[:1:1]
	if _, present := out.Header["User-Agent"]; !present {
		out.Header["User-Agent"] = s.values[3:]
	}
	return out
}

func (s *directRequest) dialOrigin(p *directTransport) (*directConn, error) {
	return p.dialDirect(s.r.Context(), p.originAddr)
}

func (s *directRequest) attachOrigin(c *directConn, dt *directTransport) bool {
	if s.clientGone() {
		dt.put(c) // Nothing has been sent on it.
		return false
	}
	s.stop = context.AfterFunc(s.r.Context(), c.interrupt)
	return true
}

func (s *directRequest) writeOrigin(c *directConn) error {
	wrote, err := writeBodylessOriginRequest(c.bw, s.r, s.ip, s.kvs[:0], &s.fwdVals)
	if !wrote && err == nil {
		err = writeOriginRequest(c.bw, s.outRequest(), s.kvs[:0])
	}
	if err != nil {
		return err
	}
	return c.bw.Flush()
}

func (s *directRequest) discardOrigin(c *directConn) {
	s.stop()
	_ = c.Close()
}

func (s *directRequest) clientGone() bool { return s.r.Context().Err() != nil }

func (b *Backend) abortCopy(s *directRequest, r *http.Request, err error) {
	// Match ReverseProxy: log origin read errors and abort partial
	// responses only when net/http will recover ErrAbortHandler.
	if !s.writeFailed && r.Context().Err() == nil {
		b.logCutResponse(err, r.Host, r.URL.RequestURI())
	}
	if r.Context().Value(http.ServerContextKey) != nil {
		panic(http.ErrAbortHandler)
	}
}

func (s *directRequest) writeResponse(resp *http.Response) error {
	h := s.w.Header()
	if len(h) == 0 {
		maps.Copy(h, resp.Header)
	} else {
		for name, values := range resp.Header {
			if prior := h[name]; len(prior) == 0 {
				h[name] = values
			} else {
				h[name] = append(prior, values...)
			}
		}
	}
	s.WriteHeader(resp.StatusCode)
	if resp.Body == http.NoBody {
		return nil
	}
	// The request has been flushed and this goroutine owns the origin
	// writer until Body.Close. Borrow only the space a small reply needs,
	// and clear it before the connection can return to the idle pool.
	if body, ok := resp.Body.(*directBody); ok {
		scratch := body.c.bw.AvailableBuffer()
		// HEAD may advertise a large length. Still read through EOF so
		// Close can reuse the socket even when there is no body.
		n := max(1, resp.ContentLength)
		if body.ReadCloser == http.NoBody {
			n = 1
		}
		if n <= responseBufferSize && n <= int64(cap(scratch)) {
			buf := scratch[:n:n]
			defer clear(buf)
			_, err := io.CopyBuffer(s, body, buf)
			return err
		}
	}
	buf := responseBuffers.Get()
	defer responseBuffers.Put(buf)
	_, err := io.CopyBuffer(s, resp.Body, buf)
	return err
}

// Both net/http's server and transport deliver canonical header names.
func hopHeaders(h http.Header) bool {
	for name := range h {
		switch name {
		case "Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
			"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade":
			return true
		}
	}
	return false
}

type receivedResponse struct{ resp *http.Response }

func (r receivedResponse) RoundTrip(*http.Request) (*http.Response, error) { return r.resp, nil }

// directRequest is the originExchange of a request that comes as an http.Request.
type directRequest struct {
	r           *http.Request // as received
	ip          string
	director    func(*http.Request)
	stop        func() bool // detaches the origin connection from r's context
	request     http.Request
	header      http.Header
	target      url.URL
	values      [4]string
	fwdVals     [3]string
	kvs         []headerKV
	respFields  []rawHeaderField
	w           http.ResponseWriter
	writeFailed bool
}

func (s *directRequest) informational(code int, header textproto.MIMEHeader) error {
	h := s.w.Header()
	for name, values := range header {
		for _, v := range values {
			h.Add(name, v)
		}
	}
	s.WriteHeader(code)
	clear(h)
	return nil
}

func (s *directRequest) WriteHeader(status int) {
	writeOriginHeader(s.w, status, s.r.Method == http.MethodHead)
}

// Hide ReaderFrom so the server uses our copy buffer. Do not expose
// unused bytes from the origin writer on a short read.
func (s *directRequest) Write(p []byte) (int, error) {
	n, err := s.w.Write(p[:len(p):len(p)])
	s.writeFailed = err != nil || n != len(p)
	return n, err
}

// The borrowed header slices are read-only while s is in use. Always drop
// request and connection references, and avoid retaining oversized maps.
var directRequests = sync.Pool{New: func() any {
	return &directRequest{
		header:     make(http.Header),
		kvs:        make([]headerKV, 0, 34),
		respFields: make([]rawHeaderField, 0, 32),
	}
}}

func (d *directRequest) release() {
	if len(d.header) > 32 {
		return
	}
	if len(d.header) > 0 {
		clear(d.header)
	}
	clear(d.kvs[:cap(d.kvs)])
	clear(d.respFields[:cap(d.respFields)])
	header := d.header
	kvs := d.kvs[:0]
	respFields := d.respFields[:0]
	*d = directRequest{header: header, kvs: kvs, respFields: respFields}
	directRequests.Put(d)
}
