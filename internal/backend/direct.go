package backend

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"sync"
	"time"
)

// Only the request's goroutine reads and writes this socket. There is no
// pipelining. A connection remains checked out until the response is closed.
type directConn struct {
	net.Conn
	owner     *directTransport
	interrupt func()
	in        io.LimitedReader
	br        *bufio.Reader
	bw        *bufio.Writer
	used      time.Time
	due       time.Time // when the response header is, if there is a limit
}

func (p *directTransport) takeLive() *directConn {
	c := p.take()
	if c == nil {
		return nil
	}
	// An origin can send a timeout response while the socket is idle.
	// Discard pending data or EOF before writing the next request.
	if c.br.Buffered() != 0 || !idleSocketOK(c.Conn) {
		_ = c.Close()
		return nil
	}
	return c
}

func (p *directTransport) dialDirect(ctx context.Context, addr string) (*directConn, error) {
	conn, err := p.base.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c := &directConn{
		Conn: conn, owner: p,
		interrupt: func() { _ = conn.Close() },
		bw:        bufio.NewWriterSize(conn, bufferSize(p.base.WriteBufferSize)),
	}
	c.in.R = conn
	c.br = bufio.NewReaderSize(&c.in, bufferSize(p.base.ReadBufferSize))
	return c, nil
}

// headerLimit is how much of a response header may be read from the origin.
func (p *directTransport) headerLimit() int64 {
	if n := p.base.MaxResponseHeaderBytes; n > 0 {
		return n
	}
	return 10 << 20 // http.Transport's default
}

// originExchange is one bodyless request on its way to the origin. Each kind of
// client connection writes the request and notices a client that leaves in its
// own way.
type originExchange interface {
	dialOrigin(*directTransport) (*directConn, error)
	// attachOrigin has the connection closed when the client leaves. It returns
	// false, and has disposed of the connection, if that has happened already.
	attachOrigin(*directConn, *directTransport) bool
	writeOrigin(*directConn) error
	discardOrigin(*directConn)
	clientGone() bool
}

// exchange sends x to the origin and waits for the response to begin. x then
// owns the connection. If an idle connection turns out to be dead, exchange
// repeats the request once on a new one, but never after any part of a response,
// 1xx included.
func (p *directTransport) exchange(x originExchange) (*directConn, error) {
	c := p.takeLive()
	for {
		reused := c != nil
		if !reused {
			var err error
			if c, err = x.dialOrigin(p); err != nil {
				return nil, err
			}
		}
		if !x.attachOrigin(c, p) {
			return nil, context.Canceled
		}
		c.in.N = p.headerLimit()
		err := x.writeOrigin(c)
		if err == nil {
			err = c.awaitResponse()
		}
		if err == nil {
			return c, nil
		}
		x.discardOrigin(c)
		if !reused || !canRetry(err) || x.clientGone() {
			return nil, err
		}
		c = nil
	}
}

// awaitResponse waits for the first byte of the response to a request that was
// just sent. Like http.Transport, it limits the time until the final response
// header is complete, whatever informational responses arrive before. The
// deadline stays in force until headerDone.
func (c *directConn) awaitResponse() error {
	if d := c.owner.base.ResponseHeaderTimeout; d > 0 {
		c.due = time.Now().Add(d)
		if err := c.Conn.SetReadDeadline(c.due); err != nil {
			return err
		}
	}
	_, err := c.br.Peek(1)
	return err
}

// readResponse is http.ReadResponse, but that reports a line as malformed if only a
// part of it has arrived when the origin runs out of time.
func (c *directConn) readResponse(r *http.Request) (*http.Response, error) {
	resp, err := http.ReadResponse(c.br, r)
	if err != nil && !c.due.IsZero() && !time.Now().Before(c.due) {
		err = os.ErrDeadlineExceeded
	}
	return resp, err
}

// headerDone ends the limits on the response header. The body has none.
func (c *directConn) headerDone() {
	c.in.N = 1<<63 - 1
	if c.owner.base.ResponseHeaderTimeout > 0 {
		_ = c.Conn.SetReadDeadline(time.Time{})
	}
}

// canRetry reports whether a request may be sent again after err on a reused
// connection. An origin that is slow has the request already.
func canRetry(err error) bool {
	return !errors.Is(err, os.ErrDeadlineExceeded)
}

func bufferSize(size int) int {
	if size > 0 {
		return size
	}
	return 4096
}

// readStandardResponse reads the final response to r and passes on those before it.
func (c *directConn) readStandardResponse(r *http.Request, limit int64, notify func(int, textproto.MIMEHeader) error) (*http.Response, error) {
	for {
		resp, err := c.readResponse(r)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 200 {
			c.headerDone()
			return resp, nil
		}
		if resp.StatusCode == http.StatusSwitchingProtocols || resp.StatusCode < 100 {
			return nil, errors.New("unexpected HTTP response")
		}
		if err := notify(resp.StatusCode, textproto.MIMEHeader(resp.Header)); err != nil {
			return nil, err
		}
		c.in.N = limit // Start a fresh header budget after each forwarded 1xx.
	}
}

// forwardBodyless writes a simple bodyless request directly to an origin socket,
// parses standard HTTP/1.1 responses in place without allocating an http.Response
// or intermediate header map, and streams the body straight to s.w. If the origin
// replies with an unusual response (1xx, chunked, hop-by-hop, Connection: close,
// SSE, trailers, or split headers), it falls back to http.ReadResponse without
// replaying the request and returns (false, resp, nil, false).
func (p *directTransport) forwardBodyless(s *directRequest) (handled bool, fallbackResp *http.Response, err error, wroteHeaders bool) {
	ctx := s.r.Context()
	if err := ctx.Err(); err != nil {
		return true, nil, err, false
	}
	c, err := p.exchange(s)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return true, nil, ctxErr, false
		}
		return true, nil, err, false
	}

	// Try the zero-alloc in-place response parser on the buffered bytes.
	limit := p.headerLimit()
	buffered, _ := c.br.Peek(c.br.Buffered())
	parsed, fields, ok := parseOriginResponseHeader(buffered, s.r.Method == http.MethodHead, s.respFields[:0])
	if !ok || int64(parsed.headerEnd+4) > limit {
		res, readErr := c.readStandardResponse(s.outRequest(), limit, s.informational)
		if readErr != nil {
			s.discardOrigin(c)
			if ctxErr := ctx.Err(); ctxErr != nil {
				return true, nil, ctxErr, false
			}
			return true, nil, readErr, false
		}
		res.Body = &directBody{ReadCloser: res.Body, ctx: ctx, c: c, stop: s.stop, keep: !res.Close}
		return false, res, nil, false
	}

	// Populate client response headers directly without an intermediate http.Header map.
	h := s.w.Header()
	if len(fields) > 0 {
		vals := make([]string, len(fields))
		for i, f := range fields {
			k := canonicalHeaderKey(f.name)
			vals[i] = internHeaderValue(k, f.val)
			if prior := h[k]; len(prior) == 0 {
				h[k] = vals[i : i+1 : i+1]
			} else {
				h[k] = append(prior, vals[i])
			}
		}
	}

	_, _ = c.br.Discard(parsed.headerEnd + 4)
	c.headerDone()
	s.WriteHeader(parsed.statusCode)

	eof, copyErr := streamFixedBody(s, c, parsed.bodyLen)
	stopped := s.stop()
	if copyErr != nil || eof || !stopped || c.br.Buffered() != 0 {
		_ = c.Close()
		return true, nil, copyErr, true
	}
	p.put(c)
	return true, nil, nil, true
}

// streamFixedBody copies exactly rem bytes from c (draining c.br first, then
// reading directly from c.Conn capped to rem) into s without allocating.
func streamFixedBody(s *directRequest, c *directConn, rem int64) (bool, error) {
	if rem == 0 {
		return false, nil
	}
	if avail := int64(c.br.Buffered()); avail > 0 {
		n := min(avail, rem)
		chunk, err := c.br.Peek(int(n))
		if err != nil {
			return false, err
		}
		if _, err := s.Write(chunk); err != nil {
			return false, err
		}
		_, _ = c.br.Discard(int(n))
		rem -= n
		if rem == 0 {
			return false, nil
		}
	}

	// Drain remaining bytes directly from the origin socket. Borrow the idle
	// write buffer for small remainders, or use the shared 16 KiB pool.
	var buf []byte
	var borrowed bool
	var pooled bool
	if scratch := c.bw.AvailableBuffer(); rem <= responseBufferSize && rem <= int64(cap(scratch)) {
		buf = scratch[:rem:rem]
		borrowed = true
	} else {
		buf = responseBuffers.Get()
		pooled = true
	}
	maxRead := 0
	defer func() {
		if borrowed && maxRead > 0 {
			clear(buf[:maxRead])
		} else if pooled {
			responseBuffers.Put(buf)
		}
	}()

	for rem > 0 {
		want := min(rem, int64(len(buf)))
		n, err := c.Conn.Read(buf[:want])
		if n > maxRead {
			maxRead = n
		}
		if n > 0 {
			if _, werr := s.Write(buf[:n]); werr != nil {
				return false, werr
			}
			rem -= int64(n)
		}
		if err != nil {
			if err == io.EOF {
				if rem == 0 {
					return true, nil
				}
				return true, io.ErrUnexpectedEOF
			}
			return false, err
		}
	}
	return false, nil
}

type directBody struct {
	io.ReadCloser
	ctx       context.Context // closes c when it ends
	c         *directConn
	stop      func() bool
	eof, keep bool
	once      sync.Once
}

func (b *directBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.eof = true
	} else if err != nil && b.ctx.Err() != nil {
		err = b.ctx.Err() // like http.Transport, so that ReverseProxy does not blame the origin
	}
	return n, err
}

// An interrupted copy must close the socket before Body.Close tries to
// drain it. Stop the cancellation callback before transferring ownership.
func (b *directBody) Close() (err error) {
	b.once.Do(func() {
		if !b.stop() || !b.keep || !b.eof || b.c.br.Buffered() != 0 {
			_ = b.c.Close()
			err = b.ReadCloser.Close()
			return
		}
		err = b.ReadCloser.Close()
		if err != nil {
			_ = b.c.Close()
			return
		}
		b.c.owner.put(b.c)
	})
	return err
}
