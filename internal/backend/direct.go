package backend

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/textproto"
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
}

// send owns the request synchronously. It never passes request data to an
// asynchronous transport, even when retrying after an idle connection closes.
func (p *directTransport) send(r *http.Request, notify func(int, textproto.MIMEHeader) error) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	// Retry once on a fresh connection if an idle peer disappeared. Never
	// replay after reading even one response byte, including a 1xx response.
	if c := p.take(); c != nil {
		// An origin can send a timeout response while the socket is idle.
		// Discard pending data or EOF before writing the next request.
		if c.br.Buffered() != 0 || !idleSocketOK(c.Conn) {
			_ = c.Close()
		} else if resp, retry, err := p.exchange(c, r, notify); !retry {
			return resp, err
		}
	}
	conn, err := p.base.DialContext(r.Context(), "tcp", r.URL.Host)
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
	resp, _, err := p.exchange(c, r, notify)
	return resp, err
}

func bufferSize(size int) int {
	if size > 0 {
		return size
	}
	return 4096
}

func (p *directTransport) exchange(c *directConn, r *http.Request, notify func(int, textproto.MIMEHeader) error) (*http.Response, bool, error) {
	// Reuse the socket's close callback. Each request still owns its own
	// cancellation registration, which must stop before the next checkout.
	stop := context.AfterFunc(r.Context(), c.interrupt)
	res, retry, err := c.request(r, p.base.MaxResponseHeaderBytes, notify)
	if err != nil {
		stop()
		_ = c.Close()
		if ctxErr := r.Context().Err(); ctxErr != nil {
			return nil, false, ctxErr
		}
		return nil, retry, err
	}
	res.Body = &directBody{ReadCloser: res.Body, c: c, stop: stop, keep: !res.Close}
	return res, false, nil
}

func (c *directConn) request(r *http.Request, limit int64, notify func(int, textproto.MIMEHeader) error) (*http.Response, bool, error) {
	if limit <= 0 {
		limit = 10 << 20 // Match http.Transport's default.
	}
	c.in.N = limit
	if err := writeOriginRequest(c.bw, r); err != nil {
		return nil, true, err
	}
	if err := c.bw.Flush(); err != nil {
		return nil, true, err
	}
	if _, err := c.br.Peek(1); err != nil {
		return nil, true, err
	}
	for {
		resp, err := http.ReadResponse(c.br, r)
		if err != nil {
			return nil, false, err
		}
		if resp.StatusCode >= 200 {
			c.in.N = 1<<63 - 1
			return resp, false, nil
		}
		if resp.StatusCode == http.StatusSwitchingProtocols || resp.StatusCode < 100 {
			return nil, false, errors.New("unexpected HTTP response")
		}
		if notify != nil {
			if err := notify(resp.StatusCode, textproto.MIMEHeader(resp.Header)); err != nil {
				return nil, false, err
			}
			c.in.N = limit // Start a fresh header budget after each forwarded 1xx.
		}
	}
}

type directBody struct {
	io.ReadCloser
	c         *directConn
	stop      func() bool
	eof, keep bool
	once      sync.Once
}

func (b *directBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.eof = true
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
