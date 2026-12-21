package proxy_router

import (
	"bytes"
	"errors"
	"io"
	"net"
)

type PeekedConn struct {
	net.Conn
	peeked []byte // unread prefix consumed by the SNI sniffer
}

// NewPeekedConn replays peeked before reading subsequent bytes from conn.
func NewPeekedConn(conn net.Conn, peeked []byte) *PeekedConn {
	return &PeekedConn{Conn: conn, peeked: peeked}
}

func (pc *PeekedConn) consume(n int) {
	pc.peeked = pc.peeked[n:]
	if len(pc.peeked) == 0 {
		pc.peeked = nil // release the ClientHello buffer for long-lived connections
	}
}

func (pc *PeekedConn) Read(b []byte) (int, error) {
	if len(pc.peeked) == 0 {
		return pc.Conn.Read(b)
	}
	n := copy(b, pc.peeked)
	pc.consume(n)
	return n, nil
}

// WithSplice enables native io.Copy methods for tunnels that opt in.
func (pc *PeekedConn) WithSplice() net.Conn { return spliceConn{pc} }

type spliceConn struct{ *PeekedConn }

// WriteTo replays the unread prefix once, then exposes both sockets to
// io.Copy so it can use native TCP forwarding (e.g. splice on Linux).
func (pc spliceConn) WriteTo(w io.Writer) (int64, error) {
	n, err := bytes.NewReader(pc.peeked).WriteTo(w)
	pc.consume(int(n))
	if err != nil {
		return n, err
	}
	copied, err := io.Copy(w, pc.Conn)
	return n + copied, err
}

// ReadFrom forwards traffic in the opposite direction directly to the
// underlying socket. The peeked prefix belongs only to the read side.
func (pc spliceConn) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(pc.Conn, r)
}

// multiReaderConn wraps a net.Conn so that its Read() method
// first returns data from an in-memory buffer (the "peeked" bytes)
// and then transparently continues reading from the original conn.
type multiReaderConn struct {
	net.Conn // embed so we inherit all net.Conn methods
	reader   io.Reader
}

func (m *multiReaderConn) Read(b []byte) (int, error) {
	return m.reader.Read(b)
}

// NewMultiReaderConn creates a net.Conn whose Read() method will
// first return peekedData, then read from originalConn.
func NewMultiReaderConn(originalConn net.Conn, peekedData []byte) net.Conn {
	return &multiReaderConn{
		Conn:   originalConn,
		reader: io.MultiReader(bytes.NewReader(peekedData), originalConn),
	}
}

// CloseWrite propagates a TCP half-close without losing the ability to read.
func (pc *PeekedConn) CloseWrite() error {
	if cw, ok := pc.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}
