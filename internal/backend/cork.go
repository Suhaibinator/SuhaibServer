package backend

import (
	"net"
	"sync"
	"sync/atomic"
)

const (
	tlsMaxPlaintext = 16 << 10
	// Header, content type and tag of a TLS 1.3 AES-GCM or ChaCha20 record.
	// Other suites add a little more; it only affects how many records fit.
	tlsRecordOverhead = 5 + 1 + 16
	// A full body buffer (see h2LargeBuffer) and a record for what precedes it.
	corkBufferSize = (h2LargeFrames + 1) * (tlsMaxPlaintext + tlsRecordOverhead)
)

// corkConn is the socket under a tls.Conn. crypto/tls writes every record to
// the socket separately. While corked, records are collected instead, and the
// first record after uncorking takes them along in one socket write.
//
// Only Write touches buf, and tls.Conn serializes its writes, including alerts
// and key updates sent by a concurrent Read, so records stay in order. The
// socket write still happens inside tls.Conn.Write, so errors, deadlines and
// Close work as without a cork.
type corkConn struct {
	net.Conn
	corked atomic.Bool
	buf    *corkBuffer
	n      int
}

type corkBuffer [corkBufferSize]byte

// The buffers only ever hold encrypted records, so they are not cleared.
var corkBuffers = sync.Pool{New: func() any { return new(corkBuffer) }}

func (c *corkConn) Write(p []byte) (int, error) {
	if c.buf == nil {
		if !c.corked.Load() || len(p) > corkBufferSize {
			return c.Conn.Write(p)
		}
		c.buf = corkBuffers.Get().(*corkBuffer)
	}
	if len(p) > corkBufferSize-c.n {
		if err := c.flush(); err != nil {
			return 0, err
		}
		return c.Write(p)
	}
	c.n += copy(c.buf[c.n:], p)
	if !c.corked.Load() {
		if err := c.flush(); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// flush writes the collected records and gives up the buffer, so that only
// connections in the middle of a write hold one.
func (c *corkConn) flush() error {
	buf, n := c.buf, c.n
	c.buf, c.n = nil, 0
	_, err := c.Conn.Write(buf[:n])
	corkBuffers.Put(buf)
	return err
}
