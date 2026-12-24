package backend

import (
	"errors"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
)

// A client can stop reading and keep the connection open. Its responses then
// hold origin connections and buffers. ClientStallTimeout limits how long data
// for the client waits without any of it moving:
//
//   - stallConn watches the socket under each TLS connection.
//   - stallHandler watches single responses of net/http's HTTP/2 server and of
//     HTTP/3, because a client can stop these through flow control.
//   - resetStalledLocked does the same for the direct HTTP/2 path.
//
// A response that waits for its origin has nothing to send and is not limited.

// stallChecks is how often progress is checked within ClientStallTimeout.
const stallChecks = 10

// noWriteTimeout never passes, but gives each HTTP/2 stream of net/http a timer
// that ends with the stream. Without one, a deadline that stallHandler sets
// just as the stream ends starts a timer for a closed stream. That would keep
// the connection in memory and reset the stream long after its response.
const noWriteTimeout = 100 * 365 * 24 * time.Hour

// stallConn closes the client's connection if a write makes no progress for
// limit. It keeps to earlier write deadlines set by crypto/tls and the servers.
type stallConn struct {
	net.Conn
	limit time.Duration

	mu       sync.Mutex
	deadline time.Time // set through SetWriteDeadline; zero if none
}

func (c *stallConn) SetDeadline(t time.Time) error {
	if err := c.Conn.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *stallConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	return c.armLocked(time.Now())
}

// armLocked makes a blocked write return in time for the next check.
func (c *stallConn) armLocked(now time.Time) error {
	next := now.Add(c.limit / stallChecks)
	if !c.deadline.IsZero() && c.deadline.Before(next) {
		next = c.deadline
	}
	return c.Conn.SetWriteDeadline(next)
}

func (c *stallConn) Write(p []byte) (int, error) {
	now := time.Now()
	sent, stuck := 0, 0
	for {
		c.mu.Lock()
		err := c.armLocked(now)
		c.mu.Unlock()
		if err != nil {
			return sent, err
		}
		n, err := c.Conn.Write(p[sent:])
		sent += n
		if err == nil || !errors.Is(err, os.ErrDeadlineExceeded) {
			return sent, err
		}
		now = time.Now()
		c.mu.Lock()
		expired := !c.deadline.IsZero() && !c.deadline.After(now)
		c.mu.Unlock()
		if expired {
			return sent, err
		}
		// Writing again also finds space that is too little for the kernel to
		// report. A large send buffer takes a slow client minutes to empty.
		if stuck++; n > 0 {
			stuck = 0
		}
		if stuck > stallChecks { // It may have made room during the first.
			zap.S().Infof("Closing the stalled connection of %s: no data taken for %v", c.RemoteAddr(), c.limit)
			if tcp, ok := c.Conn.(*net.TCPConn); ok {
				_ = tcp.SetLinger(0) // Let the kernel drop its buffer as well.
			}
			_ = c.Conn.Close()
			return sent, err
		}
	}
}

// serverBuffer is how much of a response net/http and quic-go can accept
// without sending any of it.
const serverBuffer = 4 << 10

// connActivity is when the client last took data of a response. Small responses
// do not count, because they can remain in the server's buffers.
type connActivity struct{ last atomic.Int64 }

type connActivityKey struct{}

var activityEpoch = time.Now()

func (a *connActivity) touch() {
	if a != nil {
		a.last.Store(int64(time.Since(activityEpoch)))
	}
}

func (a *connActivity) idle() time.Duration {
	if a != nil {
		if last := a.last.Load(); last != 0 {
			return time.Since(activityEpoch) - time.Duration(last)
		}
	}
	return time.Duration(1<<63 - 1)
}

type stallHandler struct {
	next     http.Handler
	limit    time.Duration
	activity *connActivity // nil if the connection's context has it
}

// limitStalls applies ClientStallTimeout to each HTTP/2 and HTTP/3 response.
func (b *Backend) limitStalls(next http.Handler, activity *connActivity) http.Handler {
	if b.ClientStallTimeout <= 0 {
		return next
	}
	return stallHandler{next, b.ClientStallTimeout, activity}
}

func (h stallHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor < 2 {
		h.next.ServeHTTP(w, r)
		return
	}
	if h.activity == nil {
		h.activity, _ = r.Context().Value(connActivityKey{}).(*connActivity)
	}
	s := &stallWriter{ResponseWriter: w, limit: h.limit, activity: h.activity, client: r.RemoteAddr}
	h.next.ServeHTTP(s, r)
	// The server sends the rest once this returns: the end of the body or, over
	// HTTP/3, all of a small response. See also noWriteTimeout.
	if s.timer != nil || r.ProtoMajor == 3 {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(h.limit))
	}
}

// stallWriter ends a response when a write is blocked for limit. The servers'
// own write deadlines cannot do this alone: one that is set while the origin is
// quiet ends the response, too.
type stallWriter struct {
	http.ResponseWriter
	limit    time.Duration
	activity *connActivity
	client   string
	accepted int // bytes since the last activity.touch

	mu    sync.Mutex
	timer *time.Timer // nil before the first write
	since time.Time   // start of the current write; zero if there is none
}

func (w *stallWriter) begin() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.since = time.Now()
	if w.timer == nil {
		w.timer = time.AfterFunc(w.limit, w.expired)
	} else {
		w.timer.Reset(w.limit)
	}
}

// end also waits for expired, which must not use the ResponseWriter after the
// handler has returned.
func (w *stallWriter) end() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.since = time.Time{}
	w.timer.Stop()
}

func (w *stallWriter) expired() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.since.IsZero() || time.Since(w.since) < w.limit {
		return // That write has ended.
	}
	// The servers send responses in order of priority, so a large one can hold
	// up others for long. That is not the client's fault.
	if wait := w.limit/stallChecks - w.activity.idle(); wait > 0 {
		w.timer.Reset(wait)
		return
	}
	zap.S().Infof("Ending a stalled response to %s: no data taken for %v", w.client, w.limit)
	_ = http.NewResponseController(w.ResponseWriter).SetWriteDeadline(aLongTimeAgo)
}

// WriteHeader sends informational responses at once, and over HTTP/3 these are
// subject to flow control, too.
func (w *stallWriter) WriteHeader(code int) {
	if code < 200 {
		w.begin()
		defer w.end()
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *stallWriter) Write(p []byte) (int, error) {
	w.begin()
	defer w.end()
	n, err := w.ResponseWriter.Write(p)
	if w.accepted += n; err == nil && w.accepted > serverBuffer {
		w.accepted = 0
		w.activity.touch()
	}
	return n, err
}

func (w *stallWriter) FlushError() error {
	w.begin()
	defer w.end()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *stallWriter) Flush() { _ = w.FlushError() }

// Unwrap lets http.ResponseController reach the server's writer.
func (w *stallWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// resetStalledLocked ends the streams that have waited for flow-control credit
// for ClientStallTimeout. It returns how many it reset.
func (c *directH2Conn) resetStalledLocked(now time.Time) int {
	if c.nextStall.IsZero() || now.Before(c.nextStall) {
		return 0
	}
	c.nextStall = time.Time{}
	n := 0
	for _, st := range c.streams {
		if st.blockedSince.IsZero() {
			continue
		}
		due := st.blockedSince.Add(c.b.ClientStallTimeout)
		if st.sendWindow > 0 { // It waits for the connection's credit, which others can take.
			if spared := c.connCreditAt.Add(c.b.ClientStallTimeout / stallChecks); spared.After(due) {
				due = spared
			}
		}
		if !now.Before(due) {
			c.resetStreamLocked(st, h2ErrInternal, true) // as net/http does
			n++
		} else if c.nextStall.IsZero() || due.Before(c.nextStall) {
			c.nextStall = due
		}
	}
	return n
}

// blockedLocked records that st has data to send, but no credit.
func (c *directH2Conn) blockedLocked(st *h2Stream) {
	limit := c.b.ClientStallTimeout
	if limit <= 0 || !st.blockedSince.IsZero() {
		return
	}
	st.blockedSince = time.Now()
	if c.nextStall.IsZero() {
		c.nextStall = st.blockedSince.Add(limit)
	}
}
