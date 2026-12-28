package backend

import (
	"bufio"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/proxy_router"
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
//
// For the other direction, uploadLimit watches request bodies of a known length,
// whichever server they come from.
//
// Clients can take in megabytes and then work through these for a long time before
// they read from the socket again or grant more credit. HTTP/2 and HTTP/3 clients
// do that, and so do proxies that buffer responses, over HTTP/1.1 as well. So a slow
// client can read all the time and seem to be stalled. The limits for responses
// therefore allow time to read what the client has been sent. An upload can only
// lack credit for that long if the client is very slow.

// stallChecks is how often progress is checked within ClientStallTimeout.
const stallChecks = 10

const (
	// minReadRate is how many bytes a client should read per second at least.
	minReadRate = 8 << 10
	// maxReadExtension limits the time for unread data to a multiple of
	// ClientStallTimeout.
	maxReadExtension = 6
)

// stallLimit is how long a client may take nothing if it has yet to read up to
// unread bytes of what it was sent.
func stallLimit(limit time.Duration, unread int64) time.Duration {
	extra := time.Duration(min(unread, 1<<40)/minReadRate) * time.Second
	if extra/maxReadExtension > limit {
		extra = maxReadExtension * limit
	}
	return limit + min(extra, math.MaxInt64-limit)
}

// closingBytes is more than GOAWAY, close_notify and FIN take. A client that is
// gone never acknowledges them, so stallConn does not wait for them alone.
const closingBytes = 256

// noWriteTimeout never passes, but gives each HTTP/2 stream of net/http a timer
// that ends with the stream. Without one, a deadline that stallHandler sets
// just as the stream ends starts a timer for a closed stream. That would keep
// the connection in memory and reset the stream long after its response.
const noWriteTimeout = 100 * 365 * 24 * time.Hour

// stallConn closes the client's connection if a write makes no progress for
// limit. It keeps to earlier write deadlines set by crypto/tls and the servers.
// It relies on being able to go on after a write deadline, as Unix allows.
//
// The send buffer can hold megabytes that a slow client has yet to receive when
// the servers close a connection, for example an idle one. An HTTP/2 client also
// sends WINDOW_UPDATE as it reads. The kernel answers that with a reset if the
// socket is closed, and the rest is lost. So Close then ends only the sending
// side, and finish closes the socket.
type stallConn struct {
	net.Conn
	limit time.Duration
	sent  atomic.Int64 // bytes written to the socket

	mu       sync.Mutex
	deadline time.Time     // set through SetWriteDeadline; zero if none
	check    time.Duration // when Write next looks for progress
	unsent   bool          // Close has left the socket to finish
	finished bool          // finish has been called

	// From the last check in Write, which crypto/tls does not call concurrently.
	movedAt time.Time // when the client had last taken data
	seen    int64     // how much it had taken

	closed atomic.Bool // set under mu
}

func (c *stallConn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.Conn.Read(p)
	if err != nil && c.closed.Load() {
		err = net.ErrClosed
	}
	return n, err
}

// stallConnOf returns the stallConn under a connection from replayConn, or nil.
func stallConnOf(conn net.Conn) *stallConn {
	if pc, ok := conn.(*proxy_router.PeekedConn); ok {
		c, _ := pc.Conn.(*stallConn)
		return c
	}
	return nil
}

// taken is how much the client's system has received. What the kernel still holds
// has not reached it, but only Linux tells how much that is.
func (c *stallConn) taken() int64 {
	return c.sent.Load() - int64(unsentBytes(c.Conn))
}

// Close does not wait. Whoever serves the connection must call finish.
func (c *stallConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Swap(true) {
		return net.ErrClosed
	}
	tcp, ok := c.Conn.(*net.TCPConn)
	if !ok || c.finished || unsentBytes(tcp) <= closingBytes || tcp.CloseWrite() != nil {
		return c.Conn.Close()
	}
	c.unsent = true
	return tcp.SetDeadline(aLongTimeAgo) // ends reads and writes in progress
}

// finish waits after Close until the client has received everything. It gives up
// when ctx ends or when the client takes no data for too long.
func (c *stallConn) finish(ctx context.Context) {
	c.mu.Lock()
	c.finished = true // A later Close closes the socket itself.
	unsent := c.unsent
	c.mu.Unlock()
	if !unsent {
		return
	}
	defer c.Conn.Close()
	defer context.AfterFunc(ctx, func() { _ = c.Conn.Close() })()
	discard := make([]byte, 4<<10)
	left, moved := unsentBytes(c.Conn), time.Now()
	for {
		_ = c.Conn.SetReadDeadline(time.Now().Add(min(time.Second, c.limit/stallChecks)))
		var err error
		for err == nil {
			_, err = c.Conn.Read(discard)
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			return // Nothing more arrives that could cause a reset.
		}
		n := unsentBytes(c.Conn)
		if n == 0 {
			return
		}
		if n < left {
			left, moved = n, time.Now()
		} else if time.Since(moved) >= stallLimit(c.limit, c.taken()) {
			c.drop()
			return
		}
	}
}

// closeAfterHandshakeError closes the socket at once. The client has not finished
// the TLS handshake, so what it has yet to receive is of no use to it.
func closeAfterHandshakeError(conn net.Conn) {
	if c := stallConnOf(conn); c != nil {
		_ = c.Conn.Close()
	}
}

// drop closes the socket of a client that takes no data.
func (c *stallConn) drop() {
	zap.L().Info("Closing a stalled connection that takes no data",
		zap.Stringer("remoteAddr", c.RemoteAddr()), zap.Duration("limit", c.limit))
	if tcp, ok := c.Conn.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0) // Let the kernel drop its buffer as well.
	}
	_ = c.Conn.Close()
}

func (c *stallConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *stallConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.Conn.SetReadDeadline(t)
}

func (c *stallConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	c.deadline = t
	return c.armLocked(time.Now())
}

// armLocked makes a blocked write return in time for the next check.
func (c *stallConn) armLocked(now time.Time) error {
	next := now.Add(c.check)
	if !c.deadline.IsZero() && c.deadline.Before(next) {
		next = c.deadline
	}
	return c.Conn.SetWriteDeadline(next)
}

func (c *stallConn) Write(p []byte) (int, error) {
	interval := c.limit / stallChecks
	check, now := interval, time.Now()
	sent, moved := 0, now
	taken := int64(math.MaxInt64) // The first check has nothing to compare with.
	if !c.movedAt.IsZero() {
		// The kernel can accept data without the client taking any, for example
		// when it enlarges the send buffer. So the time goes on until a check
		// finds that the client has taken something.
		moved, taken = c.movedAt, c.seen
	}
	for {
		c.mu.Lock()
		c.check = check
		err := c.armLocked(now)
		c.mu.Unlock()
		if err != nil {
			return sent, err
		}
		n, err := c.Conn.Write(p[sent:])
		sent += n
		c.sent.Add(int64(n))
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
		// A slow client takes minutes to empty a large send buffer. The kernel
		// does not report small amounts of space, which only another write finds,
		// and if memory for TCP is short, it accepts nothing before half of the
		// buffer is empty. So go by what the client has received.
		before := taken
		taken = c.taken()
		if taken > before {
			moved = now
		}
		// It may have received something just before the first check.
		left := stallLimit(c.limit, taken) + interval - now.Sub(moved)
		if left <= 0 {
			c.drop()
			return sent, err
		}
		c.movedAt, c.seen = moved, taken
		check = min(interval, left)
	}
}

// serverBuffer is how much of a response net/http and quic-go can accept
// without sending any of it.
const serverBuffer = 4 << 10

// connActivity tells how the responses of a connection fare, for the others on it.
// last is when the client last took data of one. Small responses do not count,
// because they can remain in the server's buffers.
type connActivity struct {
	last       atomic.Int64
	large      atomic.Int32 // responses in progress of more than serverBuffer
	lastUpload atomic.Int64 // when the client last sent some of a request body
	unread     atomic.Int32 // request bodies that nothing reads at the moment
}

type connActivityKey struct{}

var activityEpoch = time.Now()

func (a *connActivity) touch() {
	if a != nil {
		a.last.Store(int64(time.Since(activityEpoch)))
	}
}

func (a *connActivity) touchUpload() {
	a.lastUpload.Store(int64(time.Since(activityEpoch)))
}

func (a *connActivity) idle() time.Duration {
	if a == nil {
		return math.MaxInt64
	}
	return since(&a.last)
}

func since(last *atomic.Int64) time.Duration {
	if t := last.Load(); t != 0 {
		return time.Since(activityEpoch) - time.Duration(t)
	}
	return math.MaxInt64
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
	if r.ProtoMajor == 3 {
		ctx, cancel := context.WithCancel(context.WithValue(r.Context(), connActivityKey{}, h.activity))
		defer cancel()
		s.cancel = cancel
		*r = *r.WithContext(ctx) // The server adds the trailers to this request later.
	}
	defer s.leave()
	h.next.ServeHTTP(s, r)
	s.leave()
	// The server sends the rest once this returns: the end of the body or, over
	// HTTP/3, all of a small response. See also noWriteTimeout.
	if s.ended || s.timer == nil && r.ProtoMajor == 2 {
		return
	}
	wait := stallLimit(h.limit, s.sent)
	if h.activity != nil && h.activity.large.Load() > 0 {
		// Large responses may go first. A flush waits for as long as these move.
		// Over HTTP/2, the end of the stream then needs no more credit from the
		// client. Over HTTP/3, trailers do, and they can have to wait as well.
		if s.FlushError() != nil || r.ProtoMajor == 2 {
			return
		}
		wait = stallLimit(h.limit, math.MaxInt64)
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(wait))
}

// stallWriter ends a response when a write is blocked for limit. The servers'
// own write deadlines cannot do this alone: one that is set while the origin is
// quiet ends the response, too.
type stallWriter struct {
	http.ResponseWriter
	limit    time.Duration
	activity *connActivity
	client   string
	cancel   func() // ends the request, or nil if the server does when a write fails
	accepted int    // bytes since the last activity.touch
	sent     int64  // body bytes; the servers do not tell how many were read
	large    bool   // counted in activity.large

	mu    sync.Mutex
	timer *time.Timer // nil before the first write
	due   time.Time   // when the current write is stalled; zero if there is none
	ended bool        // by expired
}

func (w *stallWriter) begin() {
	w.mu.Lock()
	defer w.mu.Unlock()
	limit := stallLimit(w.limit, w.sent)
	w.due = time.Now().Add(limit)
	if w.timer == nil {
		w.timer = time.AfterFunc(limit, w.expired)
	} else {
		w.timer.Reset(limit)
	}
}

// end also waits for expired, which must not use the ResponseWriter after the
// handler has returned.
func (w *stallWriter) end() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.due = time.Time{}
	w.timer.Stop()
}

func (w *stallWriter) expired() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.due.IsZero() || time.Now().Before(w.due) {
		return // That write has ended.
	}
	// The servers send responses in order of priority, so a large one can hold
	// up others for long. That is not the client's fault.
	if wait := w.limit/stallChecks - w.activity.idle(); wait > 0 {
		w.timer.Reset(wait)
		return
	}
	w.ended = true
	zap.L().Info("Ending a stalled response that takes no data",
		zap.String("remoteAddr", w.client), zap.Duration("limit", w.limit))
	_ = http.NewResponseController(w.ResponseWriter).SetWriteDeadline(aLongTimeAgo)
	// ReverseProxy ignores that a flush fails and goes on to wait for the origin.
	if w.cancel != nil {
		w.cancel()
	}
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
	if !w.large && w.activity != nil && w.sent+int64(len(p)) > serverBuffer {
		w.large = true
		w.activity.large.Add(1)
	}
	w.begin()
	defer w.end()
	n, err := w.ResponseWriter.Write(p)
	w.sent += int64(n)
	if w.accepted += n; err == nil && w.accepted > serverBuffer {
		w.accepted = 0
		w.activity.touch()
	}
	return n, err
}

// leave ends what others know of this response.
func (w *stallWriter) leave() {
	if w.large {
		w.large = false
		w.activity.large.Add(-1)
	}
}

func (w *stallWriter) FlushError() error {
	w.begin()
	defer w.end()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *stallWriter) Flush() { _ = w.FlushError() }

// Unwrap lets http.ResponseController reach the server's writer.
func (w *stallWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

var errUploadStalled = errors.New("the client has stopped sending the request body")

// uploadLimit ends an upload if the client sends none of it for limit. It would
// hold a connection to the origin for as long as the client likes otherwise.
//
// Only bodies of a known length have this limit. Others can be streams, such as
// those of gRPC, and may have nothing to send for any time. Over HTTP/2 and
// HTTP/3, these still count as activity for the others on their connection.
type uploadLimit struct {
	io.ReadCloser
	limit    time.Duration // zero if there is none
	activity *connActivity // of the connection
	client   string
	cancel   context.CancelCauseFunc // ends the request; nil without limit
	h1       http.ResponseWriter     // nil for other versions

	mu     sync.Mutex
	rest   int64       // what the client has yet to send, if that is known
	timer  *time.Timer // nil without limit
	due    time.Time   // when the current Read is stalled; zero if there is none
	ended  bool        // by expired
	unread bool        // counted in activity.unread
	left   bool        // The handler has returned.

	// Only for HTTP/1.1: see serverCall.
	calls    int           // in progress
	deadline time.Duration // for these calls; zero if there is none
	begun    bool          // by the first Read
	closed   bool
	over     bool // The server reads no more of the body.

	// Only for uploadWriter.
	written  int
	answered bool // The header of the response is on its way.
}

// limitUpload applies ClientStallTimeout to the body of r. The handler must use
// the writer and call the function that it returns at its end.
func (b *Backend) limitUpload(w http.ResponseWriter, r *http.Request) (_ http.ResponseWriter, leave func()) {
	known := r.ContentLength > 0
	if !known && r.ProtoMajor == 1 {
		return w, func() {}
	}
	l := &uploadLimit{ReadCloser: r.Body, client: r.RemoteAddr, rest: r.ContentLength}
	if l.activity, _ = r.Context().Value(connActivityKey{}).(*connActivity); l.activity == nil {
		l.activity = new(connActivity)
	}
	if known {
		var ctx context.Context
		ctx, l.cancel = context.WithCancelCause(r.Context())
		*r = *r.WithContext(ctx) // The server adds the trailers to this request later.
		l.limit = b.ClientStallTimeout
		l.timer = time.AfterFunc(l.limit, l.expired)
		l.timer.Stop()
	}
	l.setUnread(true)
	r.Body = l
	if r.ProtoMajor == 1 {
		l.h1 = w
		w = (*uploadWriter)(l)
	}
	return w, l.leave
}

// setUnread notes whether the client may be waiting for the proxy, not the other
// way round. Its data then uses up credit that all uploads of a connection share,
// so for the others the client could not send anything until now.
func (l *uploadLimit) setUnread(unread bool) {
	if l.unread == unread || unread && l.left {
		return
	}
	l.unread = unread
	if unread {
		l.activity.unread.Add(1)
	} else {
		l.activity.touchUpload() // first: see expired
		l.activity.unread.Add(-1)
	}
}

func (l *uploadLimit) Read(p []byte) (int, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return 0, http.ErrBodyReadAfterClose
	}
	l.begun = true
	l.setUnread(false)
	if l.limit > 0 {
		l.due = time.Now().Add(l.limit)
		l.timer.Reset(l.limit)
	}
	l.mu.Unlock()
	n, err := l.ReadCloser.Read(p)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.limit > 0 {
		l.due = time.Time{}
		l.timer.Stop()
	}
	if l.ended {
		if l.rest == 0 {
			return n, io.EOF
		}
		return n, errUploadStalled
	}
	if n > 0 {
		l.rest -= int64(n)
		l.activity.touchUpload()
	}
	if err == nil {
		l.setUnread(true)
		if n > 0 && l.deadline > 0 && !l.left {
			// The call may have to wait for one more Read, which gets its full time.
			_ = http.NewResponseController(l.h1).SetReadDeadline(time.Now().Add(l.deadline))
		}
	} else if err == io.EOF {
		l.over = true
	}
	return n, err
}

func (l *uploadLimit) expired() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.due.IsZero() || time.Now().Before(l.due) || l.left {
		return // The Read has ended, or the server ends it.
	}
	// The client may send its uploads one after another, or it may have to wait
	// because an origin does not take another one.
	unread := l.activity.unread.Load() > 0
	wait := l.limit - since(&l.activity.lastUpload)
	if unread {
		wait = max(wait, l.limit/stallChecks)
	}
	if wait > 0 {
		l.timer.Reset(wait)
		return
	}
	l.ended = true
	if l.rest > 0 {
		zap.L().Info("Ending a stalled upload that sends no data",
			zap.String("remoteAddr", l.client), zap.Duration("limit", l.limit))
		l.cancel(errUploadStalled) // before the server does it because of the failed Read
	} // Otherwise only the end of the HTTP/2 or HTTP/3 stream is missing: see Read.
	if l.h1 == nil {
		_ = l.ReadCloser.Close() // ends the Read
		return
	}
	// The connection is of no further use. Its server waits for a Read in progress
	// before it is done with the request.
	_ = http.NewResponseController(l.h1).SetReadDeadline(aLongTimeAgo)
}

func (l *uploadLimit) leave() {
	if l.h1 != nil {
		// The server now ends the request. After that it sets a deadline of its own.
		limit := l.limit
		if l.answered {
			limit = stallLimit(limit, math.MaxInt64) // The rest of the response goes first.
		}
		l.serverCall(limit)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.left = true
	l.setUnread(false)
	if l.cancel != nil {
		l.cancel(nil)
	}
}

// serverCall starts a call in which net/http's HTTP/1.1 server may read from the
// client by itself. It reads up to 256 KB of the rest of a body when the body is
// closed and before it sends the header of a response, and it holds up the
// response and the connection to the origin until then. This has to end as well.
func (l *uploadLimit) serverCall(limit time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	if !l.over && !l.ended && !l.left {
		l.deadline = limit
		_ = http.NewResponseController(l.h1).SetReadDeadline(time.Now().Add(limit))
	}
}

func (l *uploadLimit) serverCallDone() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.calls--; l.calls == 0 && l.deadline > 0 && !l.ended {
		// The server goes on reading after the end of a body, to notice a client that
		// disconnects. This has no limit.
		l.deadline = 0
		_ = http.NewResponseController(l.h1).SetReadDeadline(time.Time{})
	}
}

func (l *uploadLimit) Close() error {
	if l.h1 == nil {
		return l.ReadCloser.Close()
	}
	l.mu.Lock()
	l.closed = true
	begun := l.begun
	l.mu.Unlock()
	if !begun {
		// The client may wait for "100 Continue". The server knows about that and
		// closes the body at the end of the request.
		return nil
	}
	l.serverCall(l.limit)
	defer l.serverCallDone()
	err := l.ReadCloser.Close()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.over = true
	return err
}

// uploadWriter is the ResponseWriter for an HTTP/1.1 request with an uploadLimit.
type uploadWriter uploadLimit

func (w *uploadWriter) Header() http.Header { return w.h1.Header() }

func (w *uploadWriter) WriteHeader(status int) { w.h1.WriteHeader(status) }

// maxHeldResponse is up to which size net/http holds back a response to find out
// its length. It sends the header with the first byte beyond that.
const maxHeldResponse = 2048

func (w *uploadWriter) Write(p []byte) (int, error) {
	w.written += len(p)
	if w.written > maxHeldResponse && !w.answered {
		w.mu.Lock()
		over := w.over
		w.mu.Unlock()
		if !over {
			_ = w.FlushError() // Write returns the error as well.
		}
	}
	return w.h1.Write(p)
}

// FlushError is a serverCall only for the header. After that, the server does not
// read from the client. What it sends can wait for longer than the limit while the
// client pauses its download, but goes on with its upload: see stallLimit.
func (w *uploadWriter) FlushError() error {
	if !w.answered {
		w.answered = true
		l := (*uploadLimit)(w)
		l.serverCall(l.limit)
		defer l.serverCallDone()
	}
	return http.NewResponseController(w.h1).Flush()
}

func (w *uploadWriter) Flush() { _ = w.FlushError() }

// Hijack leaves the deadlines to whoever takes over the connection.
func (w *uploadWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.mu.Lock()
	w.calls++
	w.over = true
	w.mu.Unlock()
	return http.NewResponseController(w.h1).Hijack()
}

// Unwrap lets http.ResponseController reach the server's writer.
func (w *uploadWriter) Unwrap() http.ResponseWriter { return w.h1 }

// resetStalledLocked ends the streams that have waited too long for flow-control
// credit. It returns how many it reset.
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
		if st.sendWindow() > 0 && c.connSendWindow > 0 {
			st.blockedSince = now // It has credit, but waits for its turn.
		}
		if now.Before(c.stallDueLocked(st)) {
			c.scheduleStallLocked(st)
			continue
		}
		c.resetStreamLocked(st, h2ErrInternal, true) // as net/http does
		n++
	}
	return n
}

// stallDueLocked returns when st, which waits for credit, counts as stalled. The
// client may have to read the data of other streams first. Its credit does not tell
// how much it has read, because it can also grant some to enlarge its windows. So
// all that it was sent counts.
func (c *directH2Conn) stallDueLocked(st *h2Stream) time.Time {
	limit := c.b.ClientStallTimeout
	since := st.blockedSince
	if st.sendWindow() > 0 { // It waits for the connection's credit, which others can take.
		if spared := c.connCreditAt.Add(limit/stallChecks - limit); spared.After(since) {
			since = spared
		}
	}
	return since.Add(stallLimit(limit, c.sent))
}

// scheduleStallLocked has the monitor look for stalled streams in time for st.
func (c *directH2Conn) scheduleStallLocked(st *h2Stream) {
	if due := c.stallDueLocked(st); c.nextStall.IsZero() || due.Before(c.nextStall) {
		c.nextStall = due
	}
}

// blockedLocked records that st has data to send, but no credit.
func (c *directH2Conn) blockedLocked(st *h2Stream) {
	if c.b.ClientStallTimeout <= 0 || !st.blockedSince.IsZero() {
		return
	}
	st.blockedSince = time.Now()
	c.scheduleStallLocked(st)
}
