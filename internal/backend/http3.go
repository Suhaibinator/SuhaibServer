package backend

import (
	"context"
	"io"
	"net/http"
	"time"
)

// HTTP3Handler uses the same request path as TLS over TCP. The connection
// context covers all streams and is cancelled when QUIC closes the session.
func (b *Backend) HTTP3Handler(ctx context.Context) http.Handler {
	if b.metrics != nil {
		b.metrics.activeHTTP.Add(1)
		context.AfterFunc(ctx, func() { b.metrics.activeHTTP.Add(-1) })
	}
	activity := new(connActivity)
	return b.limitStalls(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// quic-go cancels with the reason for which the connection has closed. As in
		// net/http, it has to be context.Canceled: see roundTrip.
		ctx := context.WithValue(context.WithoutCancel(r.Context()), connActivityKey{}, activity)
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(r.Context(), cancel)()
		*r = *r.WithContext(ctx) // The server adds the trailers to this request later.
		b.serveHTTP(w, probeBody(r))
	}), activity)
}

// probeTime is how long Go's transport also waits for the first byte of a body
// of unknown length, if such a method usually has none.
const probeTime = 200 * time.Millisecond

// probeBody finds out whether a request has a body, which quic-go only knows if
// there is a Content-Length. The direct path takes no request that may have one,
// and Go's transport does not send it again when the origin has just closed the
// idle connection. This is for the methods with which it otherwise does.
func probeBody(r *http.Request) *http.Request {
	if r.ContentLength >= 0 || !repeatable(r.Method) {
		return r
	}
	// The probe can go on in the background, and quic-go changes r at the end of
	// the body. So the request goes on as a copy.
	b := &probedBody{ReadCloser: r.Body, from: r, to: r.WithContext(r.Context()), done: make(chan struct{})}
	go func() {
		defer close(b.done)
		b.n, b.err = b.ReadCloser.Read(b.first[:])
	}()
	timer := time.NewTimer(probeTime)
	defer timer.Stop()
	b.to.Body = b
	select {
	case <-b.done:
		if b.n == 0 && b.err == io.EOF && len(r.Trailer) == 0 {
			b.to.Body, b.to.ContentLength = http.NoBody, 0
		}
	case <-timer.C:
	}
	return b.to
}

type probedBody struct {
	io.ReadCloser
	from, to *http.Request

	done  chan struct{} // closed once the fields below are set
	first [1]byte
	n     int
	err   error
}

func (b *probedBody) Read(p []byte) (n int, err error) {
	<-b.done // Close ends the wait.
	switch {
	case b.n > 0 && len(p) > 0:
		n, b.n = copy(p, b.first[:]), 0
	case b.err != nil:
		err = b.err
	default:
		n, err = b.ReadCloser.Read(p)
	}
	if err == io.EOF {
		b.to.Trailer = b.from.Trailer
	}
	return n, err
}
