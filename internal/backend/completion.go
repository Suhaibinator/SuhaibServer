package backend

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
)

// completionSlots limits the completion hooks that run in the background for
// one backend. Beyond it, clients wait for them.
const completionSlots = 1000

// writeProxyError answers a request that the origin did not. The client only
// learns that, because the reason can name internal addresses.
func (b *Backend) writeProxyError(w http.ResponseWriter, r *http.Request, err error) {
	if clientCaused(r, err) && !errors.Is(err, errOtherCancelled) {
		logClientFailure(r, err)
	} else {
		b.logRequestFailure(err, r.Host, r.URL.RequestURI())
	}
	status := proxyErrorStatus(r, err)
	http.Error(w, http.StatusText(status), status)
}

// clientCaused reports whether a request failed without any fault of the origin.
func clientCaused(r *http.Request, err error) bool {
	var upload clientBodyError
	return r.Context().Err() != nil || errors.As(err, &upload) || errors.Is(err, errOtherCancelled) || refusedRequest(err) != 0
}

// refusedRequest returns the status for an error of ReverseProxy or Go's transport
// that says that the request was not sent because of its header, or 0.
func refusedRequest(err error) int {
	var named originError
	if errors.As(err, &named) {
		err = named.error
	}
	switch text := err.Error(); {
	case strings.HasPrefix(text, "client tried to switch to invalid protocol"),
		strings.HasPrefix(text, "http2: invalid Upgrade request header"),    // HTTP/2 only has WebSockets.
		strings.HasPrefix(text, "http2: invalid Connection request header"): // for "Upgrade: chunked"
		return http.StatusBadRequest
	case text == "http2: request header list larger than peer's advertised limit":
		return http.StatusRequestHeaderFieldsTooLarge
	}
	return 0
}

// proxyErrorStatus tells an origin that took too long from one that failed. If
// the client's connection timed out during an upload, the origin was not slow.
func proxyErrorStatus(r *http.Request, err error) int {
	if r != nil && r.Context().Err() != nil {
		if context.Cause(r.Context()) == errUploadStalled {
			return http.StatusRequestTimeout
		}
		return http.StatusBadGateway // The client is gone, maybe after a timeout of its connection.
	}
	if status := refusedRequest(err); status != 0 {
		return status
	}
	var upload clientBodyError
	var ne net.Error
	if !errors.As(err, &upload) && errors.As(err, &ne) && ne.Timeout() {
		return http.StatusGatewayTimeout
	}
	return http.StatusBadGateway
}

// serveProxy runs completion hooks once, even when ReverseProxy aborts a
// partially written response with panic(http.ErrAbortHandler).
func (b *Backend) serveProxy(w http.ResponseWriter, r *http.Request, sent, reqCtx hooks.RequestCtx, start time.Time) {
	result := hooks.ResponseCtx{ReqCtx: reqCtx}
	withHooks := len(b.hookPlan.Completion) != 0
	if withHooks {
		// Reading an upload can change r, even once the request has been answered.
		result.ReqCtx.Req = r.WithContext(r.Context())
	}
	// Bind callbacks to this request, leaving the shared proxy and its
	// transport untouched. ModifyResponse runs before the body is copied.
	proxy := *b.ReverseProxy
	proxy.ModifyResponse = func(resp *http.Response) error {
		result.Status = resp.StatusCode
		watchUpload(r, resp)
		// Metrics need only status and elapsed time.
		if !withHooks {
			return nil
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			resp.Body = &observedBody{resp.Body, &result}
			return nil
		}
		// A protocol upgrade requires the original bidirectional stream, and
		// ReverseProxy writes its header without calling WriteHeader.
		result.Headers = w.Header().Clone()
		for name, values := range resp.Header {
			result.Headers[name] = append(result.Headers[name], values...)
		}
		delete(result.Headers, "Content-Length") // Response.Write leaves these out.
		delete(result.Headers, "Trailer")
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		result.Err = err
		if b.metrics != nil && !clientCaused(r, err) {
			b.metrics.httpErrors.Add(1)
		}
		result.Status = proxyErrorStatus(r, err)
		b.writeProxyError(w, r, err)
	}

	finished := false
	defer func() {
		result.Latency = time.Since(start)
		b.metrics.observeResponse(result)
		if !withHooks {
			return
		}
		if result.Err == nil {
			result.Err = r.Context().Err()
		}
		if !finished && result.Err == nil {
			result.Err = http.ErrAbortHandler
		}
		b.completeRequest(r, sent, result)
	}()
	if withHooks {
		w = &observedWriter{w, &result}
	}
	proxy.ServeHTTP(newOriginWriter(w, r), r)
	finished = true
}

// completeRequest runs the completion hooks in the background, because the
// server only ends a response when its handler returns. The request's context
// ends then as well, so the hooks get one that lasts.
func (b *Backend) completeRequest(r *http.Request, sent hooks.RequestCtx, result hooks.ResponseCtx) {
	b.unfinished.add()
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	stop := context.AfterFunc(b.hookCtx, cancel)
	if b.hookCtx.Err() != nil {
		cancel() // AfterFunc does it in the background, so a hook could start before.
	}
	req := result.ReqCtx.Req.WithContext(ctx)
	req.Trailer = nil
	if upload, ok := r.Body.(*clientBody); !ok || upload.end() {
		req.Trailer = r.Trailer.Clone()
	}
	result.ReqCtx.Req = req
	form := r.MultipartForm
	r.MultipartForm = nil // or its files would be deleted at the end of the request
	run := func() {
		defer b.unfinished.done()
		defer cancel()
		defer stop()
		if form != nil {
			defer func() { _ = form.RemoveAll() }()
		}
		b.runCompletionHooks(ctx, sent, result)
	}
	select {
	case b.hookSlots <- struct{}{}:
		go func() {
			defer func() { <-b.hookSlots }()
			run()
		}()
	default:
		run()
	}
}

// FinishHooks waits for all requests with completion hooks and for these hooks,
// also for requests that Shutdown does not wait for: those on upgraded
// connections, and those whose client has closed an HTTP/2 or HTTP/3 connection.
// Once ctx ends, so does the context of the hooks, even of a request that ends
// later. Until then it stays, because a request can start its hooks at any time.
func (b *Backend) FinishHooks(ctx context.Context) error {
	finished := b.unfinished.wait()
	if finished == nil {
		return nil
	}
	select {
	case <-finished:
		if b.hookCtx.Err() == nil {
			return nil
		}
		// Shutdown has cut them off at the deadline, just before ctx noticed it.
	case <-ctx.Done():
		b.cancelHooks()
	}
	return fmt.Errorf("requests or their completion hooks still running: %w", cmp.Or(ctx.Err(), context.DeadlineExceeded))
}

// requestCount is like a WaitGroup, but it can also rise from zero during a wait.
// The handler of a request can still start after its connection has been closed.
type requestCount struct {
	mu   sync.Mutex
	n    int
	zero chan struct{} // closed when n becomes zero; nil if nobody waits
}

func (c *requestCount) add() {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
}

func (c *requestCount) done() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n--; c.n == 0 && c.zero != nil {
		close(c.zero)
		c.zero = nil
	}
}

// wait returns nil if there is nothing to wait for.
func (c *requestCount) wait() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n > 0 && c.zero == nil {
		c.zero = make(chan struct{})
	}
	return c.zero
}

// Capture the underlying errors before ReverseProxy replaces them with
// ErrAbortHandler. Read and Write run synchronously in the proxy copy loop.
type observedBody struct {
	io.ReadCloser
	result *hooks.ResponseCtx
}

func (b *observedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		b.result.Err = err
	}
	return n, err
}

type observedWriter struct {
	http.ResponseWriter
	result *hooks.ResponseCtx
}

// Unwrap lets http.ResponseController flush or hijack the original writer.
func (w *observedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// WriteHeader notes the header that the client gets, not the one of the origin.
func (w *observedWriter) WriteHeader(status int) {
	if status >= http.StatusOK {
		w.result.Headers = w.Header().Clone()
		// A key without values only keeps the server from adding that header.
		maps.DeleteFunc(w.result.Headers, func(_ string, values []string) bool { return len(values) == 0 })
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *observedWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if w.result.Err == nil {
		if err != nil {
			w.result.Err = err
		} else if n != len(p) {
			w.result.Err = io.ErrShortWrite
		}
	}
	return n, err
}
