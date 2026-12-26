package backend

import (
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
)

func writeProxyError(w http.ResponseWriter, r *http.Request, err error) {
	http.Error(w, err.Error(), proxyErrorStatus(r, err))
}

// proxyErrorStatus tells an origin that took too long from one that failed. If
// the client's connection timed out during an upload, the origin was not slow.
func proxyErrorStatus(r *http.Request, err error) int {
	if r != nil && r.Context().Err() != nil {
		return http.StatusBadGateway // The client is gone, maybe after a timeout of its connection.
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
func (b *Backend) serveProxy(w http.ResponseWriter, r *http.Request, reqCtx hooks.RequestCtx, start time.Time) {
	result := hooks.ResponseCtx{ReqCtx: reqCtx}
	withHooks := len(b.hookPlan.Completion) != 0
	// Bind callbacks to this request, leaving the shared proxy and its
	// transport untouched. ModifyResponse runs before the body is copied.
	proxy := *b.ReverseProxy
	proxy.ModifyResponse = func(resp *http.Response) error {
		result.Status = resp.StatusCode
		// Metrics need only status and elapsed time.
		if !withHooks {
			return nil
		}
		result.Headers = resp.Header.Clone()
		// A protocol upgrade requires the original bidirectional stream.
		if resp.StatusCode != http.StatusSwitchingProtocols {
			resp.Body = &observedBody{resp.Body, &result}
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		result.Err = err
		if b.metrics != nil && r.Context().Err() == nil {
			b.metrics.httpErrors.Add(1)
		}
		result.Status = proxyErrorStatus(r, err)
		writeProxyError(w, r, err)
		if withHooks {
			result.Headers = w.Header().Clone()
		}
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
		b.runCompletionHooks(r.Context(), result)
	}()
	if withHooks {
		w = &observedWriter{w, &result}
	}
	proxy.ServeHTTP(w, r)
	finished = true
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
