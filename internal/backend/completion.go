package backend

import (
	"io"
	"net/http"
	"time"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
)

// serveProxy runs completion hooks once, even when ReverseProxy aborts a
// partially written response with panic(http.ErrAbortHandler).
func (b *Backend) serveProxy(w http.ResponseWriter, r *http.Request, reqCtx hooks.RequestCtx, start time.Time) {
	result := hooks.ResponseCtx{ReqCtx: reqCtx}
	// Bind callbacks to this request, leaving the shared proxy and its
	// transport untouched. ModifyResponse runs before the body is copied.
	proxy := *b.ReverseProxy
	proxy.ModifyResponse = func(resp *http.Response) error {
		result.Status = resp.StatusCode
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
		result.Status = http.StatusBadGateway
		http.Error(w, err.Error(), result.Status)
		result.Headers = w.Header().Clone()
	}

	finished := false
	defer func() {
		result.Latency = time.Since(start)
		if result.Err == nil {
			result.Err = r.Context().Err()
		}
		if !finished && result.Err == nil {
			result.Err = http.ErrAbortHandler
		}
		b.metrics.observeResponse(result)
		b.runCompletionHooks(r.Context(), result)
	}()
	proxy.ServeHTTP(&observedWriter{w, &result}, r)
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
