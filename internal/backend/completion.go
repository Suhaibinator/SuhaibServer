package backend

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"go.uber.org/zap"
)

// completionSlots limits the completion hooks that run in the background for
// one backend. Beyond it, clients wait for them.
const completionSlots = 1000

// writeProxyError answers a request that the origin did not. The client only
// learns that, because the reason can name internal addresses.
func (b *Backend) writeProxyError(w http.ResponseWriter, r *http.Request, err error) {
	var upload clientBodyError
	switch {
	case r.Context().Err() != nil: // The client has gone.
	case errors.As(err, &upload):
		zap.L().Debug("Could not read the request body", zap.String("remoteAddr", r.RemoteAddr), zap.Error(err))
	default:
		b.logRequestFailure(err, r.Host, r.URL.RequestURI())
	}
	status := proxyErrorStatus(err)
	http.Error(w, http.StatusText(status), status)
}

// proxyErrorStatus tells an origin that took too long from one that failed.
func proxyErrorStatus(err error) int {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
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
		result.Status = proxyErrorStatus(err)
		b.writeProxyError(w, r, err)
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
		b.completeRequest(r, result)
	}()
	if withHooks {
		w = &observedWriter{w, &result}
	}
	proxy.ServeHTTP(originWriter{w}, r)
	finished = true
}

// completeRequest runs the completion hooks in the background, because the
// server only ends a response when its handler returns. The request's context
// ends then as well, so the hooks get one that lasts.
func (b *Backend) completeRequest(r *http.Request, result hooks.ResponseCtx) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	stop := context.AfterFunc(b.hookCtx, cancel)
	if req := result.ReqCtx.Req; req != nil {
		result.ReqCtx.Req = req.WithContext(ctx)
	}
	run := func() {
		defer cancel()
		defer stop()
		b.runCompletionHooks(ctx, result)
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

// FinishHooks waits for completion hooks that still run after the last request.
// Once ctx ends, so does the context of all hooks, even of a request that a
// forced shutdown interrupts later.
func (b *Backend) FinishHooks(ctx context.Context) error {
	if len(b.hookPlan.Completion) == 0 {
		return nil
	}
	defer context.AfterFunc(ctx, b.cancelHooks)
	held := 0
	defer func() {
		for range held {
			<-b.hookSlots
		}
	}()
	for held < completionSlots { // All are free once no hook is running.
		select {
		case b.hookSlots <- struct{}{}:
			held++
		case <-ctx.Done():
			if len(b.hookSlots) == held {
				continue // None is running.
			}
			return fmt.Errorf("completion hooks still running: %w", ctx.Err())
		}
	}
	return nil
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
