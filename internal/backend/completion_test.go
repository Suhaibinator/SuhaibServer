package backend

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

func completionBackend(t *testing.T, origin *httptest.Server) (*Backend, <-chan hooks.ResponseCtx) {
	t.Helper()
	host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan hooks.ResponseCtx, 2)
	plan := config.BackendHookPlan{Completion: []hooks.ResolvedHook{{
		Registration: hooks.Registration{
			Name: "observer",
			Kind: hooks.OnRequestCompleted,
			Handler: hooks.CompletionHook(func(_ context.Context, result hooks.ResponseCtx) error {
				results <- result
				return nil
			}),
		},
	}}}
	b, err := NewBackendFromConfig(config.BackendConfig{OriginServer: host, OriginPort: port}, plan)
	if err != nil {
		t.Fatal(err)
	}
	return b, results
}

func TestCompletionWaitsForStream(t *testing.T) {
	release := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Result", "stream")
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		select {
		case <-release:
			io.WriteString(w, "last")
		case <-r.Context().Done():
		}
	}))
	defer origin.Close()
	b, results := completionBackend(t, origin)
	start := time.Now()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.serveProxy(w, r, b.buildRequestContext(r, "", nil), start)
	}))
	defer proxy.Close()
	client := proxy.Client()
	client.Timeout = 5 * time.Second
	resp, err := client.Get(proxy.URL + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	first := make([]byte, len("first"))
	if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "first" {
		t.Fatalf("first chunk = %q, err = %v", first, err)
	}
	select {
	case <-results:
		t.Fatal("completion fired before the origin finished streaming")
	default:
	}
	minimum := time.Since(start)
	close(release)
	last, err := io.ReadAll(resp.Body)
	if err != nil || string(last) != "last" {
		t.Fatalf("last chunk = %q, err = %v", last, err)
	}
	select {
	case result := <-results:
		if result.Status != http.StatusCreated || result.Headers.Get("X-Result") != "stream" ||
			result.ReqCtx.Path != "/stream" || result.Err != nil || result.Latency < minimum {
			t.Fatalf("unexpected completion: %+v", result)
		}
	default:
		t.Fatal("no completion")
	}
	if len(results) != 0 {
		t.Fatal("duplicate completion")
	}
}

type failingResponseWriter struct{ *httptest.ResponseRecorder }

func (failingResponseWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestCompletionReportsInterruptedTransfers(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"origin short read", io.ErrUnexpectedEOF},
		{"client write failure", io.ErrClosedPipe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.want == io.ErrUnexpectedEOF {
					w.Header().Set("Content-Length", "100")
				}
				w.Header().Set("X-Result", "partial")
				io.WriteString(w, "body")
			}))
			defer origin.Close()
			b, results := completionBackend(t, origin)
			var w http.ResponseWriter = httptest.NewRecorder()
			if tc.want == io.ErrClosedPipe {
				w = failingResponseWriter{httptest.NewRecorder()}
			}
			// Exercise the abort behavior ReverseProxy uses under net/http.
			ctx := context.WithValue(t.Context(), http.ServerContextKey, &http.Server{})
			req := httptest.NewRequestWithContext(ctx, "GET", "/", nil)
			func() {
				defer func() {
					if got := recover(); got != http.ErrAbortHandler {
						t.Fatalf("expected proxy abort, got %v", got)
					}
				}()
				b.serveProxy(w, req, hooks.RequestCtx{}, time.Now())
			}()
			if len(results) != 1 {
				t.Fatalf("got %d completions, want 1", len(results))
			}
			got := <-results
			if got.Status != http.StatusOK || got.Headers.Get("X-Result") != "partial" || !errors.Is(got.Err, tc.want) {
				t.Fatalf("unexpected completion: %+v", got)
			}
		})
	}
}

func TestCompletionReportsOriginErrorsAndCancellation(t *testing.T) {
	origin := httptest.NewServer(http.NotFoundHandler())
	b, results := completionBackend(t, origin)
	origin.Close()
	for _, cancelled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		if cancelled {
			cancel()
		}
		req := httptest.NewRequestWithContext(ctx, "GET", "/", nil)
		w := httptest.NewRecorder()
		b.serveProxy(w, req, hooks.RequestCtx{}, time.Now())
		cancel()
		if len(results) != 1 {
			t.Fatalf("got %d completions, want 1", len(results))
		}
		got := <-results
		if got.Status != http.StatusBadGateway || w.Code != got.Status || got.Err == nil ||
			got.Headers.Get("Content-Type") == "" || errors.Is(got.Err, context.Canceled) != cancelled {
			t.Fatalf("unexpected completion: %+v", got)
		}
	}
}

// If the connection of an HTTP/3 client times out, that is why the request's context
// ends, and the transport returns it. The origin was not slow.
func TestCompletionAfterClientTimeout(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	origin := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		cancel(&quic.IdleTimeoutError{})
		<-r.Context().Done()
	}))
	defer origin.Close()
	b, results := completionBackend(t, origin)
	b.serveProxy(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, "GET", "/", nil), hooks.RequestCtx{}, time.Now())
	got := <-results
	var timeout net.Error
	require.ErrorAs(t, got.Err, &timeout)
	require.True(t, timeout.Timeout())
	require.Equal(t, http.StatusBadGateway, got.Status)
}

func TestCompletionAfterProtocolUpgrade(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		_, _ = io.CopyN(conn, rw, 4)
	}))
	defer origin.Close()
	b, results := completionBackend(t, origin)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.serveProxy(w, r, hooks.RequestCtx{}, time.Now())
	}))
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", proxy.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "echo")
	resp, err := proxy.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	stream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("failed upgrade: %s", resp.Status)
	}
	if len(results) != 0 {
		t.Fatal("completion fired at upgrade")
	}
	if _, err := io.WriteString(stream, "ping"); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(stream, reply); err != nil || string(reply) != "ping" {
		t.Fatalf("echo = %q, err = %v", reply, err)
	}
	stream.Close()
	select {
	case got := <-results:
		if got.Status != http.StatusSwitchingProtocols || got.Err != nil {
			t.Fatalf("unexpected completion: %+v", got)
		}
	case <-ctx.Done():
		t.Fatal("no completion after upgrade closed")
	}
}
