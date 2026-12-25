package backend

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/stretchr/testify/assert"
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

func finishHooks(t *testing.T, b *Backend) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := b.FinishHooks(ctx); err != nil {
		t.Fatal(err)
	}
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
	finishHooks(t, b)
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
			finishHooks(t, b)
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
		finishHooks(t, b)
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

func TestCompletionAfterProtocolUpgrade(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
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
		markUpload(r)
		b.serveProxy(w, r, hooks.RequestCtx{}, time.Now())
	}))
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	// Such a request can have a body. Watching it must not hide the stream.
	req, err := http.NewRequestWithContext(ctx, "POST", proxy.URL, strings.NewReader("body"))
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

// Whatever a response is like, the client has all of it before the hooks end.
func TestCompletionHooksDoNotDelayResponse(t *testing.T) {
	origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/small":
			_, _ = io.WriteString(w, "small")
		case "/chunked":
			_, _ = io.WriteString(w, "chu")
			_ = http.NewResponseController(w).Flush()
			_, _ = io.WriteString(w, "nked")
		default:
			panic(http.ErrAbortHandler)
		}
	})
	b := localHTTPBackend(t, config.BackendConfig{Hostname: "one.test", OriginServer: origin.OriginServer, OriginPort: origin.OriginPort})
	routeOneTest(b)
	release := make(chan struct{})
	results := make(chan hooks.ResponseCtx, 9)
	b.hookPlan.Completion = []hooks.ResolvedHook{{Timeout: time.Minute, Registration: hooks.Registration{
		Kind: hooks.OnRequestCompleted,
		Handler: hooks.CompletionHook(func(ctx context.Context, rc hooks.ResponseCtx) error {
			<-release
			// The end of the request does not cancel them either.
			assert.NoError(t, ctx.Err())
			assert.NoError(t, rc.ReqCtx.Req.Context().Err())
			results <- rc
			return nil
		}),
	}}}
	tcp, udp, roots := serveLocalBackend(t, b)
	want := map[string]int{"/small": 200, "/chunked": 200, "/none": 502}
	for proto, client := range clientsOf(t, tcp, udp, roots) {
		for path, status := range want {
			resp, body, err := get(t, client, http.MethodGet, path, nil)
			require.NoError(t, err, "%s %s", proto, path)
			require.Equal(t, status, resp.StatusCode)
			require.Equal(t, map[string]string{"/small": "small", "/chunked": "chunked", "/none": "Bad Gateway\n"}[path], body)
		}
	}
	require.Empty(t, results)
	close(release)
	finishHooks(t, b)
	require.Len(t, results, 9)
	for range 9 {
		rc := <-results
		require.Equal(t, want[rc.ReqCtx.Path], rc.Status)
	}
}

// Slow hooks must not pile up without a limit. Clients wait for further ones.
func TestCompletionHooksInBackgroundAreLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := forwardingBackend(t, func(*http.Request) (*http.Response, error) {
			return &http.Response{Header: make(http.Header), StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		})
		b.hookPlan.Completion = []hooks.ResolvedHook{{Registration: hooks.Registration{Kind: hooks.OnRequestCompleted,
			Handler: hooks.CompletionHook(func(context.Context, hooks.ResponseCtx) error { time.Sleep(time.Second); return nil })}}}
		start := time.Now()
		for range completionSlots {
			b.serveHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://one.test/", nil))
		}
		require.Zero(t, time.Since(start))
		b.serveHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://one.test/", nil))
		require.Equal(t, time.Second, time.Since(start))
	})
}

// It is the server's last chance to wait for hooks. Neither of the ones that
// have started nor of the ones to come may be lost, unless time runs out.
func TestFinishHooks(t *testing.T) {
	const grace = 30 * time.Second
	for _, tc := range []struct {
		name          string
		request, hook time.Duration
		waits, took   time.Duration // FinishHooks, and the hook until its context ended
		want          error
	}{
		{"hook_runs", 0, 5 * time.Second, 5 * time.Second, 5 * time.Second, nil},
		{"request_runs", 10 * time.Second, 5 * time.Second, 15 * time.Second, 5 * time.Second, nil},
		{"slow_hook", 0, time.Hour, grace, grace, context.DeadlineExceeded},
		{"slow_request", time.Minute, time.Hour, grace, 0, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := forwardingBackend(t, func(*http.Request) (*http.Response, error) {
					time.Sleep(tc.request / 2)
					return &http.Response{Header: make(http.Header), StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
				})
				b.hookPlan.Request = []hooks.ResolvedHook{{Registration: hooks.Registration{Kind: hooks.OnRequestReceived,
					Handler: hooks.RequestHook(func(context.Context, hooks.RequestCtx) error { time.Sleep(tc.request / 2); return nil })}}}
				var took time.Duration
				b.hookPlan.Completion = []hooks.ResolvedHook{{Registration: hooks.Registration{Kind: hooks.OnRequestCompleted,
					Handler: hooks.CompletionHook(func(ctx context.Context, _ hooks.ResponseCtx) error {
						start := time.Now()
						select {
						case <-time.After(tc.hook):
						case <-ctx.Done():
						}
						took = time.Since(start)
						return ctx.Err()
					})}}}
				send := func() {
					b.serveHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://one.test/", nil))
				}
				ended, cancel := context.WithCancel(t.Context())
				cancel()
				require.NoError(t, b.FinishHooks(ended), "nothing to wait for")

				go send()
				synctest.Wait()
				ctx, cancel := context.WithTimeout(t.Context(), grace)
				start := time.Now()
				require.ErrorIs(t, b.FinishHooks(ctx), tc.want)
				require.Equal(t, tc.waits, time.Since(start))
				cancel()
				time.Sleep(tc.request)
				synctest.Wait()
				require.Equal(t, tc.took, took)

				// A connection can close before the handler of its last request starts.
				// That hooks were finished before says nothing about its own.
				if tc.want == nil {
					took = 0
					send()
					time.Sleep(tc.hook)
					synctest.Wait()
					require.Equal(t, tc.hook, took)
				}
			})
		})
	}
}
