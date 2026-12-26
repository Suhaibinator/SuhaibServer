package backend

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/internal/proxy_router"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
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
		rc := b.buildRequestContext(r, "", nil)
		b.serveProxy(w, r, rc, rc, start)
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
				b.serveProxy(w, req, hooks.RequestCtx{}, hooks.RequestCtx{}, time.Now())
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
		b.serveProxy(w, req, hooks.RequestCtx{}, hooks.RequestCtx{}, time.Now())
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
	b.serveProxy(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, "GET", "/", nil), hooks.RequestCtx{}, hooks.RequestCtx{}, time.Now())
	got := <-results
	var timeout net.Error
	require.ErrorAs(t, got.Err, &timeout)
	require.True(t, timeout.Timeout())
	require.Equal(t, http.StatusBadGateway, got.Status)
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
		b.serveProxy(w, r, hooks.RequestCtx{}, hooks.RequestCtx{}, time.Now())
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

// lateTrailer is an upload that ends just as the proxy is done with the request.
// Over HTTP/3, reading the end then writes to the request.
type lateTrailer struct {
	r               *http.Request
	reading, closed chan struct{}
}

func (b *lateTrailer) Read([]byte) (int, error) {
	close(b.reading)
	<-b.closed
	b.r.Trailer = http.Header{"X-Sum": {"1"}}
	return 0, io.EOF
}

func (b *lateTrailer) Close() error {
	close(b.closed)
	return nil
}

func TestCompletionHooksShareNoRequest(t *testing.T) { // for the race detector
	reading := make(chan struct{})
	b := forwardingBackend(t, func(r *http.Request) (*http.Response, error) {
		go func() { _, _ = io.Copy(io.Discard, r.Body) }()
		<-reading
		return &http.Response{Header: make(http.Header), StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
	b.hookPlan.Completion = []hooks.ResolvedHook{{Registration: hooks.Registration{Kind: hooks.OnRequestCompleted,
		Handler: hooks.CompletionHook(func(_ context.Context, rc hooks.ResponseCtx) error {
			_ = rc.ReqCtx.Req.Clone(t.Context())
			return nil
		})}}}
	r := httptest.NewRequest(http.MethodPost, "https://one.test/", nil)
	r.Body, r.ContentLength = &lateTrailer{r, reading, make(chan struct{})}, -1
	b.serveHTTP(httptest.NewRecorder(), r)
	finishHooks(t, b)
}

func TestCompletionHookSeesTrailers(t *testing.T) {
	started := make(chan struct{}, 1)
	origin := localOrigin(t, func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadFull(r.Body, make([]byte, 4))
		started <- struct{}{}
		_, _ = io.Copy(io.Discard, r.Body)
	})
	for path, b := range uploadPaths(t, origin) {
		routeOneTest(b)
		b.ClientStallTimeout = time.Minute // replaces the context of HTTP/3 requests
		completed := observeUploads(b)
		tcp, udp, roots := serveLocalBackend(t, b)
		for proto, client := range clientsOf(t, tcp, udp, roots) {
			t.Run(path+"/"+proto, func(t *testing.T) {
				for _, complete := range []bool{true, false} {
					body, upload := io.Pipe()
					r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://one.test/", body)
					require.NoError(t, err)
					r.Trailer = http.Header{"X-Sum": {"1"}}
					done := make(chan struct{})
					go func() {
						defer close(done)
						if resp, err := client.RoundTrip(r); err == nil {
							resp.Body.Close()
						}
					}()
					_, err = io.WriteString(upload, "body")
					require.NoError(t, err)
					<-started
					var want http.Header
					if complete {
						want = r.Trailer
						upload.Close()
					} else {
						_ = upload.CloseWithError(errors.New("gave up"))
					}
					<-done
					require.Equal(t, want, (<-completed).ReqCtx.Req.Trailer, "complete: %t", complete)
				}
			})
		}
	}
}

// Go's transport and ReverseProxy refuse such requests without asking the origin, so
// they must not count as its failures.
func TestRequestThatCannotBeForwarded(t *testing.T) {
	origin := localOrigin(t, func(http.ResponseWriter, *http.Request) { t.Error("the origin got a request") })
	for path, b := range uploadPaths(t, origin) {
		routeOneTest(b)
		if b.origins != nil {
			warmOrigins(b.origins.fallback)
		}
		tcp, _, roots := serveLocalBackend(t, b)
		check := func(t *testing.T, status int) {
			require.Equal(t, http.StatusBadRequest, status)
			if b.origins != nil {
				pool := b.origins.fallback
				pool.mu.Lock()
				defer pool.mu.Unlock()
				require.True(t, pool.members[0].healthy, "the origin is set aside")
			}
		}
		for name, request := range map[string]string{
			"connect": "CONNECT /x HTTP/1.1\r\nHost: one.test\r\n\r\n",
			"trailer": "POST / HTTP/1.1\r\nHost: one.test\r\nTrailer: a b\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		} {
			t.Run(path+"/h1/"+name, func(t *testing.T) {
				conn := dialDirectH1TLS(t, tcp, roots, "http/1.1")
				_, err := io.WriteString(conn, request)
				require.NoError(t, err)
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				require.NoError(t, err)
				check(t, resp.StatusCode)
			})
		}
		h2 := newRawH2Client(t, tcp, roots)
		for name, fields := range map[string][][2]string{
			"method":  h2Req("GE T", "/"),
			"trailer": h2Req("GET", "/", [2]string{"trailer", "a b"}),
		} {
			t.Run(path+"/h2/"+name, func(t *testing.T) {
				check(t, h2.wait(h2.getBlock(appendLiterals(nil, fields))).status)
			})
		}
	}
}

// The same goes for what only shows once the origin is known, and for clients of
// Go's HTTP/2 server and quic-go, which let through more than its HTTP/1.1 server.
func TestRequestRefusedByTransport(t *testing.T) {
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	origin.EnableHTTP2 = true
	origin.Config.MaxHeaderBytes = 16 << 10
	origin.StartTLS()
	defer origin.Close()
	host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
	require.NoError(t, err)
	b := localHTTPBackend(t, config.BackendConfig{Origins: []config.OriginConfig{{OriginScheme: "https", OriginServer: host, OriginPort: port}}})
	b.SetOriginTransport(origin.Client().Transport)
	t.Cleanup(b.StopHealthChecks)
	NewProxy(proxy_router.SniSniffer{}, map[string]*Backend{"one.test": b}, nil)
	tcp, udp, roots := serveLocalBackend(t, b)
	clients := clientsOf(t, tcp, udp, roots)
	h1 := func(method, header string) int {
		conn := dialDirectH1TLS(t, tcp, roots, "http/1.1")
		_, err := io.WriteString(conn, method+" / HTTP/1.1\r\nHost: one.test\r\n"+header+"\r\n\r\n")
		require.NoError(t, err)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)
		return resp.StatusCode
	}
	h2 := func(host string) int {
		c := newRawH2Client(t, tcp, roots)
		return c.wait(c.getBlock(appendLiterals(nil, [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", host}, {":path", "/"}}))).status
	}
	trailer := func(proto string, body io.Reader, names string) int {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://one.test/", body)
		require.NoError(t, err)
		r.Header["Trailer"] = []string{names}
		resp, err := clients[proto].RoundTrip(r)
		require.NoError(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	body := func() io.Reader { return io.MultiReader(strings.NewReader("body")) } // of unknown length
	const names = "X-A, Content-Length, Trailer, Transfer-Encoding,"
	for name, tc := range map[string]struct {
		send func() int
		want int
	}{
		"upgrade":              {func() int { return h1("GET", "Connection: Upgrade\r\nUpgrade: x") }, http.StatusBadRequest},
		"upgrade: \xff":        {func() int { return h1("GET", "Connection: Upgrade\r\nUpgrade: \xff") }, http.StatusBadRequest},
		"upgrade: chunked":     {func() int { return h1("GET", "Connection: Upgrade\r\nUpgrade: chunked") }, http.StatusBadRequest},
		"large header":         {func() int { return h1("GET", "X-Large: "+strings.Repeat("a", 20<<10)) }, http.StatusRequestHeaderFieldsTooLarge},
		"host with space":      {func() int { return h2("a b") }, http.StatusMisdirectedRequest},
		"host not UTF-8":       {func() int { return h2("\xfc.test") }, http.StatusMisdirectedRequest},
		"h1 trailers, no body": {func() int { return h1("GET", "Trailer: X-A") }, http.StatusOK},
		"h2 trailers, no body": {func() int { return trailer("h2", nil, names) }, http.StatusOK},
		"h2 trailers":          {func() int { return trailer("h2", body(), names) }, http.StatusOK},
		"h3 trailers":          {func() int { return trailer("h3", body(), names) }, http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			pool := b.origins.fallback
			warmOrigins(pool)
			require.Equal(t, http.StatusOK, h2("one.test")) // The transport now knows the origin's limits.
			logs := captureLogs(t, zap.InfoLevel)
			require.Equal(t, tc.want, tc.send())
			require.Empty(t, logs.FilterMessage("Request to the origin failed").All())
			pool.mu.Lock()
			defer pool.mu.Unlock()
			require.True(t, pool.members[0].healthy, "the origin is set aside")
		})
	}
}

// A request hook can parse a form. Its files stay until the completion hooks have
// ended, although the server deletes them after the request.
func TestCompletionHookReadsUploadedFile(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	defer origin.Close()
	b, _ := completionBackend(t, origin)
	b.hookPlan.Request = []hooks.ResolvedHook{{Registration: hooks.Registration{Kind: hooks.OnRequestReceived,
		Handler: hooks.RequestHook(func(_ context.Context, rc hooks.RequestCtx) error {
			body, err := io.ReadAll(rc.Req.Body)
			if err != nil {
				return err
			}
			rc.Req.Body = io.NopCloser(bytes.NewReader(body))
			if err := rc.Req.ParseMultipartForm(0); err != nil {
				return err
			}
			rc.Req.Body = io.NopCloser(bytes.NewReader(body))
			return nil
		})}}}
	answered, files := make(chan struct{}), make(chan string, 1)
	b.hookPlan.Completion[0].Registration.Handler = hooks.CompletionHook(func(_ context.Context, rc hooks.ResponseCtx) error {
		<-answered
		f, err := rc.ReqCtx.Req.MultipartForm.File["file"][0].Open()
		if err != nil {
			t.Error(err)
			files <- ""
			return nil
		}
		defer f.Close()
		content, err := io.ReadAll(f)
		if err != nil || string(content) != "content" {
			t.Errorf("read %q, %v", content, err)
		}
		files <- f.(*os.File).Name()
		return nil
	})
	proxy := httptest.NewTLSServer(http.HandlerFunc(b.serveHTTP))
	defer proxy.Close()
	var form, sent bytes.Buffer
	mw := multipart.NewWriter(&form)
	part, err := mw.CreateFormFile("file", "name")
	require.NoError(t, err)
	_, err = io.WriteString(part, "content")
	require.NoError(t, err)
	require.NoError(t, mw.Close())
	resp, err := proxy.Client().Post(proxy.URL, mw.FormDataContentType(), io.TeeReader(&form, &sent))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	resp.Body.Close()
	proxy.CloseClientConnections() // The server has finished the request then.
	time.Sleep(50 * time.Millisecond)
	close(answered)
	name := <-files
	finishHooks(t, b)
	require.NoFileExists(t, name)

	// Without completion hooks, they go with the request. The recorder has no
	// server that would do it, and the one for HTTP/3 does not.
	b.hookPlan.Completion = nil
	r := httptest.NewRequest(http.MethodPost, "https://one.test/", &sent)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	var open multipart.File
	parse := b.hookPlan.Request[0].Registration.Handler.(hooks.RequestHook)
	b.hookPlan.Request[0].Registration.Handler = hooks.RequestHook(func(ctx context.Context, rc hooks.RequestCtx) error {
		require.NoError(t, parse(ctx, rc))
		open, err = rc.Req.MultipartForm.File["file"][0].Open()
		return err
	})
	b.serveHTTP(httptest.NewRecorder(), r)
	defer open.Close()
	require.NoFileExists(t, open.(*os.File).Name())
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
				var ended bool // when the hook started
				b.hookPlan.Completion = []hooks.ResolvedHook{{Registration: hooks.Registration{Kind: hooks.OnRequestCompleted,
					Handler: hooks.CompletionHook(func(ctx context.Context, _ hooks.ResponseCtx) error {
						ended = ctx.Err() != nil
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
				late, cancel := context.WithCancel(t.Context())
				cancel()
				require.NoError(t, b.FinishHooks(late), "nothing to wait for")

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
				require.Equal(t, tc.name == "slow_request", ended)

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

// The handler of a connection's last request can start after Shutdown and
// FinishHooks have returned. The context of its hooks must end in time as well.
func TestShutdownEndsHooksOfLateRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const grace = 30 * time.Second
		b := forwardingBackend(t, func(*http.Request) (*http.Response, error) {
			return &http.Response{Header: make(http.Header), StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		})
		ended := make(chan time.Time, 1)
		b.hookPlan.Completion = []hooks.ResolvedHook{{Registration: hooks.Registration{Kind: hooks.OnRequestCompleted,
			Handler: hooks.CompletionHook(func(ctx context.Context, _ hooks.ResponseCtx) error {
				select {
				case <-ctx.Done():
				case <-time.After(24 * time.Hour):
				}
				ended <- time.Now()
				return ctx.Err()
			})}}}
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), grace)
		require.NoError(t, b.Shutdown(ctx))
		require.NoError(t, b.FinishHooks(ctx))
		cancel()
		time.Sleep(time.Second)
		b.serveHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://one.test/", nil))
		require.Equal(t, grace, (<-ended).Sub(start))
	})
}
