package backend

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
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
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

const (
	requestFailed = "Request to the origin failed"
	responseCut   = "Response from the origin was cut short"
)

// captureLogs collects what the test logs at the level and above.
func captureLogs(t *testing.T, level zapcore.Level) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(level)
	t.Cleanup(zap.ReplaceGlobals(zap.New(core)))
	return logs
}

// brokenOrigin fails in the way that the path says.
func brokenOrigin(w http.ResponseWriter, r *http.Request) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	const header = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
	switch r.URL.Path {
	case "/malformed":
		_, _ = io.WriteString(conn, "HTTP/1.1 twohundred\r\n\r\n")
	case "/upgrade":
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
	case "/length":
		_, _ = io.WriteString(conn, header+"Content-Length: 100\r\n\r\npart")
	case "/hop":
		_, _ = io.WriteString(conn, header+"Connection: X-Hop\r\nContent-Length: 100\r\n\r\npart")
	case "/untyped":
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart")
	case "/chunked":
		_, _ = io.WriteString(conn, header+"Transfer-Encoding: chunked\r\n\r\n4\r\npart\r\n")
	case "/events":
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n")
	}
}

// clientsOf returns a client for each protocol. All of them reach the backend
// under https://one.test and take responses as they come.
func clientsOf(t *testing.T, tcp, udp string, roots *x509.CertPool) map[string]http.RoundTripper {
	t.Helper()
	cfg := &tls.Config{RootCAs: roots}
	h3 := &http3.Transport{TLSClientConfig: cfg, DisableCompression: true,
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return quic.DialAddrEarly(ctx, udp, tlsCfg, cfg)
		}}
	t.Cleanup(func() { h3.Close() })
	clients := map[string]http.RoundTripper{"h3": h3}
	for _, proto := range []string{"h1", "h2"} {
		tr := &http.Transport{TLSClientConfig: cfg.Clone(), DisableCompression: true, Protocols: new(http.Protocols),
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dialLoopback(ctx, "tcp", tcp) }}
		tr.Protocols.SetHTTP1(proto == "h1")
		tr.Protocols.SetHTTP2(proto == "h2")
		t.Cleanup(tr.CloseIdleConnections)
		clients[proto] = tr
	}
	return clients
}

// eachForwardingPath runs the test over every protocol with a backend that
// forwards on the standard path, on the direct one, or to a pool.
func eachForwardingPath(t *testing.T, origin config.OriginConfig, test func(t *testing.T, b *Backend, client http.RoundTripper), requestHooks ...hooks.ResolvedHook) {
	for name, cfg := range map[string]config.BackendConfig{
		"standard": {OriginServer: origin.OriginServer, OriginPort: origin.OriginPort},
		"direct":   {OriginServer: origin.OriginServer, OriginPort: origin.OriginPort, DirectHTTPMaxIdle: 8},
		"pool":     {Origins: []config.OriginConfig{origin}},
	} {
		if name == "direct" && !supportsIdleCheck {
			continue
		}
		cfg.Hostname = "one.test"
		b := localHTTPBackend(t, cfg)
		routeOneTest(b)
		tr := &http.Transport{DialContext: dialLoopback, DisableCompression: true}
		b.SetOriginTransport(tr)
		t.Cleanup(tr.CloseIdleConnections)
		t.Cleanup(b.CloseDirectConnections)
		require.Equal(t, name == "direct", b.servesDirectly())
		b.hookPlan.Request = requestHooks
		if b.origins != nil {
			t.Cleanup(b.StopHealthChecks)
			warmOrigins(b.origins.fallback)
		}
		tcp, udp, roots := serveLocalBackend(t, b)
		for proto, client := range clientsOf(t, tcp, udp, roots) {
			t.Run(name+"/"+proto, func(t *testing.T) { test(t, b, client) })
		}
	}
}

func get(t *testing.T, client http.RoundTripper, method, target string, body io.Reader) (*http.Response, string, error) {
	t.Helper()
	if tr, ok := client.(*http.Transport); ok {
		tr.CloseIdleConnections() // It would retry a request that fails on one.
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "https://one.test"+target, body)
	require.NoError(t, err)
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.RoundTrip(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	return resp, string(got), err
}

// replaceBody returns a request hook that puts its own reader around the body, as
// an application does to count, limit or decompress uploads.
func replaceBody(replace func(io.ReadCloser) io.ReadCloser) hooks.ResolvedHook {
	return hooks.ResolvedHook{Registration: hooks.Registration{Name: "body", Kind: hooks.OnRequestReceived,
		Handler: hooks.RequestHook(func(_ context.Context, rc hooks.RequestCtx) error {
			rc.Req.Body = replace(rc.Req.Body)
			return nil
		})}}
}

func wrapBody(body io.ReadCloser) io.ReadCloser { return struct{ io.ReadCloser }{body} }

// The reason for a failure can name internal addresses. It is for the operator.
func TestOriginFailureIsLoggedNotShown(t *testing.T) {
	origin := localOrigin(t, brokenOrigin)
	addr := net.JoinHostPort(origin.OriginServer, origin.OriginPort)
	eachForwardingPath(t, origin, func(t *testing.T, b *Backend, client http.RoundTripper) {
		for _, tc := range []struct{ path, want string }{
			{"/close", requestFailed}, {"/malformed", requestFailed}, {"/upgrade", requestFailed},
			{"/length", responseCut}, {"/hop", responseCut}, {"/untyped", responseCut}, {"/chunked", responseCut}, {"/events", responseCut},
		} {
			logs := captureLogs(t, zap.DebugLevel)
			b.failures.mu.Lock()
			b.failures.logged = 0
			b.failures.mu.Unlock()
			if b.origins != nil {
				warmOrigins(b.origins.fallback)
			}

			resp, body, err := get(t, client, http.MethodGet, tc.path+"?token=s3cret&s3cret", nil)
			if tc.want == requestFailed {
				require.NoError(t, err, tc.path)
				require.Equal(t, http.StatusBadGateway, resp.StatusCode, tc.path)
				require.Equal(t, "Bad Gateway\n", body, tc.path)
			} else {
				require.Error(t, err, tc.path)
			}

			failures := logs.Filter(func(e observer.LoggedEntry) bool { return e.Level >= zap.WarnLevel }).All()
			require.Len(t, failures, 1, "%s: %v", tc.path, logs.All())
			require.Equal(t, zap.WarnLevel, failures[0].Level)
			require.Equal(t, tc.want, failures[0].Message, tc.path)
			fields := failures[0].ContextMap()
			if tc.path != "/upgrade" || b.origins == nil { // That error is from ReverseProxy, which does not know.
				require.Contains(t, fmt.Sprint(fields), addr, "%s: the origin", tc.path)
			}
			require.NotEmpty(t, fields["error"], tc.path)
			if tc.want == responseCut {
				require.Contains(t, fields["error"], io.ErrUnexpectedEOF.Error(), tc.path)
			}
			if tc.want == requestFailed {
				require.Equal(t, "one.test", fields["host"], tc.path)
				require.Equal(t, tc.path+"?token=***&=***", fields["url"])
			}
			for _, e := range logs.All() {
				require.NotContains(t, e.Message+fmt.Sprint(e.ContextMap()), "s3cret", tc.path)
			}
		}
	})
}

// An origin that is down fails every request, for each of which one entry would
// flood the log.
func TestOriginFailureLogIsLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t, zap.InfoLevel)
		b := forwardingBackend(t, func(*http.Request) (*http.Response, error) { return nil, errors.New("refused") })
		other := forwardingBackend(t, func(*http.Request) (*http.Response, error) { return nil, errors.New("refused") })
		fail := func(b *Backend, n int) {
			for range n {
				w := httptest.NewRecorder()
				b.serveHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
				require.Equal(t, http.StatusBadGateway, w.Code)
			}
		}
		fail(b, 1000)
		require.Len(t, logs.TakeAll(), failureLogBurst)
		fail(other, 1)
		require.Len(t, logs.TakeAll(), 1, "backends do not share the limit")
		time.Sleep(failureLogPeriod)
		fail(b, 2)
		entries := logs.TakeAll()
		require.Len(t, entries, 2)
		require.EqualValues(t, 1000-failureLogBurst, entries[0].ContextMap()["omitted"])
		require.NotContains(t, entries[1].ContextMap(), "omitted")
	})
}

// Clients cause these at will, and the origin is fine.
func TestClientFailureIsNotAnOriginFailure(t *testing.T) {
	started, ended := make(chan struct{}, 9), make(chan struct{}, 9)
	origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/upload":
			_, _ = io.ReadFull(r.Body, make([]byte, 4))
			started <- struct{}{}
			_, _ = io.Copy(io.Discard, r.Body)
			ended <- struct{}{}
		case "/both": // Responds during the upload, as with gRPC.
			rc := http.NewResponseController(w)
			_ = rc.EnableFullDuplex()
			_, _ = io.WriteString(w, "part")
			_ = rc.Flush()
			started <- struct{}{}
			_, _ = io.Copy(io.Discard, r.Body)
			ended <- struct{}{}
		case "/busy":
			started <- struct{}{}
			for r.Context().Err() == nil {
				_, _ = w.Write(make([]byte, 4096))
			}
			ended <- struct{}{}
		case "/quiet", "/quiet/length":
			if r.URL.Path == "/quiet/length" {
				w.Header().Set("Content-Length", "100")
			}
			_, _ = io.WriteString(w, "part")
			_ = http.NewResponseController(w).Flush()
			started <- struct{}{}
			<-r.Context().Done()
			ended <- struct{}{}
		}
	})
	test := func(t *testing.T, b *Backend, client http.RoundTripper) {
		logs := captureLogs(t, zap.WarnLevel)
		giveUp := readerFunc(func([]byte) (int, error) {
			<-started
			return 0, errors.New("the client gives up")
		})
		_, _, _ = get(t, client, http.MethodPost, "/upload", io.MultiReader(strings.NewReader("part"), giveUp))
		<-ended

		for _, path := range []string{"/busy", "/quiet", "/quiet/length"} {
			ctx, cancel := context.WithCancel(t.Context())
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://one.test"+path, nil)
			require.NoError(t, err)
			req.Header.Set("Accept-Encoding", "identity")
			go func() {
				<-started
				cancel()
			}()
			if resp, err := client.RoundTrip(req); err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			<-ended
		}

		for _, cancels := range []bool{true, false} {
			body, upload := io.Pipe()
			ctx, cancel := context.WithCancel(t.Context())
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://one.test/both", body)
			require.NoError(t, err)
			go io.WriteString(upload, "part")
			responses := make(chan *http.Response, 1)
			go func() {
				resp, _ := client.RoundTrip(req)
				responses <- resp
			}()
			<-started
			var resp *http.Response
			tr, tcp := client.(*http.Transport)
			// Go's HTTP/1.1 server holds the response back until it has more of the upload.
			if !tcp || tr.Protocols.HTTP2() {
				resp = <-responses
				require.NotNil(t, resp)
			}
			if !cancels {
				upload.CloseWithError(errors.New("the client gives up"))
			} else if cancel(); tcp && resp != nil {
				resp.Body.Close() // Go's HTTP/2 client only stops the upload now.
			}
			<-ended
			upload.Close()
			if resp == nil {
				resp = <-responses
			}
			if resp != nil {
				resp.Body.Close()
			}
			cancel()
		}

		// By the time of another response, the proxy has dealt with these.
		_, _, err := get(t, client, http.MethodGet, "/", nil)
		require.NoError(t, err)
		require.Empty(t, logs.All())
	}
	eachForwardingPath(t, origin, test)
	t.Run("body replaced", func(t *testing.T) { eachForwardingPath(t, origin, test, replaceBody(wrapBody)) })
}

// An application can limit uploads in a request hook, as there is no setting for
// that. Clients that send more say nothing about the origin.
func TestUploadLimitIsNotAnOriginFailure(t *testing.T) {
	limit := replaceBody(func(body io.ReadCloser) io.ReadCloser { return http.MaxBytesReader(nil, body, 1000) })
	origin := localOrigin(t, func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) })
	eachForwardingPath(t, origin, func(t *testing.T, b *Backend, client http.RoundTripper) {
		logs := captureLogs(t, zap.WarnLevel)
		for size, want := range map[int]int{1000: http.StatusOK, 1001: http.StatusBadGateway} {
			resp, _, err := get(t, client, http.MethodPost, "/", strings.NewReader(strings.Repeat("x", size)))
			require.NoError(t, err)
			require.Equal(t, want, resp.StatusCode, size)
		}
		require.Empty(t, logs.All())
		if b.origins != nil {
			pool := b.origins.fallback
			pool.mu.Lock()
			defer pool.mu.Unlock()
			require.True(t, pool.members[0].healthy)
		}
	}, limit)

	b := forwardingBackend(t, func(r *http.Request) (*http.Response, error) {
		_, err := io.Copy(io.Discard, r.Body)
		return nil, err
	})
	b.metrics = &Metrics{}
	b.hookPlan.Request = []hooks.ResolvedHook{limit}
	w := httptest.NewRecorder()
	b.serveHTTP(w, httptest.NewRequest(http.MethodPost, "https://one.test/", strings.NewReader(strings.Repeat("x", 1001))))
	require.Equal(t, http.StatusBadGateway, w.Code)
	require.Zero(t, b.metrics.httpErrors.Load())
}

// A transport closes the connection to the origin when an upload breaks off, and
// the upload when the origin fails. After either, reading the response fails.
func TestFailureOfTwoWayStream(t *testing.T) {
	cut := errors.New("use of closed network connection")
	for name, tc := range map[string]struct {
		fail     func(fromClient *io.PipeWriter, cancel func(), toOrigin io.Closer)
		isOrigin bool
	}{
		"upload breaks off": {func(fromClient *io.PipeWriter, _ func(), _ io.Closer) { fromClient.CloseWithError(io.ErrUnexpectedEOF) }, false},
		"client cancels": {func(_ *io.PipeWriter, cancel func(), toOrigin io.Closer) {
			cancel()
			toOrigin.Close()
		}, false},
		"origin fails": {func(_ *io.PipeWriter, _ func(), toOrigin io.Closer) { toOrigin.Close() }, true},
	} {
		for path, cfg := range map[string]config.BackendConfig{
			"standard": {OriginServer: "localhost", OriginPort: "9000"},
			"pool":     {TerminateTLS: true, Origins: []config.OriginConfig{{OriginServer: "localhost", OriginPort: "9000"}}},
		} {
			for i := range 4 {
				withHook, replaced := i&1 != 0, i&2 != 0
				t.Run(fmt.Sprintf("%s/%s/hook=%v/replaced=%v", name, path, withHook, replaced), func(t *testing.T) {
					var completed []error
					b := localHTTPBackend(t, cfg)
					if replaced {
						b.hookPlan.Request = []hooks.ResolvedHook{replaceBody(wrapBody)}
					}
					if withHook {
						b.hookPlan.Completion = []hooks.ResolvedHook{{Registration: hooks.Registration{Name: "observer", Kind: hooks.OnRequestCompleted,
							Handler: hooks.CompletionHook(func(_ context.Context, result hooks.ResponseCtx) error {
								completed = append(completed, result.Err)
								return nil
							})}}}
					}
					ctx, cancel := context.WithCancel(context.WithValue(t.Context(), http.ServerContextKey, &http.Server{}))
					defer cancel()
					body, upload := io.Pipe()
					b.SetOriginTransport(forwardTransport(func(r *http.Request) (*http.Response, error) {
						responding := false
						return &http.Response{StatusCode: http.StatusOK, ContentLength: -1, Body: io.NopCloser(readerFunc(func(p []byte) (int, error) {
							if !responding {
								responding = true
								return copy(p, "part"), nil
							}
							tc.fail(upload, cancel, r.Body)
							_, err := r.Body.Read(p)
							require.Error(t, err)
							return 0, cut
						}))}, nil
					}))
					if b.origins != nil {
						t.Cleanup(b.StopHealthChecks)
						warmOrigins(b.origins.fallback)
					}
					logs := captureLogs(t, zap.WarnLevel)
					w := httptest.NewRecorder()
					require.PanicsWithValue(t, http.ErrAbortHandler, func() {
						b.serveHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "https://one.test/", body))
					})
					require.Equal(t, "part", w.Body.String())
					finishHooks(t, b)
					if tc.isOrigin {
						require.Len(t, logs.All(), 1)
						require.Equal(t, responseCut, logs.All()[0].Message)
						require.Contains(t, logs.All()[0].ContextMap()["error"], cut.Error())
					} else {
						require.Empty(t, logs.All())
					}
					if withHook {
						require.Len(t, completed, 1)
						want := context.Canceled
						if tc.isOrigin {
							want = cut
						}
						require.ErrorIs(t, completed[0], want)
					}
				})
			}
		}
	}
}

// lateCloseConn waits before it closes.
type lateCloseConn struct {
	net.Conn
	wait func()
}

func (c lateCloseConn) Close() error {
	c.wait()
	return c.Conn.Close()
}

// On the direct path, a dial ends when the client closes its connection or when
// the server stops, possibly before the request is marked as canceled.
func TestDialEndedByProxyIsNotAnOriginFailure(t *testing.T) {
	if !supportsIdleCheck {
		t.Skip("direct forwarding unavailable")
	}
	b := localHTTPBackend(t, config.BackendConfig{Hostname: "one.test", OriginServer: "127.0.0.1", OriginPort: "9", DirectHTTPMaxIdle: 8})
	dialing := make(chan struct{}, 1)
	b.SetOriginTransport(&http.Transport{DisableCompression: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		dialing <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	t.Run("h1", func(t *testing.T) {
		logs := captureLogs(t, zap.WarnLevel)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		client, server := net.Pipe()
		client.Close()
		h := &directH1Conn{b: b, tlsConn: tls.Server(server, b.InboundTLSConfig), dialCtx: ctx}
		require.False(t, h.exchangeAndWrite(b.direct, http.MethodGet, false, nil))
		<-dialing
		require.Empty(t, logs.All())
	})
	t.Run("h2", func(t *testing.T) {
		logs := captureLogs(t, zap.WarnLevel)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer ln.Close()
		ended := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				ended <- err
				return
			}
			// It marks its streams after it has closed the connection.
			ended <- b.HandleContext(ctx, lateCloseConn{conn, func() {
				for _, c := range h2Conns(b) {
					busy := func() bool {
						c.mu.Lock()
						defer c.mu.Unlock()
						return c.handlers > 0
					}
					for deadline := time.Now().Add(5 * time.Second); busy() && time.Now().Before(deadline); {
						time.Sleep(time.Millisecond)
					}
				}
			}}, "one.test")
		}()
		pem, err := os.ReadFile(b.TLSCertFile)
		require.NoError(t, err)
		roots := x509.NewCertPool()
		require.True(t, roots.AppendCertsFromPEM(pem))
		client := newRawH2Client(t, ln.Addr().String(), roots)
		client.get("/")
		<-dialing
		cancel()
		require.NoError(t, <-ended)
		require.Empty(t, logs.All())
	})
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// ReverseProxy refuses this itself. It is no failure of an origin, and must not
// use up the entries for real ones.
func TestInvalidUpgradeIsNotAnOriginFailure(t *testing.T) {
	b := forwardingBackend(t, func(*http.Request) (*http.Response, error) { return nil, errors.New("refused") })
	b.metrics = &Metrics{}
	logs := captureLogs(t, zap.WarnLevel)
	for upgrade, status := range map[string]int{"\x80": http.StatusBadRequest, "websocket": http.StatusBadGateway} {
		failures := 0
		if status == http.StatusBadGateway {
			failures = 1
		}
		r := httptest.NewRequest(http.MethodGet, "https://one.test/", nil)
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", upgrade)
		w := httptest.NewRecorder()
		before := b.metrics.httpErrors.Load()
		b.serveHTTP(w, r)
		require.Equal(t, status, w.Code, "%q", upgrade)
		require.Len(t, logs.TakeAll(), failures, "%q", upgrade)
		require.EqualValues(t, failures, b.metrics.httpErrors.Load()-before, "%q", upgrade)
	}
}

// An error can quote all that an origin has sent.
func TestLoggedOriginErrorIsLimited(t *testing.T) {
	logs := captureLogs(t, zap.WarnLevel)
	long := errors.New("malformed HTTP response " + strings.Repeat("x", 1<<20))
	b := forwardingBackend(t, func(*http.Request) (*http.Response, error) { return nil, long })
	b.serveHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	(&origin{}).log(long)
	require.Equal(t, 2, logs.Len())
	for _, e := range logs.All() {
		require.Equal(t, long.Error()[:1024], e.ContextMap()["error"], e.Message)
	}
}

// Neither an error nor the URL in an entry may give away what a client sent as
// a value, at any level.
func TestLogsHideQueryValues(t *testing.T) {
	b := forwardingBackend(t, nil)
	b.UseMTLS = buildMTLSLogic(config.BackendConfig{MTLSEnabled: true, MTLSPolicy: &config.MTLSPolicy{Paths: []string{"/admin"}}})
	b.hookPlan.Request = []hooks.ResolvedHook{{Registration: hooks.Registration{Name: "deny", Kind: hooks.OnRequestReceived,
		Handler: hooks.RequestHook(func(context.Context, hooks.RequestCtx) error { return errors.New("not on the list") })}}}
	logs := captureLogs(t, zap.DebugLevel)
	const query = "?token=s3cret&s3cret&=s3cret&a"
	for target, want := range map[string]struct {
		status  int
		body    string
		message string
	}{
		"/admin" + query: {http.StatusUnauthorized, "client certificate required\n", "No client cert provided; returning 401"},
		"/x" + query:     {http.StatusForbidden, "Forbidden\n", "request hook blocked request"},
	} {
		r := httptest.NewRequest(http.MethodGet, "https://one.test"+target, nil)
		w := httptest.NewRecorder()
		b.serveHTTP(w, r)
		require.Equal(t, want.status, w.Code)
		require.Equal(t, want.body, w.Body.String())
		entries := logs.FilterMessage(want.message).All()
		require.Len(t, entries, 1)
		require.Equal(t, zap.WarnLevel, entries[0].Level)
		require.Equal(t, r.URL.Path+"?token=***&=***&=***&=***", entries[0].ContextMap()["url"])
		if want.status == http.StatusForbidden {
			require.Contains(t, entries[0].ContextMap()["error"], "not on the list")
		}
	}
	require.NotEmpty(t, logs.FilterMessage("mTLS decision").All())
	b.UseMTLS = buildMTLSLogic(config.BackendConfig{MTLSEnabled: true}) // for all paths
	b.serveHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://one.test/"+query, nil))
	require.NotEmpty(t, logs.FilterMessage("mTLSLogic => true").All())
	for _, e := range logs.All() {
		require.NotContains(t, e.Message+fmt.Sprint(e.ContextMap()), "s3cret")
	}
}

func TestLogTarget(t *testing.T) {
	long := strings.Repeat("x", 1000)
	for target, want := range map[string]string{
		"/":                                 "/",
		"/a%20b?":                           "/a%20b",
		"/?a=1&b=2=3&c3VwZXI=&c2VjcmV0MQ==": "/?a=***&b=***&=***&=***",
		"/" + long:                          "/" + long[:255],
		"/?" + long + "=1&token=1":          "/?" + long[:254],
		"/?" + strings.Repeat("a=1&", 1000): ("/?" + strings.Repeat("a=***&", 1000))[:256],
	} {
		require.Equal(t, want, logTarget(target))
	}
}

// Anybody can connect. What that causes gets one message each, which zap can
// sample, and is no error of the proxy.
func TestConnectionLogs(t *testing.T) {
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, dead.Close())
	origin := originAt(t, dead.Addr().String())
	tunnel, err := NewBackendFromConfig(config.BackendConfig{OriginServer: origin.OriginServer, OriginPort: origin.OriginPort}, config.BackendHookPlan{})
	require.NoError(t, err)
	proxy := NewProxy(proxy_router.SniSniffer{MaxReadSize: 4096, Timeout: 10 * time.Second}, map[string]*Backend{"dead.test": tunnel}, nil)
	hello := func(name string) string {
		client, server := net.Pipe()
		defer server.Close()
		go tls.Client(client, &tls.Config{ServerName: name}).Handshake()
		buf := make([]byte, 4096)
		n, err := server.Read(buf)
		require.NoError(t, err)
		return string(buf[:n])
	}
	for name, tc := range map[string]struct {
		sent, message string
		level         zapcore.Level
	}{
		"nothing":   {"", "No TLS ClientHello", zap.DebugLevel},
		"part":      {hello("dead.test")[:20], "No TLS ClientHello", zap.DebugLevel},
		"other":     {"GET / HTTP/1.1\r\nHost: dead.test\r\n\r\n", "No TLS ClientHello", zap.InfoLevel},
		"no_route":  {hello("other.test"), "No route for SNI; closing connection", zap.WarnLevel},
		"no_origin": {hello("dead.test"), "Connection to the origin failed", zap.WarnLevel},
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t, zap.DebugLevel)
			client, server := net.Pipe()
			defer client.Close()
			go func() {
				_, _ = io.WriteString(client, tc.sent)
				if name == "nothing" || name == "part" {
					client.Close()
				}
			}()
			proxy.HandleConnectionContext(t.Context(), server)
			entries := logs.FilterMessage(tc.message).All()
			require.Len(t, entries, 1, "%v", logs.All())
			require.Equal(t, tc.level, entries[0].Level)
			require.Equal(t, "pipe", entries[0].ContextMap()["remoteAddr"])
			for _, e := range logs.All() {
				require.True(t, e.Message == tc.message || e.Level < zap.WarnLevel, "%v", e)
				require.NotContains(t, e.Message, ".test")
			}
		})
	}
}

func TestFailedHandshakeIsLogged(t *testing.T) {
	var printed strings.Builder
	log.SetOutput(&printed)
	defer log.SetOutput(os.Stderr)
	for name, directIdle := range map[string]int{"standard": 0, "direct": 8} {
		t.Run(name, func(t *testing.T) {
			_, addr, _ := startBackendFor(t, nil, backendOptions{standard: directIdle == 0})
			logs := captureLogs(t, zap.InfoLevel)
			conn, err := dialLoopback(t.Context(), "tcp", addr)
			require.NoError(t, err)
			defer conn.Close()
			// The client does not trust the certificate.
			require.Error(t, tls.Client(conn, &tls.Config{ServerName: "one.test", RootCAs: x509.NewCertPool()}).Handshake())
			eventually(t, "a log entry", func() bool { return logs.Len() > 0 })
			entry := logs.All()[0]
			require.Equal(t, zap.InfoLevel, entry.Level)
			require.Equal(t, "TLS handshake failed", entry.Message)
			require.Equal(t, conn.LocalAddr().String(), entry.ContextMap()["remoteAddr"])
			require.Contains(t, entry.ContextMap()["error"], "certificate")
		})
	}
	require.Empty(t, printed.String())
}

func TestHTTPErrorLog(t *testing.T) {
	logs := captureLogs(t, zap.InfoLevel)
	HTTPErrorLog.Printf("http: panic serving %v: %v\n%s", "192.0.2.1:1", "oops", "goroutine 1")
	HTTPErrorLog.Printf("http: Accept error: %v; retrying in %v", "oops", time.Second)
	HTTPErrorLog.Printf("http2: server: error reading preface from client %v: %v", "192.0.2.1:1", "connection reset by peer")
	entries := logs.All()
	require.Len(t, entries, 3)
	require.Equal(t, zap.ErrorLevel, entries[0].Level)
	require.Contains(t, entries[0].ContextMap()["detail"], "oops")
	require.Equal(t, zap.WarnLevel, entries[1].Level)
	require.Equal(t, zap.InfoLevel, entries[2].Level, "clients cause this at will")
}

// A panic comes from a bug, for example in an application's transport. No server
// may report it elsewhere. For HTTP/3, see the test in the server package.
func TestPanicIsLogged(t *testing.T) {
	for name, directIdle := range map[string]int{"standard": 0, "direct": 8} {
		t.Run(name, func(t *testing.T) {
			b, addr, roots := startBackendFor(t, nil, backendOptions{standard: directIdle == 0})
			if directIdle == 0 {
				b.SetOriginTransport(forwardTransport(func(*http.Request) (*http.Response, error) { panic("broken transport") }))
			} else {
				b.SetOriginTransport(&http.Transport{DisableCompression: true, DialContext: func(context.Context, string, string) (net.Conn, error) { panic("broken transport") }})
			}
			logs := captureLogs(t, zap.WarnLevel)
			check := func(proto string) {
				t.Helper()
				eventually(t, "a log entry for "+proto, func() bool { return logs.Len() > 0 })
				entries := logs.TakeAll()
				require.Len(t, entries, 1)
				require.Equal(t, zap.ErrorLevel, entries[0].Level)
				require.Equal(t, "HTTP server panic", entries[0].Message)
				require.Contains(t, fmt.Sprint(entries[0].ContextMap()), "broken transport")
			}
			// The Content-Length makes the direct path pass these to net/http or
			// to a handler, as it does with uploads.
			h1 := dialDirectH1TLS(t, addr, roots, "http/1.1")
			_, err := io.WriteString(h1, "GET / HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\nContent-Length: 0\r\n\r\n")
			require.NoError(t, err)
			check("h1")
			h2 := newRawH2Client(t, addr, roots)
			require.True(t, h2.wait(h2.send(h2Req("GET", "/", ae, [2]string{"content-length", "0"}), true)).rst)
			check("h2")
		})
	}
}

// One line says that a pool lost a member and why, and one that it is back.
func TestOriginStateIsLogged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t, zap.InfoLevel)
		check := func(want ...string) {
			t.Helper()
			synctest.Wait()
			var got []string
			for _, e := range logs.TakeAll() {
				got = append(got, fmt.Sprintf("%v %s: %s", e.Level, e.Message, e.ContextMap()["origin"]))
			}
			require.Equal(t, want, got)
		}
		p := newFakePool(t, &fakeMember{}, &fakeMember{})
		run := func() {
			for range 100 {
				_, _ = p.get()
				time.Sleep(time.Second)
			}
		}
		run()
		check()
		p.set(1, func(m *fakeMember) { m.refuses = true })
		run()
		check("warn Origin is unavailable: 1:80")
		p.set(1, func(m *fakeMember) { m.refuses = false })
		run()
		check("info Origin is available again: 1:80")
		// A request can find out before a check does.
		p.set(1, func(m *fakeMember) { m.refuses = true })
		for range 4 {
			_, _ = p.get()
		}
		check("warn Origin is unavailable: 1:80")
		p.set(1, func(m *fakeMember) { m.refuses = false })
		run()
		check("info Origin is available again: 1:80")
		// A check that the pool itself ends says nothing about the member.
		p.set(1, func(m *fakeMember) { m.checkTime = time.Hour })
		expireOrigins(p.origins.fallback)
		_, _ = p.get()
		p.StopHealthChecks()
		check()
	})
}

// The caller reports the error, so it must say all that there is to know.
func TestSetupErrorIsReportedOnce(t *testing.T) {
	logs := captureLogs(t, zap.WarnLevel)
	cert, key, err := generateSelfSignedCert()
	require.NoError(t, err)
	dir := t.TempDir()
	good := config.BackendConfig{OriginServer: "localhost", OriginPort: "80", TerminateTLS: true, MTLSEnabled: true,
		TLSCertFile: dir + "/cert", TLSKeyFile: dir + "/key", RootCAFile: dir + "/cert"}
	require.NoError(t, os.WriteFile(good.TLSCertFile, cert, 0o600))
	require.NoError(t, os.WriteFile(good.TLSKeyFile, key, 0o600))
	_, err = NewBackendFromConfig(good, config.BackendHookPlan{})
	require.NoError(t, err)
	for name, change := range map[string]func(*config.BackendConfig){
		"no-cert": func(c *config.BackendConfig) { c.TLSCertFile = dir + "/no-cert" },
		"no-ca":   func(c *config.BackendConfig) { c.RootCAFile = dir + "/no-ca" },
		"key":     func(c *config.BackendConfig) { c.RootCAFile = dir + "/key" },
	} {
		cfg := good
		change(&cfg)
		_, err := NewBackendFromConfig(cfg, config.BackendHookPlan{})
		require.ErrorContains(t, err, dir+"/"+name)
	}
	require.Empty(t, logs.All())
}
