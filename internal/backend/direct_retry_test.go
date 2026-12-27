package backend

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// ResponseRecorder normally treats the first WriteHeader as the final status.
type retryRecorder struct {
	*httptest.ResponseRecorder
	hints int
}

func (w *retryRecorder) WriteHeader(status int) {
	if status == http.StatusEarlyHints {
		w.hints++
		return
	}
	w.ResponseRecorder.WriteHeader(status)
}

// When a keep-alive origin closes just as we send a request, net/http can
// replay a bodyless GET or HEAD on a new connection. Receiving even part of
// the response, using a fresh connection or sending a POST changes that rule.
func TestOriginRetryOnReusedConnection(t *testing.T) {
	t.Run("standard", func(t *testing.T) { testOriginRetries(t, 0) })
	t.Run("direct", func(t *testing.T) {
		if !supportsIdleCheck {
			t.Skip("direct connection reuse requires idle socket checks")
		}
		testOriginRetries(t, 2)
	})
}

func testOriginRetries(t *testing.T, directMaxIdle int) {
	for _, tc := range []struct {
		name                  string
		method                string
		fresh, partial, retry bool
		hints                 int
	}{
		{name: "GET", method: http.MethodGet, retry: true},
		{name: "HEAD", method: http.MethodHead, retry: true},
		{name: "fresh", method: http.MethodGet, fresh: true},
		{name: "partialStatus", method: http.MethodGet, partial: true},
		{name: "earlyHints", method: http.MethodGet, hints: 1},
		{name: "POST", method: http.MethodPost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts, connections atomic.Int32
			origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/warm" {
					io.WriteString(w, "ready")
					return
				}
				if attempts.Add(1) == 1 {
					if tc.hints > 0 {
						w.Header().Set("Link", "</app.css>; rel=preload; as=style")
						w.WriteHeader(http.StatusEarlyHints)
					}
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					if tc.partial {
						if _, err := io.WriteString(conn, "HTTP/1.1 20"); err != nil {
							t.Error(err)
						}
					}
					return
				}
				w.Header().Set("X-Retried", "yes")
				io.WriteString(w, "ok")
			}))
			origin.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			origin.Start()
			defer origin.Close()
			addr := originAt(t, origin.Listener.Addr().String())
			b := localHTTPBackend(t, config.BackendConfig{
				Hostname: "edge.test", OriginServer: addr.OriginServer, OriginPort: addr.OriginPort,
				DirectHTTPMaxIdle: directMaxIdle,
			})
			tr := &http.Transport{DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext}
			b.SetOriginTransport(tr)
			defer tr.CloseIdleConnections()
			defer b.CloseDirectConnections()
			if directMaxIdle > 0 {
				require.NotNil(t, b.direct)
			} else {
				require.Same(t, tr, b.ReverseProxy.Transport.(SingleOrigin).RoundTripper)
			}
			send := func(method, path string) *retryRecorder {
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				req := httptest.NewRequestWithContext(ctx, method, "https://edge.test"+path, nil)
				req.Header.Set("Accept-Encoding", "identity")
				w := &retryRecorder{ResponseRecorder: httptest.NewRecorder()}
				b.serveHTTP(w, req)
				return w
			}

			if !tc.fresh {
				// POST uses the standard pool even in direct mode. Warm HEAD
				// with GET so the ready response includes a body.
				warm := tc.method
				if warm == http.MethodHead {
					warm = http.MethodGet
				}
				require.Equal(t, "ready", send(warm, "/warm").Body.String())
			}
			w := send(tc.method, "/request")
			require.Equal(t, tc.hints, w.hints)
			if tc.retry {
				require.Equal(t, http.StatusOK, w.Code)
				require.Equal(t, "yes", w.Header().Get("X-Retried"))
				require.Equal(t, int32(2), attempts.Load())
				require.Equal(t, int32(2), connections.Load())
			} else {
				require.Equal(t, http.StatusBadGateway, w.Code)
				require.Equal(t, int32(1), attempts.Load())
				require.Equal(t, int32(1), connections.Load())
			}
		})
	}
}

// Go's transport reports PutIdleConn at the moment described at roundTrip. The
// first request is cancelled then, while the second is under way on its connection.
func TestCancelledRequestLeavesNextAlone(t *testing.T) {
	var attempts atomic.Int32
	arrived := make(chan struct{}, 8)
	origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/first" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if attempts.Add(1) == 1 {
			arrived <- struct{}{}
			<-r.Context().Done() // The proxy closes the connection.
			return
		}
		_, _ = io.WriteString(w, "ok")
	})
	backends := uploadPaths(t, origin)
	delete(backends, "direct") // It has connections of its own.
	warmOrigins(backends["pool"].origins.fallback)
	backends["routes"] = localHTTPBackend(t, config.BackendConfig{
		OriginServer: origin.OriginServer, OriginPort: origin.OriginPort,
		Routes: []config.RouteConfig{{PathPrefix: "/other", Origins: []config.OriginConfig{origin}}},
	})
	tr := &http.Transport{DialContext: dialLoopback}
	defer tr.CloseIdleConnections()
	backends["routes"].SetOriginTransport(tr)
	// The server does not set a transport if an application has replaced this one.
	old := http.DefaultTransport
	http.DefaultTransport = struct{ http.RoundTripper }{tr}
	backends["custom"] = localHTTPBackend(t, config.BackendConfig{OriginServer: origin.OriginServer, OriginPort: origin.OriginPort})
	http.DefaultTransport = old
	logs := captureLogs(t, zap.WarnLevel)
	for path, b := range backends {
		b.metrics = &Metrics{}
		for name, test := range map[string]struct {
			method, body, key string
			want              int
		}{
			"GET":            {"GET", "", "", 200},
			"OPTIONS":        {"OPTIONS", "", "", 200},
			"POST":           {"POST", "", "", 502}, // It may have had its effect.
			"idempotent":     {"POST", "", "1", 200},
			"with body":      {"GET", "body", "", 502}, // It cannot be sent again.
			"idempotent/PUT": {"PUT", "body", "1", 502},
		} {
			t.Run(path+"/"+name, func(t *testing.T) {
				attempts.Store(0)
				second := httptest.NewRecorder()
				secondDone, firstDone := make(chan struct{}), make(chan struct{})
				ctx, cancel := context.WithCancel(t.Context())
				ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{PutIdleConn: func(err error) {
					if err != nil {
						t.Error(err)
					}
					go func() {
						defer close(secondDone)
						r := httptest.NewRequestWithContext(t.Context(), test.method, "https://one.test/second", strings.NewReader(test.body))
						if test.key != "" {
							r.Header.Set("Idempotency-Key", test.key)
						}
						b.serveHTTP(second, r)
					}()
					<-arrived
					cancel()
					<-firstDone
				}})
				b.serveHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, "https://one.test/first", nil))
				close(firstDone)
				<-secondDone
				require.Equal(t, test.want, second.Code)
				if test.want == http.StatusOK {
					require.Equal(t, "ok", second.Body.String())
					require.EqualValues(t, 2, attempts.Load())
				} else {
					require.EqualValues(t, 1, attempts.Load())
				}
				require.Zero(t, b.metrics.httpErrors.Load())
				if warnings := logs.TakeAll(); test.want == http.StatusBadGateway {
					require.Len(t, warnings, 1)
					require.Equal(t, requestFailed, warnings[0].Message)
				} else {
					require.Empty(t, warnings)
				}
				if path == "pool" {
					pool := b.origins.fallback
					pool.mu.Lock()
					defer pool.mu.Unlock()
					require.True(t, pool.members[0].healthy, "the origin is set aside")
				}
			})
		}
	}
}

// Health checks use the same connections as requests.
func TestCancellationAndHealthChecks(t *testing.T) {
	var attempts atomic.Int32
	setup := func(t *testing.T, slow string) (b *Backend, arrived <-chan struct{}) {
		attempts.Store(0)
		slowArrived := make(chan struct{}, 1)
		origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == slow && attempts.Add(1) == 1 {
				slowArrived <- struct{}{}
				<-r.Context().Done() // The proxy closes the connection.
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		origin.HealthCheckPath = "/health"
		b = uploadPaths(t, origin)["pool"]
		warmOrigins(b.origins.fallback)
		return b, slowArrived
	}
	check := func(pool *originPool) (done <-chan struct{}) {
		pool.mu.Lock()
		defer pool.mu.Unlock()
		pool.members[0].until = time.Time{}
		pool.checkLocked(pool.members[0])
		return pool.checked
	}
	healthy := func(pool *originPool) bool {
		pool.mu.Lock()
		defer pool.mu.Unlock()
		return pool.members[0].healthy
	}

	t.Run("check after request", func(t *testing.T) {
		b, arrived := setup(t, "/health")
		pool := b.origins.fallback
		var checked <-chan struct{}
		firstDone := make(chan struct{})
		ctx, cancel := context.WithCancel(t.Context())
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{PutIdleConn: func(error) {
			checked = check(pool)
			<-arrived
			cancel()
			<-firstDone
		}})
		b.serveHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, "https://one.test/", nil))
		close(firstDone)
		<-checked
		require.EqualValues(t, 2, attempts.Load())
		require.True(t, healthy(pool), "the origin is set aside")
	})

	t.Run("request after check", func(t *testing.T) {
		b, arrived := setup(t, "/")
		pool := b.origins.fallback
		next := httptest.NewRecorder()
		nextDone, checkDone := make(chan struct{}), make(chan struct{})
		// The check reaches its limit before it gets its response.
		pool.router.ctx = httptrace.WithClientTrace(pool.router.ctx, &httptrace.ClientTrace{PutIdleConn: func(error) {
			go func() {
				defer close(nextDone)
				b.serveHTTP(next, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://one.test/", nil))
			}()
			<-arrived
			<-checkDone
		}})
		require.Equal(t, context.DeadlineExceeded, pool.members[0].probe(pool.router.ctx, pool.router.transport))
		close(checkDone)
		<-nextDone
		require.Equal(t, http.StatusNoContent, next.Code)
		require.EqualValues(t, 2, attempts.Load())
		require.True(t, healthy(pool), "the origin is set aside")
	})
}

type failingTransport struct {
	calls int
	err   error
	hook  func()
}

func (f *failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.calls++
	if f.hook != nil {
		f.hook()
	}
	return nil, f.err
}

func TestRoundTripRepeatsOnlyForOthers(t *testing.T) {
	get := func(ctx context.Context) *http.Request {
		return httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	}

	f := &failingTransport{err: context.Canceled} // It has an end.
	_, err := roundTrip(f, get(t.Context()))
	require.Equal(t, errOtherCancelled, err)
	require.Equal(t, 1+maxRepeats, f.calls)

	ctx, cancel := context.WithCancel(t.Context())
	f = &failingTransport{err: context.Canceled, hook: cancel} // the client's own
	_, err = roundTrip(f, get(ctx))
	require.Equal(t, context.Canceled, err)
	require.Equal(t, 1, f.calls)

	f = &failingTransport{err: io.ErrUnexpectedEOF}
	_, err = roundTrip(f, get(t.Context()))
	require.Equal(t, io.ErrUnexpectedEOF, err)
	require.Equal(t, 1, f.calls)
}
