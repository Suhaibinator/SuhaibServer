package backend

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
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
			tr := &http.Transport{DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, DisableCompression: true}
			b.SetOriginTransport(tr)
			defer tr.CloseIdleConnections()
			defer b.CloseDirectConnections()
			if directMaxIdle > 0 {
				require.NotNil(t, b.direct)
			} else {
				require.Same(t, tr, b.ReverseProxy.Transport)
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
