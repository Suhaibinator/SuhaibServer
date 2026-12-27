package backend

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/stretchr/testify/require"
)

const testResponseTimeout = time.Minute

// limitResponses sets the time that origins have to respond. This must not turn
// off the direct path.
func limitResponses(t *testing.T, b *Backend, d time.Duration) {
	t.Helper()
	tr := b.ReverseProxy.Transport.(SingleOrigin).RoundTripper.(*http.Transport)
	tr.ResponseHeaderTimeout = d
	b.SetOriginTransport(tr)
	require.Equal(t, b.directMaxIdle > 0, b.servesDirectly())
}

// Only net/http parses a GET with a Content-Length, even an empty one. Where
// direct forwarding is on, its handler sends such a request to the origin
// directly, but with other code than for requests that stay out of net/http.
var viaNetHTTP = [2]string{"content-length", "0"}

// partialHeaders are where an origin can stop, by path.
var partialHeaders = map[string]string{
	"/partial/status": "HTTP/1.1 2",
	"/partial/name":   "HTTP/1.1 200 OK\r\nX-Pa",
	"/partial/value":  "HTTP/1.1 200 OK\r\nX-Part: ",
	"/partial/end":    "HTTP/1.1 200 OK\r\nX-Part: 1\r\n\r",
}

func TestOriginResponseTimeout(t *testing.T) {
	origin := func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			panic(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, partialHeaders[r.URL.Path])
		switch r.URL.Path {
		case "/early":
			// Informational responses do not extend the time.
			for range 3 {
				time.Sleep(testResponseTimeout / 4)
				_, _ = io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n")
			}
		}
		_, _ = io.Copy(io.Discard, conn) // until the proxy gives up
	}
	eachPath(t, func(t *testing.T, directIdle int) {
		p := startBubbleProxy(t, directIdle, origin)
		if directIdle == 0 {
			p.b.metrics = &Metrics{} // Backends with metrics do not use the direct path.
		}
		limitResponses(t, p.b, testResponseTimeout)
		h1 := p.dial(t, "http/1.1")
		br := bufio.NewReader(h1)
		h2 := newRawH2ClientOn(t, p.dial(t, "h2"))
		requests := 0
		for _, headers := range [][][2]string{{ae}, {ae, viaNetHTTP}} {
			for _, tc := range []struct {
				method, path string
				infos        int
			}{
				{"GET", "/silent", 0},
				{"HEAD", "/silent", 0},
				{"GET", "/partial/status", 0},
				{"GET", "/partial/name", 0},
				{"GET", "/partial/value", 0},
				{"GET", "/partial/end", 0},
				{"GET", "/early", 3},
				{"POST", "/silent", 0}, // last, because net/http takes over the HTTP/1.1 connection
			} {
				start := time.Now()
				fmt.Fprintf(h1, "%s %s HTTP/1.1\r\nHost: one.test\r\n", tc.method, tc.path)
				for _, h := range headers {
					fmt.Fprintf(h1, "%s: %s\r\n", h[0], h[1])
				}
				_, _ = io.WriteString(h1, "\r\n")
				infos := 0
				resp, err := http.ReadResponse(br, &http.Request{Method: tc.method})
				for ; err == nil && resp.StatusCode < 200; infos++ {
					resp, err = http.ReadResponse(br, &http.Request{Method: tc.method})
				}
				require.NoError(t, err)
				require.Equal(t, http.StatusGatewayTimeout, resp.StatusCode, "%+v %v", tc, headers)
				require.Equal(t, tc.infos, infos, "%+v %v", tc, headers)
				require.Equal(t, testResponseTimeout, time.Since(start), "%+v %v", tc, headers)
				// The client's connection stays in use.
				_, err = io.Copy(io.Discard, resp.Body)
				require.NoError(t, err)

				start = time.Now()
				r := h2.wait(h2.send(h2Req(tc.method, tc.path, headers...), true))
				require.False(t, r.rst, "%+v %v", tc, headers)
				require.Equal(t, http.StatusGatewayTimeout, r.status, "%+v %v", tc, headers)
				require.Len(t, r.infos, tc.infos, "%+v %v", tc, headers)
				require.Equal(t, testResponseTimeout, time.Since(start), "%+v %v", tc, headers)
				requests += 2
			}
		}
		if directIdle == 0 {
			require.Equal(t, uint64(requests), p.b.metrics.httpErrors.Load())
		}
	})
}

// The limit is for the header only. An origin can pause for any time after it,
// and a client can take any time to upload.
func TestOriginResponseTimeoutLeavesStreams(t *testing.T) {
	const pause = 2 * testResponseTimeout
	origin := func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		time.Sleep(testResponseTimeout - time.Second)
		if r.URL.Path == "/length" { // stays on the paths without http.ReadResponse
			w.Header().Set("Content-Length", "18")
		}
		for i := range 3 {
			if i > 0 {
				time.Sleep(pause)
			}
			_, _ = io.WriteString(w, "event\n")
			_ = http.NewResponseController(w).Flush()
		}
	}
	eachPath(t, func(t *testing.T, directIdle int) {
		p := startBubbleProxy(t, directIdle, origin)
		limitResponses(t, p.b, testResponseTimeout)
		h1 := p.dial(t, "http/1.1")
		require.NoError(t, h1.SetReadDeadline(time.Time{}))
		br := bufio.NewReader(h1)
		response := func() {
			resp, err := http.ReadResponse(br, nil)
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, "event\nevent\nevent\n", string(body))
		}
		get := func() {
			for _, path := range []string{"/length", "/chunked"} {
				fmt.Fprintf(h1, rawGet, path)
				response()
			}
		}
		get()
		_, _ = io.WriteString(h1, "POST /length HTTP/1.1\r\nHost: one.test\r\nContent-Length: 2\r\n\r\na")
		time.Sleep(pause)
		_, _ = io.WriteString(h1, "b")
		response()
		get() // net/http has the connection since the upload.

		conn := p.dial(t, "h2")
		require.NoError(t, conn.SetReadDeadline(time.Time{}))
		h2 := newRawH2ClientOn(t, conn)
		for _, path := range []string{"/length", "/chunked"} {
			for _, fields := range [][][2]string{h2Req("GET", path, ae), h2Req("GET", path, ae, viaNetHTTP)} {
				r := h2.wait(h2.send(fields, true))
				require.False(t, r.rst)
				require.Equal(t, http.StatusOK, r.status)
				require.Equal(t, "event\nevent\nevent\n", string(r.body))
			}
		}
		id := h2.send(h2Req("POST", "/length", ae), false)
		require.NoError(t, h2.fr.WriteData(id, false, []byte("a")))
		time.Sleep(pause)
		require.NoError(t, h2.fr.WriteData(id, true, []byte("b")))
		require.Equal(t, http.StatusOK, h2.wait(id).status)
	})
}

// A request that timed out on a reused connection has reached the origin, so it
// must not be sent again. Connections that did respond in time stay in use.
func TestOriginResponseTimeoutOnReusedConnection(t *testing.T) {
	const limit = 500 * time.Millisecond
	for _, directIdle := range []int{0, 8} {
		if directIdle > 0 && !supportsIdleCheck {
			continue
		}
		for _, proto := range []string{"HTTP/1.1", "HTTP/2", "HTTP/3"} {
			t.Run(fmt.Sprintf("%s/direct=%d", proto, directIdle), func(t *testing.T) {
				t.Parallel() // Most of the time is spent waiting.
				release := make(chan struct{})
				origin, host, port := startRawOrigin(t, func(req string) string {
					if strings.Contains(req, " /silent ") {
						<-release
					}
					return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
				})
				defer close(release)
				b, addr, roots := startBackend(t, host, port, backendOptions{
					standard:  directIdle == 0,
					transport: &http.Transport{DialContext: dialLoopback, ResponseHeaderTimeout: limit},
				})
				var get func(string) int
				switch proto {
				case "HTTP/1.1":
					conn := dialDirectH1TLS(t, addr, roots, "http/1.1")
					br := bufio.NewReader(conn)
					get = func(path string) int {
						fmt.Fprintf(conn, rawGet, path)
						resp, err := http.ReadResponse(br, nil)
						require.NoError(t, err)
						_, err = io.Copy(io.Discard, resp.Body)
						require.NoError(t, err)
						return resp.StatusCode
					}
				case "HTTP/2":
					client := newRawH2Client(t, addr, roots)
					get = func(path string) int { return client.wait(client.get(path)).status }
				case "HTTP/3":
					handler := b.HTTP3Handler(t.Context())
					get = func(path string) int {
						r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://one.test"+path, nil)
						r.Header.Set("Accept-Encoding", "identity")
						w := httptest.NewRecorder()
						handler.ServeHTTP(w, r)
						return w.Code
					}
				}
				require.Equal(t, http.StatusOK, get("/"))
				time.Sleep(limit + limit/5) // The first deadline must not end the second request.
				require.Equal(t, http.StatusOK, get("/"))
				require.Equal(t, http.StatusGatewayTimeout, get("/silent"))
				origin.mu.Lock()
				defer origin.mu.Unlock()
				require.Equal(t, 1, origin.accepts, "opened another connection")
				require.Len(t, origin.reqs, 3, "sent a request again")
			})
		}
	}
}

// A timeout sets a pool member aside like any other failure, whatever protocol
// the origin speaks.
func TestOriginResponseTimeoutInPool(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTPS/1.1", "HTTPS/2"} {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			tr := &http.Transport{
				ResponseHeaderTimeout: 500 * time.Millisecond, ForceAttemptHTTP2: true,
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // loopback test origin
			}
			defer tr.CloseIdleConnections()
			start := func(h http.HandlerFunc) config.OriginConfig {
				s := httptest.NewUnstartedServer(h)
				s.EnableHTTP2 = proto == "HTTPS/2"
				if proto == "HTTP/1.1" {
					s.Start()
				} else {
					s.StartTLS()
				}
				t.Cleanup(s.Close)
				origin := originAt(t, s.Listener.Addr().String())
				if proto != "HTTP/1.1" {
					origin.OriginScheme = "https"
				}
				return origin
			}
			silent := start(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
			other := start(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
			b, results := completionBackend(t, httptest.NewServer(http.NotFoundHandler()))
			b.origins = newOriginRouter(config.BackendConfig{TerminateTLS: true, Origins: []config.OriginConfig{silent, other}})
			defer b.StopHealthChecks()
			b.origins.transport = tr
			b.ReverseProxy.Transport = b.origins
			warmOrigins(b.origins.fallback)
			for i := range 4 {
				w := httptest.NewRecorder()
				b.serveProxy(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://one.test/", nil), hooks.RequestCtx{}, hooks.RequestCtx{}, time.Now())
				want := http.StatusNoContent
				if i == 0 {
					want = http.StatusGatewayTimeout
				}
				require.Equal(t, want, w.Code)
				require.Equal(t, want, (<-results).Status)
			}
		})
	}
}
