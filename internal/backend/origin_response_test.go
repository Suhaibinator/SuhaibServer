package backend

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

type tripper func(*http.Request) (*http.Response, error)

func (f tripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// eachResponsePath is eachForwardingPath with a second round, in which the
// header is too long for the direct HTTP/1.1 server. That hands the connection
// to net/http, but the request still goes to the origin directly.
func eachResponsePath(t *testing.T, origin config.OriginConfig, test func(t *testing.T, client http.RoundTripper)) {
	eachForwardingPath(t, origin, func(t *testing.T, _ *Backend, client http.RoundTripper) {
		test(t, client)
		test(t, tripper(func(r *http.Request) (*http.Response, error) {
			if tr, ok := client.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
			r.Header.Set("X-Long", strings.Repeat("x", directH1MaxFastHeader))
			return client.RoundTrip(r)
		}))
	})
}

// Only the origin knows what it sends. If it does not say, neither does the
// proxy, whose guess would undo "X-Content-Type-Options: nosniff".
func TestUntypedResponseStaysUntyped(t *testing.T) {
	const page, header = "<html>hi</html>", "HTTP/1.1 200 OK\r\nX-Content-Type-Options: nosniff\r\n"
	replies := map[string]string{
		"/length":    header + "Content-Length: 15\r\n\r\n" + page,
		"/chunked":   header + "Transfer-Encoding: chunked\r\n\r\nf\r\n" + page + "\r\n0\r\n\r\n",
		"/hop":       header + "Connection: X-Hop\r\nContent-Length: 15\r\n\r\n" + page,
		"/hints":     "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n" + header + "Content-Length: 15\r\n\r\n" + page,
		"/typed":     header + "Content-Type: x/y\r\nContent-Length: 15\r\n\r\n" + page,
		"/typed-hop": header + "Content-Type: x/y\r\nConnection: X-Hop\r\nContent-Length: 15\r\n\r\n" + page,
		"/invalid":   "HTTP/1.1 twohundred\r\n\r\n",
	}
	_, host, port := startRawOrigin(t, func(req string) string { return replies[strings.Fields(req)[1]] })
	origin := config.OriginConfig{OriginServer: host, OriginPort: port}
	eachResponsePath(t, origin, func(t *testing.T, client http.RoundTripper) {
		for path := range replies {
			resp, body, err := get(t, client, http.MethodGet, path, nil)
			require.NoError(t, err, path)
			if path == "/invalid" { // The proxy's own page has a type.
				require.Equal(t, http.StatusBadGateway, resp.StatusCode)
				require.Equal(t, "text/plain; charset=utf-8", resp.Header.Get("Content-Type"))
				continue
			}
			require.Equal(t, page, body, path)
			require.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"), path)
			var want []string
			if strings.HasPrefix(path, "/typed") {
				want = []string{"x/y"}
			}
			require.Equal(t, want, resp.Header.Values("Content-Type"), path)
		}
	})
}

func TestUntypedResponseWithCompletionHook(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header()["Content-Type"] = nil
		_, _ = io.WriteString(w, "<html>hi</html>")
	}))
	defer origin.Close()
	b, results := completionBackend(t, origin)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := b.buildRequestContext(r, "", nil)
		b.serveProxy(w, r, rc, rc, time.Now())
	}))
	defer proxy.Close()
	resp, err := proxy.Client().Get(proxy.URL)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "<html>hi</html>", string(body))
	require.NotContains(t, resp.Header, "Content-Type")
	require.NotContains(t, (<-results).Headers, "Content-Type")
}

// Neither an informational nor a 204 response may have a Content-Length. HTTP/2
// and HTTP/3 clients refuse a response that does not have the promised body.
func TestNoContentLengthWithoutContent(t *testing.T) {
	const noContent = "HTTP/1.1 204 No Content\r\nX-Kept: 1\r\n"
	replies := map[string]string{
		"/none":       noContent + "\r\n",
		"/zero":       noContent + "Content-Length: 0\r\n\r\n",
		"/five":       noContent + "Content-Length: 5\r\n\r\n",
		"/alive":      noContent + "Connection: keep-alive\r\nContent-Length: 0\r\n\r\n",
		"/zero-alive": noContent + "Content-Length: 0\r\nConnection: keep-alive\r\n\r\n",
		"/hints":      "HTTP/1.1 103 Early Hints\r\nX-Kept: 1\r\nContent-Length: 5\r\n\r\n" + noContent + "Content-Length: 5\r\n\r\n",
		"/page":       "HTTP/1.1 200 OK\r\nX-Kept: 1\r\nContent-Length: 0\r\n\r\n",
	}
	_, host, port := startRawOrigin(t, func(req string) string { return replies[strings.Fields(req)[1]] })
	origin := config.OriginConfig{OriginServer: host, OriginPort: port}
	eachResponsePath(t, origin, func(t *testing.T, client http.RoundTripper) {
		for path := range replies {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				what := method + " " + path
				var hints []string
				trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
					hints = append(hints, fmt.Sprint(code, h.Get("X-Kept"), h["Content-Length"]))
					return nil
				}}
				traced := tripper(func(r *http.Request) (*http.Response, error) {
					return client.RoundTrip(r.WithContext(httptrace.WithClientTrace(r.Context(), trace)))
				})
				resp, body, err := get(t, traced, method, path, nil)
				require.NoError(t, err, what)
				require.Empty(t, body, what)
				require.Equal(t, "1", resp.Header.Get("X-Kept"), what)
				if path == "/page" {
					require.Equal(t, http.StatusOK, resp.StatusCode, what)
					require.Equal(t, "0", resp.Header.Get("Content-Length"), what)
					continue
				}
				require.Equal(t, http.StatusNoContent, resp.StatusCode, what)
				require.NotContains(t, resp.Header, "Content-Length", what)
				require.NotContains(t, resp.Header, "Connection", what)
				if path == "/hints" {
					require.Equal(t, []string{"1031[]"}, hints, what)
				} else {
					require.Empty(t, hints, what)
				}
			}
		}
	})
}

type headerLog struct {
	http.ResponseWriter
	got []string
}

func (w *headerLog) WriteHeader(code int) {
	w.got = append(w.got, fmt.Sprint(code, w.Header()["Content-Length"]))
}

// Servers other than net/http pass on what they get.
func TestBodylessHintsHaveNoContentLength(t *testing.T) {
	if !supportsIdleCheck {
		t.Skip("direct forwarding unavailable")
	}
	_, host, port := startRawOrigin(t, func(string) string {
		return "HTTP/1.1 103 Early Hints\r\nContent-Length: 5\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	})
	b, _, _ := startBackend(t, host, port, backendOptions{})
	w := &headerLog{ResponseWriter: httptest.NewRecorder()}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.Header.Set("Accept-Encoding", "identity")
	require.True(t, b.serveBodyless(w, r, "192.0.2.1"))
	require.Equal(t, []string{"103 []", "200 [0]"}, w.got)
}

// Completion hooks must learn which header the client got, not the origin's.
func TestCompletionHooksGetSentHeader(t *testing.T) {
	const alt = `h3=":443"; ma=86400`
	const page = "HTTP/1.1 200 OK\r\nX-A: 1\r\n"
	tests := map[string]struct {
		reply string
		want  http.Header
	}{
		"/page": {page + "Content-Length: 0\r\n\r\n", http.Header{"Alt-Svc": {alt}, "X-A": {"1"}, "Content-Length": {"0"}}},
		"/none": {"HTTP/1.1 204 No Content\r\nX-A: 1\r\nContent-Length: 5\r\n\r\n", http.Header{"Alt-Svc": {alt}, "X-A": {"1"}}},
		// ReverseProxy sends what the header had before with the hints only.
		"/hints":       {"HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\n" + page + "Content-Length: 0\r\n\r\n", http.Header{"X-A": {"1"}, "Content-Length": {"0"}}},
		"/trailer":     {page + "Trailer: X-T\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: 1\r\n\r\n", http.Header{"Alt-Svc": {alt}, "X-A": {"1"}, "Trailer": {"X-T"}}},
		"/alternative": {page + "Alt-Svc: a\r\nContent-Length: 0\r\n\r\n", http.Header{"X-A": {"1"}, "Alt-Svc": {alt, "a"}, "Content-Length": {"0"}}},
		"/bad":         {"nonsense\r\n\r\n", http.Header{"Alt-Svc": {alt}, "Content-Type": {"text/plain; charset=utf-8"}, "X-Content-Type-Options": {"nosniff"}}},
		"/upgrade":     {"HTTP/1.1 101 Switching Protocols\r\nX-A: 1\r\nContent-Length: 5\r\nTrailer: X-T\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n", http.Header{"Alt-Svc": {alt}, "X-A": {"1"}, "Connection": {"Upgrade"}, "Upgrade": {"x"}}},
	}
	_, host, port := startRawOrigin(t, func(req string) string { return tests[strings.Fields(req)[1]].reply })
	b := localHTTPBackend(t, config.BackendConfig{Hostname: "one.test", OriginServer: host, OriginPort: port})
	routeOneTest(b)
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	b.SetOriginTransport(tr)
	results := make(chan hooks.ResponseCtx, 1)
	b.hookPlan.Completion = []hooks.ResolvedHook{{Registration: hooks.Registration{Kind: hooks.OnRequestCompleted,
		Handler: hooks.CompletionHook(func(_ context.Context, rc hooks.ResponseCtx) error { results <- rc; return nil })}}}
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", alt) // as the proxy does when it offers HTTP/3
		b.serveHTTP(w, r)
	}))
	defer proxy.Close()
	clientTLS := proxy.Client().Transport.(*http.Transport).TLSClientConfig
	for path, tc := range tests {
		t.Run(path[1:], func(t *testing.T) {
			conn, err := tls.Dial("tcp", proxy.Listener.Addr().String(), clientTLS)
			require.NoError(t, err)
			defer conn.Close()
			upgrade := ""
			if path == "/upgrade" {
				upgrade = "Connection: Upgrade\r\nUpgrade: x\r\n"
			}
			_, err = io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: one.test\r\n"+upgrade+"\r\n")
			require.NoError(t, err)
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, nil)
			require.NoError(t, err)
			if resp.StatusCode == http.StatusEarlyHints {
				resp, err = http.ReadResponse(br, nil)
				require.NoError(t, err)
			}
			conn.Close()
			rc := <-results
			require.Equal(t, resp.StatusCode, rc.Status)
			require.Equal(t, tc.want, rc.Headers)
			for name, values := range rc.Headers {
				if name == "Trailer" { // ReadResponse moves it.
					require.Equal(t, http.Header{"X-T": nil}, resp.Trailer)
				} else {
					require.Equal(t, values, resp.Header[name], name)
				}
			}
		})
	}
}

// If the client resets its stream, WriteHeader of net/http's HTTP/2 server returns
// while the header is still being sent. Changing it then can crash the process.
// Only the race detector reports it without the exact timing.
func TestResetDuringInformationalResponse(t *testing.T) {
	origin := localOrigin(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Hint", "1")
		for range 20 {
			w.WriteHeader(http.StatusEarlyHints)
		}
		_, _ = io.WriteString(w, "ok")
	})
	for name, directIdle := range map[string]int{"standard": 0, "direct": 8} {
		t.Run(name, func(t *testing.T) {
			b := localHTTPBackend(t, config.BackendConfig{OriginServer: origin.OriginServer, OriginPort: origin.OriginPort, DirectHTTPMaxIdle: directIdle})
			b.SetOriginTransport(&http.Transport{DialContext: dialLoopback, DisableCompression: true})
			require.Equal(t, directIdle > 0, b.direct != nil)
			b.UseMTLS = func(*url.URL) bool { return false } // so that net/http serves the client
			tcp, _, roots := serveLocalBackend(t, b)
			c := newRawH2Client(t, tcp, roots)
			direct := [2]string{"accept-encoding", "gzip"} // so that directRequest can serve it
			for range 500 {
				id := c.get("/", direct)
				for c.resp(id).infos == nil {
					require.True(t, c.readFrame())
				}
				require.NoError(t, c.fr.WriteRSTStream(id, http2.ErrCodeCancel))
			}
			id := c.get("/", direct)
			require.Equal(t, http.StatusOK, c.wait(id).status)
			require.Len(t, c.resp(id).infos, 20)
			require.Equal(t, "1", c.resp(id).infoHdrs[19].Get("X-Hint"))
			require.Len(t, c.resp(id).infoHdrs[19], 1)
		})
	}
}

// An origin that answers GET with chunks cannot say how long the body is when it
// answers HEAD. A length of 0 would be wrong, and caches would believe it.
func TestHeadOfUnknownLength(t *testing.T) {
	origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/known" {
			w.Header().Set("Content-Length", "5")
		} else {
			w.WriteHeader(http.StatusOK)
			_ = http.NewResponseController(w).Flush()
		}
		_, _ = io.WriteString(w, "hello")
	})
	for _, observed := range []bool{false, true} {
		for name, b := range uploadPaths(t, origin) {
			var results <-chan hooks.ResponseCtx
			if observed {
				results = observeUploads(b)
			}
			tcp, udp, roots := serveLocalBackend(t, b)
			for proto, client := range clientsOf(t, tcp, udp, roots) {
				t.Run(fmt.Sprintf("%s/%s/observed=%t", name, proto, observed), func(t *testing.T) {
					for path, want := range map[string][]string{"/unknown": nil, "/known": {"5"}} {
						resp, _, err := get(t, client, http.MethodHead, path, nil)
						require.NoError(t, err)
						require.Equal(t, http.StatusOK, resp.StatusCode)
						require.Equal(t, want, resp.Header["Content-Length"], path)
						if observed {
							result := <-results
							require.Equal(t, want, result.Headers["Content-Length"], path)
						}
					}
				})
			}
		}
	}
}
