package backend

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/internal/proxy_router"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/stretchr/testify/require"
)

// routeOneTest makes b the backend of one.test, as in a running server, so
// that it refuses requests for other hosts.
func routeOneTest(b *Backend) {
	NewProxy(proxy_router.SniSniffer{}, map[string]*Backend{"one.test": b}, nil)
}

func TestServesHost(t *testing.T) {
	long := strings.Repeat("a", 63)
	exact, wildcard, tunnel, other := &Backend{TerminateTLS: true}, &Backend{TerminateTLS: true}, &Backend{}, &Backend{}
	backends := map[string]*Backend{"api.one.test": exact, "*.one.test": wildcard, "tunnel.one.test": tunnel}
	for _, fallback := range []*Backend{nil, other} {
		NewProxy(proxy_router.SniSniffer{}, backends, fallback)
		for host, owner := range map[string]*Backend{
			"api.one.test": exact, "API.One.Test.:8443": exact,
			"www.one.test": wildcard, "WWW.one.test.": wildcard, long + ".one.test:443": wildcard,
			"tunnel.one.test": tunnel,
			"one.test":        fallback, "a.b.one.test": fallback, "": fallback, "one.test.evil": fallback, long + "a.one.test": fallback,
			"api.one.test:": fallback, "api.one.test:http": fallback, "a_b.one.test": fallback, "*.one.test": fallback,
		} {
			for _, b := range []*Backend{exact, wildcard, tunnel, other} {
				if b == other && fallback == nil {
					continue
				}
				require.Equal(t, b == owner, b.servesHost([]byte(host)), "%q", host)
			}
			// The caller's bytes are forwarded to the origin.
			raw := []byte(host)
			exact.servesHost(raw)
			require.Equal(t, host, string(raw))
		}
	}
}

func TestServesHostDoesNotAllocate(t *testing.T) {
	exact, wildcard := &Backend{}, &Backend{}
	NewProxy(proxy_router.SniSniffer{}, map[string]*Backend{
		"a-rather-long-name.for-one-of-the-services.test": exact, "*.for-one-of-the-services.test": wildcard,
	}, nil)
	for host, b := range map[string]*Backend{
		"a-rather-long-name.for-one-of-the-services.test":       exact,
		"A-Rather-Long-Name.for-one-of-the-services.test.:8443": exact,
		"another-long-name.for-one-of-the-services.test":        wildcard,
		"Another-Long-Name.for-one-of-the-services.test.:8443":  wildcard,
	} {
		raw := []byte(host)
		require.True(t, b.servesHost(raw))
		require.Zero(t, testing.AllocsPerRun(1000, func() { b.servesHost(raw) }), host)
		require.Zero(t, testing.AllocsPerRun(1000, func() { b.servesHostString(host) }), host)
	}
}

// The origin is only asked for the backend's own host, and any spelling of that
// stays on the direct path.
func TestDirectPathChecksHost(t *testing.T) {
	get := func(authority string, extra ...[2]string) [][2]string {
		fields := [][2]string{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}}
		if authority != "" {
			fields = append(fields, [2]string{":authority", authority})
		}
		return append(append(fields, ae), extra...)
	}
	for _, idle := range []int{0, 8} {
		origin, host, port := startRawOrigin(t, func(string) string {
			return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"
		})
		b, addr, roots := startBackend(t, host, port, backendOptions{standard: idle == 0})
		c := newRawH2Client(t, addr, roots)
		var served, fast uint64
		for _, tc := range []struct {
			fields [][2]string
			status int
			fast   bool
		}{
			{get("one.test"), 200, true},
			{get("One.Test.:8443"), 200, true},
			{get("two.test"), 421, false},
			{get("one.test"), 200, true},
			// The origin gets :authority. A different Host has no effect.
			{get("one.test", [2]string{"host", "two.test"}), 200, false},
			{get("two.test", [2]string{"host", "one.test"}), 421, false},
			{get("", [2]string{"host", "one.test"}), 200, false},
			{get("", [2]string{"host", "two.test"}), 421, false},
			{get(""), 421, false},
		} {
			require.Equal(t, tc.status, c.wait(c.send(tc.fields, true)).status, "%v", tc.fields)
			if idle > 0 {
				served++
				if tc.fast {
					fast++
				}
				f, s := h2PathCounts(b, c.conn)
				require.Equal(t, []uint64{fast, served - fast}, []uint64{f, s}, "%v", tc.fields)
			}
		}

		conn := dialDirectH1TLS(t, addr, roots, "http/1.1")
		br := bufio.NewReader(conn)
		h1 := func(host string) int {
			_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+host+"\r\nAccept-Encoding: identity\r\n\r\n")
			require.NoError(t, err)
			res, err := http.ReadResponse(br, nil)
			require.NoError(t, err)
			_, err = io.Copy(io.Discard, res.Body)
			require.NoError(t, err)
			return res.StatusCode
		}
		require.Equal(t, 200, h1("one.test"))
		require.Equal(t, 200, h1("One.Test.:8443"))
		if idle > 0 {
			b.directMu.Lock()
			require.Len(t, b.directConns, 1, "the connection must stay on the direct path")
			b.directMu.Unlock()
		}
		require.Equal(t, 421, h1("two.test"))
		require.Equal(t, 200, h1("one.test"))

		origin.mu.Lock()
		require.Len(t, origin.reqs, 5+3)
		for _, req := range origin.reqs {
			require.Contains(t, strings.ToLower(req), "\r\nhost: one.test")
			require.NotContains(t, req, "two.test")
		}
		origin.mu.Unlock()
	}
}

// After an upgrade the proxy only copies bytes. A client must not get one that
// lets it send more requests, because nothing would check their host and path.
func TestUpgradeToHTTPIsNotForwarded(t *testing.T) {
	upgradeLine := regexp.MustCompile("(?i)\r\nupgrade: ([^\r]*)")
	for _, idle := range []int{0, 8} {
		origin, host, port := startRawOrigin(t, func(req string) string {
			if m := upgradeLine.FindStringSubmatch(req); m != nil {
				return "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + m[1] + "\r\n\r\n"
			}
			return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
		})
		_, addr, roots := startBackend(t, host, port, backendOptions{standard: idle == 0})
		for header, status := range map[string]int{
			"Upgrade: h2c": 200,
			"Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__": 200,
			"Connection: Upgrade\r\nUpgrade: H2C":                                                     200,
			"Connection: Upgrade\r\nUpgrade: h2c-14":                                                  200,
			"Connection: Upgrade\r\nUpgrade: websocket, h2c":                                          200,
			"Connection: Upgrade\r\nUpgrade: websocket\r\nUpgrade: h2c":                               200,
			"Connection: Upgrade\r\nUpgrade: TLS/1.2":                                                 200,
			"Connection: Upgrade\r\nUpgrade: tls/1.0,HTTP/1.1":                                        200,
			"Connection: Upgrade\r\nUpgrade: HTTP/2.0":                                                200,
			"Connection: Upgrade\r\nUpgrade: websocket":                                               101,
			"Connection: Upgrade\r\nUpgrade: SPDY/3.1":                                                101,
		} {
			conn := dialDirectH1TLS(t, addr, roots, "http/1.1")
			br := bufio.NewReader(conn)
			_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: one.test\r\n"+header+"\r\n\r\n")
			require.NoError(t, err)
			res, err := http.ReadResponse(br, nil)
			require.NoError(t, err)
			require.Equal(t, status, res.StatusCode, header)
			origin.mu.Lock()
			got := strings.ToLower(origin.reqs[len(origin.reqs)-1])
			origin.mu.Unlock()
			if status == http.StatusSwitchingProtocols {
				require.Contains(t, got, "\r\nupgrade: ", header)
				continue
			}
			for _, name := range []string{"connection", "upgrade", "http2-settings"} {
				require.NotContains(t, got, "\r\n"+name+":", header)
			}
			// The proxy still reads the next request itself.
			_, err = io.Copy(io.Discard, res.Body)
			require.NoError(t, err)
			_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: two.test\r\n\r\n")
			require.NoError(t, err)
			res, err = http.ReadResponse(br, nil)
			require.NoError(t, err)
			require.Equal(t, http.StatusMisdirectedRequest, res.StatusCode, header)
		}
	}
}

// Like a missing client certificate, a wrong host ends the request before the
// proxy handles it, so hooks and metrics do not see it.
func TestMisdirectedRequestsAreNotObserved(t *testing.T) {
	called := 0
	b := forwardingBackend(t, func(*http.Request) (*http.Response, error) {
		called++
		return &http.Response{Header: make(http.Header), StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
	b.metrics = &Metrics{}
	b.hookPlan = config.BackendHookPlan{
		Request: []hooks.ResolvedHook{{Registration: hooks.Registration{Kind: hooks.OnRequestReceived,
			Handler: hooks.RequestHook(func(context.Context, hooks.RequestCtx) error { called++; return nil })}}},
		Completion: []hooks.ResolvedHook{{Registration: hooks.Registration{Kind: hooks.OnRequestCompleted,
			Handler: hooks.CompletionHook(func(context.Context, hooks.ResponseCtx) error { called++; return nil })}}},
	}
	routeOneTest(b)
	send := func(host string) int {
		w := httptest.NewRecorder()
		b.serveHTTP(w, httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil))
		return w.Code
	}
	require.Equal(t, http.StatusMisdirectedRequest, send("two.test"))
	require.Zero(t, called)
	require.Zero(t, b.metrics.requests.count)
	require.Equal(t, http.StatusNoContent, send("one.test"))
	finishHooks(t, b)
	require.Equal(t, 3, called)
	require.Equal(t, uint64(1), b.metrics.requests.count)
}
