package server

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
)

// ask sends a request with these headers and returns those the origin got.
func (p *policyProxy) ask(t *testing.T, tr http.RoundTripper, host, method string, header http.Header) http.Header {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "https://"+p.secure+"/", nil)
	require.NoError(t, err)
	req.Host = host
	req.Header = with(http.Header{}, header)
	req.Header["User-Agent"] = nil // The Go clients would add their own.
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return p.lastHeader()
}

func (p *policyProxy) lastHeader() http.Header {
	header, _ := p.header.Swap(http.Header(nil)).(http.Header)
	header.Del("Accept-Encoding")
	header.Del("Content-Length") // of POST
	return header
}

// forwarded is what an origin is told about a direct client at 127.0.0.1.
func forwarded(host string) http.Header {
	return http.Header{
		"X-Forwarded-For":      {"127.0.0.1"},
		"X-Forwarded-Host":     {host},
		"X-Forwarded-Proto":    {"https"},
		"X-Original-Remote-Ip": {"127.0.0.1"},
		"X-Real-Ip":            {"127.0.0.1"},
	}
}

func with(header, extra http.Header) http.Header {
	header = header.Clone()
	maps.Copy(header, extra)
	return header
}

// These backends cover each way in which a request reaches an origin: through
// ReverseProxy, on the direct path, and on both after a policy or a hook.
func forwardingBackends(t *testing.T, hook func(hooks.RequestCtx)) *Config {
	t.Cleanup(hooks.ResetRegistryForTesting)
	require.NoError(t, hooks.Register(hooks.Registration{
		Name: "test", Kind: hooks.OnRequestReceived,
		Handler: hooks.RequestHook(func(_ context.Context, rc hooks.RequestCtx) error {
			hook(rc)
			return nil
		}),
	}))
	policy := &MTLSPolicy{Paths: []string{"/admin"}}
	return &Config{
		Hooks: []HookConfig{{Name: "test", Kind: hooks.OnRequestReceived}},
		Backends: []BackendConfig{
			{Hostname: "standard.test"},
			{Hostname: "direct.test", DirectHTTPMaxIdle: 8},
			{Hostname: "policy.test", MTLSPolicy: policy, DirectHTTPMaxIdle: 8},
			{Hostname: "hook.test", Hooks: BackendHooks{OnRequestReceived: []string{"test"}}, DirectHTTPMaxIdle: 8},
		},
	}
}

func eachForwardingPath(t *testing.T, p *policyProxy, test func(t *testing.T, tr http.RoundTripper, host, method string)) {
	for _, host := range []string{"standard.test", "direct.test", "policy.test", "hook.test"} {
		for _, proto := range []string{"h1", "h2", "h3"} {
			tr := p.transport(t, host, proto)
			for _, method := range []string{"GET", "HEAD", "POST"} {
				t.Run(host+"/"+proto+"/"+method, func(t *testing.T) { test(t, tr, host, method) })
			}
		}
	}
}

// A client is not a trusted proxy, so nothing that it says about itself reaches
// the origin, in no spelling that an origin might take for one of these headers.
func TestClientCannotSpoofForwardingHeaders(t *testing.T) {
	p := startConfigProxy(t, forwardingBackends(t, func(hooks.RequestCtx) {}))
	eachForwardingPath(t, p, func(t *testing.T, tr http.RoundTripper, host, method string) {
		require.Equal(t, forwarded(host), p.ask(t, tr, host, method, nil))

		require.Equal(t, forwarded(host), p.ask(t, tr, host, method, http.Header{
			"Forwarded":            {"for=6.6.6.6;host=evil.test"},
			"X-Forwarded-For":      {"6.6.6.6", "7.7.7.7"},
			"X-Forwarded-Host":     {"evil.test"},
			"X-Forwarded-Proto":    {"http"},
			"X-Original-Remote-Ip": {"6.6.6.6"},
			"X-Real-Ip":            {"6.6.6.6"},
		}))

		// PHP and other origins with CGI-style names do not distinguish these.
		spoofed := http.Header{}
		for name := range forwarded(host) {
			for _, sep := range []string{"_", "."} {
				spoofed[strings.ReplaceAll(name, "-", sep)] = []string{"6.6.6.6"}
				spoofed[strings.Replace(name, "-", sep, 1)] = []string{"6.6.6.6"}
			}
		}
		require.Equal(t, forwarded(host), p.ask(t, tr, host, method, spoofed))

		// The direct path writes long header lists in another way.
		many := http.Header{}
		for i := range 40 {
			many.Set(fmt.Sprintf("X-Other-%d", i), "1")
		}
		require.Equal(t, with(forwarded(host), many), p.ask(t, tr, host, method, with(spoofed, many)))

		// Similar names mean something else.
		other := http.Header{
			"X-Forwarded-Port": {"1"}, "X-Real-Ips": {"2"}, "Xarealbip": {"3"}, "X_custom": {"4"}, "Forwarder": {"5"},
		}
		require.Equal(t, with(forwarded(host), other), p.ask(t, tr, host, method, other))
	})
}

// HTTP/1.1 clients list headers in Connection that are for the next hop only.
// They must not be able to list those that the proxy or a hook adds.
func TestClientCannotRemoveForwardingHeaders(t *testing.T) {
	p := startConfigProxy(t, forwardingBackends(t, func(rc hooks.RequestCtx) {
		// A hook does not see a forged address either.
		rc.Req.Header.Set("X-User", "["+rc.Req.Header.Get("X-Forwarded-For")+"] "+rc.Req.Header.Get("X-Real-IP"))
	}))
	const all = "x-real-ip, X-Forwarded-For,X-Forwarded-Host, X-Forwarded-Proto, X-Original-Remote-Ip, X-User, X-Hop"
	for _, host := range []string{"standard.test", "direct.test", "policy.test", "hook.test"} {
		want := forwarded(host)
		if host == "hook.test" {
			want.Set("X-User", "[] 127.0.0.1")
		}
		for header, extra := range map[string]http.Header{
			"Connection: " + all + "\r\n": nil,
			"Connection: close, " + all + "\r\nConnection: X-Real-IP\r\nX-Real-IP: 6.6.6.6\r\nX-Forwarded-For: 6.6.6.6\r\n": nil,
			"Connection: " + all + ", keep-alive\r\nX-User: client\r\nKeep-Alive: timeout=5\r\n":                            nil,
			// These still have their usual meaning.
			"Connection: X-Real-IP, Upgrade\r\nUpgrade: websocket\r\n":    {"Connection": {"Upgrade"}, "Upgrade": {"websocket"}},
			"Connection: TE, X-Real-IP\r\nTE: trailers\r\n":               {"Te": {"trailers"}},
			"Connection: X-Real-IP\r\nUpgrade: websocket\r\nX-End: 1\r\n": {"X-End": {"1"}},
		} {
			for _, version := range []string{"1.0", "1.1"} {
				request := fmt.Sprintf("GET / HTTP/%s\r\nHost: %s\r\nAccept-Encoding: identity\r\nX-Hop: 1\r\n%s\r\n", version, host, header)
				require.Equal(t, http.StatusOK, p.sendHeader(t, host, request), request)
				got := p.lastHeader()
				if strings.Contains(header, all) {
					require.NotContains(t, got, "X-Hop", request)
				}
				got.Del("X-Hop")
				require.Equal(t, with(want, extra), got, request)
			}
		}
	}
}

// Proxies such as HAProxy pass on what their clients list in Connection. That
// must not remove what a trusted proxy says about those clients.
func TestConnectionKeepsHeadersOfTrustedProxies(t *testing.T) {
	said := http.Header{
		"Forwarded":         {"for=203.0.113.7;host=www.test"},
		"X-Forwarded-For":   {"203.0.113.7, 127.0.0.1"}, // the last one is appended
		"X-Forwarded-Host":  {"www.test"},
		"X-Forwarded-Proto": {"http"},
		"X-Real-Ip":         {"203.0.113.7"},
	}
	const fields = "Forwarded: for=203.0.113.7;host=www.test\r\nX-Forwarded-For: 203.0.113.7\r\n" +
		"X-Forwarded-Host: www.test\r\nX-Forwarded-Proto: http\r\nX-Real-IP: 203.0.113.7\r\n" +
		// The trusted proxy does not know these, so they are from its client.
		"X-Original-Remote-Ip: 6.6.6.6\r\nX_Real_IP: 6.6.6.6\r\nX-Forwarded_For: 6.6.6.6\r\nX_Forwarded_Host: evil.test\r\n" +
		"X-Hop: 1\r\nX_hop: 1\r\nX-Real-Ips: 1\r\nX-Forwarded-Port: 1\r\nX-End: 1\r\n"

	names := []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Original-Remote-Ip", "X-Real-IP"}
	// Each entry has the lines of Connection for one request.
	lists := [][]string{names, {strings.Join(names, ",")}, {"close, " + strings.Join(names, " ,\t"), "x-real-ip"}}
	for _, name := range names {
		underscores := strings.ReplaceAll(name, "-", "_")
		lists = append(lists, []string{name}, []string{"keep-alive", strings.ToLower(name)}, []string{"X-Hop, " + strings.ToUpper(name)},
			[]string{underscores}, []string{underscores + ", " + name})
	}
	for client, trusted := range map[string][]string{"trusted": {"127.0.0.1"}, "untrusted": nil} {
		cfg := forwardingBackends(t, func(rc hooks.RequestCtx) {
			h := rc.Req.Header
			h.Set("X-Seen", h.Get("X-Real-IP")+"|"+h.Get("X-Forwarded-For")+"|"+h.Get("Forwarded"))
		})
		cfg.TrustedProxies = trusted
		p := startConfigProxy(t, cfg)
		for _, host := range []string{"standard.test", "direct.test", "policy.test", "hook.test"} {
			t.Run(client+"/"+host, func(t *testing.T) {
				want, seen := with(forwarded(host), http.Header{"X-End": {"1"}}), "127.0.0.1||"
				if trusted != nil {
					want, seen = with(want, said), "203.0.113.7|203.0.113.7|for=203.0.113.7;host=www.test"
				}
				if host == "hook.test" {
					want.Set("X-Seen", seen)
				}
				for _, list := range lists {
					// Everything else that is listed is still removed.
					request := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nAccept-Encoding: identity\r\nConnection: %s\r\n%sConnection: x-hop, X_Hop\r\nConnection: X-Real-IPs,X-Forwarded-Port, X-Seen\r\n\r\n",
						host, strings.Join(list, "\r\nConnection: "), fields)
					require.Equal(t, http.StatusOK, p.sendHeader(t, host, request), request)
					require.Equal(t, want, p.lastHeader(), request)
				}
			})
		}
		hooks.ResetRegistryForTesting() // for the next proxy
	}
}

// Another proxy knows more about the client than this one can see.
func TestTrustedProxies(t *testing.T) {
	cfg := forwardingBackends(t, func(hooks.RequestCtx) {})
	cfg.TrustedProxies = []string{"192.0.2.1", "127.0.0.0/8"}
	p := startConfigProxy(t, cfg)
	eachForwardingPath(t, p, func(t *testing.T, tr http.RoundTripper, host, method string) {
		// Whatever the trusted proxy leaves out is as for any other client.
		require.Equal(t, forwarded(host), p.ask(t, tr, host, method, nil))
		require.Equal(t, forwarded(host), p.ask(t, tr, host, method, http.Header{
			"Forwarded": {""}, "X-Forwarded-For": {"", ""}, "X-Real-Ip": {""}, "X-Forwarded-Host": {""}, "X-Forwarded-Proto": {""},
		}))
		// Here, the empty lines can be from the client of the trusted proxy.
		added := http.Header{
			"Forwarded":         {"", "for=203.0.113.7;host=www.test"},
			"X-Forwarded-Host":  {"", "www.test"},
			"X-Forwarded-Proto": {"", "http"},
			"X-Real-Ip":         {"", "203.0.113.7"},
		}
		kept := with(forwarded(host), added)
		added["X-Forwarded-For"] = []string{"", "203.0.113.7"}
		kept.Set("X-Forwarded-For", ", 203.0.113.7, 127.0.0.1")
		require.Equal(t, kept, p.ask(t, tr, host, method, added))

		sent := http.Header{
			"Forwarded":         {"for=203.0.113.7;host=www.test"},
			"X-Forwarded-Host":  {"www.test"},
			"X-Forwarded-Proto": {"http"},
			"X-Real-Ip":         {"203.0.113.7"},
		}
		require.Equal(t, with(forwarded(host), sent), p.ask(t, tr, host, method, sent))

		// Proxies append to X-Forwarded-For, or add another line.
		sent.Set("X-Forwarded-For", "203.0.113.7, 198.51.100.4")
		sent.Add("X-Forwarded-For", "2001:db8::1")
		want := with(forwarded(host), sent)
		want.Set("X-Forwarded-For", "203.0.113.7, 198.51.100.4, 2001:db8::1, 127.0.0.1")
		// It cannot be expected to know this header, or odd spellings. Those
		// come from its client.
		sent.Set("X-Original-Remote-Ip", "6.6.6.6")
		sent["X_real_ip"] = []string{"6.6.6.6"}
		sent["X_Forwarded_For"] = []string{"6.6.6.6"}
		require.Equal(t, want, p.ask(t, tr, host, method, sent))
	})
}

func TestTrustedProxiesReload(t *testing.T) {
	for _, direct := range []int{0, 8} {
		p := startPolicyProxy(t, nil, BackendConfig{Hostname: "www.test", DirectHTTPMaxIdle: direct})
		write := func(trusted string) string {
			b := p.cfg.Backends[0]
			path := filepath.Join(p.cfg.CertsPath, "config.yaml")
			require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, `HTTP3: true
TrustedProxies: [%s]
Backends:
  - Hostname: www.test
    DirectHTTPMaxIdle: %d
    TerminateTLS: true
    TlsCertFile: %q
    TlsKeyFile: %q
    OriginServer: %q
    OriginPort: %q
`, trusted, direct, b.TLSCertFile, b.TLSKeyFile, b.OriginServer, b.OriginPort), 0600))
			return path
		}
		claim := http.Header{"X-Real-Ip": {"203.0.113.7"}}
		trusted := with(forwarded("www.test"), claim)
		check := func(want http.Header, connections map[string]http.RoundTripper) {
			t.Helper()
			for proto, tr := range connections {
				require.Equal(t, want, p.ask(t, tr, "www.test", "GET", claim), proto)
			}
		}
		connect := func() map[string]http.RoundTripper {
			connections := make(map[string]http.RoundTripper)
			for _, proto := range []string{"h1", "h2", "h3"} {
				connections[proto] = p.transport(t, "www.test", proto)
			}
			return connections
		}

		first := connect()
		check(forwarded("www.test"), first)
		require.NoError(t, p.routes.reload(p.cfg, write("127.0.0.1")))
		second := connect()
		check(trusted, second)
		check(forwarded("www.test"), first) // An open connection keeps its configuration.
		require.ErrorContains(t, p.routes.reload(p.cfg, write("proxy.test")), "TrustedProxies[0]")
		check(trusted, connect())
		require.NoError(t, p.routes.reload(p.cfg, write(`127.0.0.2, "::1"`)))
		check(forwarded("www.test"), connect())
	}
}

// The proxy must not ask for compression that the client did not ask for.
func TestAcceptEncodingIsTheClients(t *testing.T) {
	p := startConfigProxy(t, forwardingBackends(t, func(hooks.RequestCtx) {}))
	eachForwardingPath(t, p, func(t *testing.T, tr http.RoundTripper, host, method string) {
		// Go's clients would add their own.
		switch tr := tr.(type) {
		case *http.Transport:
			tr.DisableCompression = true
		case *http3.Transport:
			tr.DisableCompression = true
		}
		for _, want := range [][]string{nil, {""}, {"identity"}, {"br, gzip;q=0.5"}} {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, method, "https://"+p.secure+"/", nil)
			require.NoError(t, err)
			req.Host = host
			if want != nil {
				req.Header["Accept-Encoding"] = want
			}
			resp, err := tr.RoundTrip(req)
			require.NoError(t, err)
			resp.Body.Close()
			require.Equal(t, want, p.header.Load().(http.Header)["Accept-Encoding"])
		}
	})
}
