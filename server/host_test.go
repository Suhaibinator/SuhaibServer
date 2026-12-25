package server

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// All backends share an origin, as virtual hosts do. The connection's backend
// decides about certificates and hooks, so the origin must not be asked for
// the host of another one.
func TestRequestHostMustMatchConnection(t *testing.T) {
	always := &MTLSPolicy{Default: true}
	p := startPolicyProxy(t, nil,
		BackendConfig{Hostname: "open.test"},
		BackendConfig{Hostname: "direct.test", DirectHTTPMaxIdle: 8},
		BackendConfig{Hostname: "*.open.test"},
		BackendConfig{Hostname: "*.direct.test", DirectHTTPMaxIdle: 8},
		BackendConfig{Hostname: "private.open.test", MTLSPolicy: always},
		BackendConfig{Hostname: "private.direct.test", MTLSPolicy: always},
		BackendConfig{Hostname: "private.test", MTLSPolicy: always},
	)
	for _, tc := range []struct {
		sni             string
		allowed, denied []string
	}{
		{"open.test", nil, []string{"direct.test", "www.open.test"}},
		{"direct.test", nil, []string{"open.test", "www.direct.test"}},
		// Clients reuse one connection for all names that a wildcard covers.
		{"www.open.test", []string{"a.open.test", strings.Repeat("a", 63) + ".open.test:8443"}, []string{"open.test", "private.open.test", "Private.Open.Test.:443", "a.b.open.test"}},
		{"www.direct.test", []string{"a.direct.test", strings.Repeat("a", 63) + ".direct.test:8443"}, []string{"direct.test", "private.direct.test", "Private.Direct.Test.:443", "a.b.direct.test"}},
		{"private.test", nil, []string{"open.test", "private.open.test"}},
	} {
		allowed := append([]string{tc.sni, strings.ToUpper(tc.sni), tc.sni + ".", tc.sni + ":443", tc.sni + ".:8443"}, tc.allowed...)
		denied := append(tc.denied, "unknown.test", "127.0.0.1", "[::1]:443", "test",
			"."+tc.sni, tc.sni+"..", tc.sni+":", tc.sni+":x", tc.sni+":65536", tc.sni+",private.test", "a_b."+tc.sni)
		if tc.sni != "private.test" {
			denied = append(denied, "private.test", "PRIVATE.test.:443")
		}
		for _, proto := range []string{"h1", "h2", "h3"} {
			t.Run(tc.sni+"/"+proto, func(t *testing.T) {
				tr := p.transport(t, tc.sni, proto, p.client)
				check := func(hosts []string, status int) {
					t.Helper()
					for _, host := range hosts {
						require.Equal(t, status, p.send(t, tr, host, "GET", "/"), host)
						if status == http.StatusOK {
							require.Equal(t, "/", p.received(), host)
							require.Equal(t, host, p.host.Load())
						} else {
							require.Empty(t, p.received(), host)
						}
					}
				}
				check(allowed, http.StatusOK)
				check(denied, http.StatusMisdirectedRequest)
				check(allowed, http.StatusOK) // the connection is still good
			})
		}
	}

	// Without a certificate, a protected host is out of reach from any connection.
	for _, proto := range []string{"h1", "h2", "h3"} {
		for sni, status := range map[string]int{
			"private.test": http.StatusUnauthorized,
			"open.test":    http.StatusMisdirectedRequest,
			"direct.test":  http.StatusMisdirectedRequest,
		} {
			require.Equal(t, status, p.send(t, p.transport(t, sni, proto), "private.test", "GET", "/"), "%s %s", sni, proto)
			require.Empty(t, p.received())
		}
	}

	for _, sni := range []string{"open.test", "direct.test", "www.open.test", "www.direct.test"} {
		for header, status := range map[string]int{
			// HTTP/1.0 allows requests without a host. They are for the TLS name.
			"GET / HTTP/1.0\r\n\r\n":                       http.StatusOK,
			"GET / HTTP/1.0\r\nHost: private.test\r\n\r\n": http.StatusMisdirectedRequest,
			"GET / HTTP/1.1\r\nHost:\r\n\r\n":              http.StatusMisdirectedRequest,
			// The host of a full URL counts, and is what the origin gets.
			"GET https://" + sni + "/ HTTP/1.1\r\nHost: private.test\r\n\r\n":                           http.StatusOK,
			"GET https://private.test/ HTTP/1.1\r\nHost: " + sni + "\r\n\r\n":                           http.StatusMisdirectedRequest,
			"GET http://private.test HTTP/1.0\r\n\r\n":                                                  http.StatusMisdirectedRequest,
			"POST / HTTP/1.1\r\nHost: private.test\r\nContent-Length: 2\r\n\r\nhi":                      http.StatusMisdirectedRequest,
			"GET / HTTP/1.1\r\nHost: private.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n": http.StatusMisdirectedRequest,
		} {
			require.Equal(t, status, p.sendHeader(t, sni, header), "%s %q", sni, header)
			if status == http.StatusOK {
				require.Equal(t, "/", p.received())
				require.Equal(t, sni, p.host.Load())
			} else {
				require.Empty(t, p.received())
			}
		}
	}
}

// A connection keeps the backends it started with across a reload, and the host
// of its requests is compared with those.
func TestRequestHostUsesBackendsOfConnection(t *testing.T) {
	for _, direct := range []int{0, 8} {
		p := startPolicyProxy(t, nil, BackendConfig{Hostname: "*.test", DirectHTTPMaxIdle: direct})
		before := make(map[string]http.RoundTripper)
		for _, proto := range []string{"h1", "h2", "h3"} {
			before[proto] = p.transport(t, "www.test", proto)
			require.Equal(t, http.StatusOK, p.send(t, before[proto], "private.test", "GET", "/"), proto)
		}

		b := p.cfg.Backends[0]
		path := filepath.Join(p.cfg.CertsPath, "config.yaml")
		common := fmt.Sprintf("TerminateTLS: true, TlsCertFile: %q, TlsKeyFile: %q, OriginServer: %q, OriginPort: %q",
			b.TLSCertFile, b.TLSKeyFile, b.OriginServer, b.OriginPort)
		require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, `HTTP3: true
Backends:
  - {Hostname: "*.test", DirectHTTPMaxIdle: %d, %s}
  - {Hostname: private.test, MtlsEnabled: true, RootCAFile: %q, %s}
`, direct, common, filepath.Join(p.cfg.CertsPath, "client.test.crt"), common), 0600))
		require.NoError(t, p.routes.reload(p.cfg, path))

		for proto, tr := range before {
			require.Equal(t, http.StatusOK, p.send(t, tr, "private.test", "GET", "/"), "old connection, %s", proto)
			after := p.transport(t, "www.test", proto)
			require.Equal(t, http.StatusOK, p.send(t, after, "www.test", "GET", "/"), proto)
			require.Equal(t, http.StatusMisdirectedRequest, p.send(t, after, "private.test", "GET", "/"), "new connection, %s", proto)
			require.Equal(t, http.StatusUnauthorized, p.send(t, p.transport(t, "private.test", proto), "private.test", "GET", "/"), proto)
		}
	}
}
