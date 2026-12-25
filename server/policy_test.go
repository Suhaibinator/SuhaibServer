package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
)

// policyProxy serves one origin that records the host, target and headers it was
// last asked for.
type policyProxy struct {
	plain, secure string // listener addresses
	roots         *x509.CertPool
	client        tls.Certificate
	host, target  atomic.Value
	header        atomic.Value
	cfg           *Config
	routes        *reloadableRoutes
	stop          func() error // also runs at the end of the test
}

// startPolicyProxy runs backends that differ only in what is set in them.
func startPolicyProxy(t *testing.T, hookList []HookConfig, backends ...BackendConfig) *policyProxy {
	t.Helper()
	return startConfigProxy(t, &Config{Hooks: hookList, Backends: backends})
}

func startConfigProxy(t *testing.T, cfg *Config) *policyProxy {
	t.Helper()
	dir := t.TempDir()
	p := &policyProxy{roots: x509.NewCertPool()}
	p.client = testIdentity(t, dir, "client.test", x509.ExtKeyUsageClientAuth)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.host.Store(r.Host)
		p.target.Store(r.RequestURI)
		p.header.Store(r.Header)
	}))
	t.Cleanup(origin.Close)
	host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
	require.NoError(t, err)
	for i := range cfg.Backends {
		b := &cfg.Backends[i]
		p.roots.AddCert(testIdentity(t, dir, b.Hostname, x509.ExtKeyUsageServerAuth).Leaf)
		b.TerminateTLS = true
		if b.OriginServer == "" {
			b.OriginServer, b.OriginPort = host, port
		}
		b.TLSCertFile, b.TLSKeyFile = b.Hostname+".crt", b.Hostname+".key"
		if b.MTLSPolicy != nil {
			b.MTLSEnabled, b.RootCAFile = true, "client.test.crt"
		}
	}
	cfg.CertsPath, cfg.HTTP3 = dir, true
	cfg, built, err := prepareConfig(cfg)
	require.NoError(t, err)
	p.cfg, p.routes = cfg, newReloadableRoutes(newStaticRoutes(cfg, built))
	plain, secure := lifecycleListener(t), lifecycleListener(t)
	p.plain, p.secure = plain.Addr().String(), secure.Addr().String()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, plain, secure, p.routes, time.Second) }()
	p.stop = sync.OnceValue(func() error {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		case <-time.After(5 * time.Second):
			return errors.New("proxy did not stop")
		}
	})
	t.Cleanup(func() { require.NoError(t, p.stop()) })
	// The HTTP listener answers once the HTTP/3 socket is bound.
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://" + p.plain)
	require.NoError(t, err)
	resp.Body.Close()
	return p
}

// transport connects to host with one protocol, with or without a certificate.
func (p *policyProxy) transport(t *testing.T, host, proto string, certs ...tls.Certificate) http.RoundTripper {
	cfg := &tls.Config{RootCAs: p.roots, ServerName: host, Certificates: certs}
	if proto == "h3" {
		tr := &http3.Transport{TLSClientConfig: cfg}
		t.Cleanup(func() { tr.Close() })
		return tr
	}
	tr := &http.Transport{TLSClientConfig: cfg, Protocols: new(http.Protocols)}
	tr.Protocols.SetHTTP1(proto == "h1")
	tr.Protocols.SetHTTP2(proto == "h2")
	t.Cleanup(tr.CloseIdleConnections)
	return tr
}

// send asks for target exactly as written and returns the response status.
func (p *policyProxy) send(t *testing.T, tr http.RoundTripper, host, method, target string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "https://"+p.secure, nil)
	require.NoError(t, err)
	if method != http.MethodConnect {
		u, err := url.ParseRequestURI(target)
		require.NoError(t, err)
		u.Scheme, u.Host = req.URL.Scheme, req.URL.Host
		req.URL = u
	}
	req.Host = host
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	return resp.StatusCode
}

// sendRaw does the same with a request line that Go's clients cannot send.
func (p *policyProxy) sendRaw(t *testing.T, host, line string) int {
	t.Helper()
	return p.sendHeader(t, host, fmt.Sprintf("%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", line, host))
}

// sendHeader sends a complete HTTP/1 request header on a connection to host.
func (p *policyProxy) sendHeader(t *testing.T, host, header string) int {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", p.secure,
		&tls.Config{RootCAs: p.roots, ServerName: host, NextProtos: []string{"http/1.1"}})
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = io.WriteString(conn, header)
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	return resp.StatusCode
}

// received returns what the origin was asked for since the last call, if anything.
func (p *policyProxy) received() string {
	target, _ := p.target.Swap("").(string)
	return target
}

// The policy decision itself is covered by TestMTLSPolicy. This checks that it
// applies on every protocol to the target that the origin would receive.
func TestPolicyFailsClosedOnEveryProtocol(t *testing.T) {
	policy := &MTLSPolicy{Paths: []string{"/admin"}, Queries: []string{"token", "access_token"}}
	p := startPolicyProxy(t, nil,
		BackendConfig{Hostname: "standard.test", MTLSPolicy: policy},
		BackendConfig{Hostname: "direct.test", MTLSPolicy: policy, DirectHTTPMaxIdle: 8},
	)
	for _, host := range []string{"standard.test", "direct.test"} {
		for _, proto := range []string{"h1", "h2", "h3"} {
			t.Run(host+"/"+proto, func(t *testing.T) {
				anonymous := p.transport(t, host, proto)
				signed := p.transport(t, host, proto, p.client)
				require.Equal(t, http.StatusOK, p.send(t, anonymous, host, "GET", "/public"))
				require.Equal(t, "/public", p.received())
				for _, target := range []string{
					"/admin", "//admin", "/./admin", "/x/../admin", "/x/%2e%2e/admin", "/x/..%2fadmin", "/x/..;/admin", "/Admin",
					"/?token=1", "/?token=%", "/?a=1;token=1", "/?token[]=1", "/?access[token=1", "/?token#x=1", "/?token=1" + strings.Repeat("&", 10000),
				} {
					require.Equal(t, http.StatusUnauthorized, p.send(t, anonymous, host, "GET", target), "%.60s", target)
					require.Empty(t, p.received())
					// With a certificate, the request passes unchanged.
					require.Equal(t, http.StatusOK, p.send(t, signed, host, "GET", target), "%.60s", target)
					require.Equal(t, target, p.received())
				}
			})
		}
	}
}

func TestInvalidRequestTargets(t *testing.T) {
	t.Cleanup(hooks.ResetRegistryForTesting)
	var hooked atomic.Int32
	require.NoError(t, hooks.Register(hooks.Registration{
		Name: "count", Kind: hooks.OnRequestReceived,
		Handler: hooks.RequestHook(func(context.Context, hooks.RequestCtx) error {
			hooked.Add(1)
			return errors.New("refused by the hook")
		}),
	}))
	p := startPolicyProxy(t,
		[]HookConfig{{Name: "count", Kind: hooks.OnRequestReceived, Match: HookMatchConfig{PathPrefix: "/"}}},
		BackendConfig{Hostname: "standard.test"},
		BackendConfig{Hostname: "direct.test", DirectHTTPMaxIdle: 8},
		BackendConfig{Hostname: "policy.test", MTLSPolicy: &MTLSPolicy{Paths: []string{"/admin"}}},
		BackendConfig{Hostname: "always.test", MTLSPolicy: &MTLSPolicy{Default: true}},
		BackendConfig{Hostname: "hook.test", Hooks: BackendHooks{OnRequestReceived: []string{"count"}}},
	)
	for _, host := range []string{"standard.test", "direct.test", "policy.test", "always.test", "hook.test"} {
		t.Run(host, func(t *testing.T) {
			for _, line := range []string{
				"GET x:http://" + host + "/admin", "GET x:https://" + host + "/admin", "GET x:admin", "GET http:admin",
				"GET x:/admin", "GET http:/admin", "GET http:///admin", "GET x://" + host + "/admin",
				"GET *", "CONNECT " + host + ":443", "CONNECT " + host + ":443/admin",
			} {
				require.Equal(t, http.StatusBadRequest, p.sendRaw(t, host, line), line)
				require.Empty(t, p.received(), line)
			}
			for _, proto := range []string{"h2", "h3"} {
				require.Equal(t, http.StatusBadRequest, p.send(t, p.transport(t, host, proto), host, "CONNECT", ""), proto)
				require.Empty(t, p.received(), proto)
				require.Equal(t, http.StatusBadRequest, p.send(t, p.transport(t, host, proto), host, "GET", "/?a b"), proto)
				require.Empty(t, p.received(), proto)
			}
			require.Zero(t, hooked.Load())
		})
	}

	// Unusual but valid targets reach the origin as the client wrote them,
	// except that it only gets the path of a full URL.
	for _, host := range []string{"standard.test", "direct.test"} {
		for line, want := range map[string]string{
			"GET //x/./../%2e%2E//y;z?a;b=%": "//x/./../%2e%2E//y;z?a;b=%",
			"GET https://" + host + "//x?y":  "//x?y",
			"GET http://" + host:             "/",
			"GET HTTPS://" + host + "?y":     "/?y",
		} {
			require.Equal(t, http.StatusOK, p.sendRaw(t, host, line), line)
			require.Equal(t, want, p.received())
		}
	}
	// An empty path is the path "/" to policies and hooks as well.
	require.Equal(t, http.StatusOK, p.sendRaw(t, "policy.test", "GET https://policy.test"))
	require.Equal(t, "/", p.received())
	require.Equal(t, http.StatusForbidden, p.sendRaw(t, "hook.test", "GET https://hook.test"))
	require.Equal(t, int32(1), hooked.Load())
}
