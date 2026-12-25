package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/backend"
	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
)

func TestHTTP3Routing(t *testing.T) {
	dir := t.TempDir()
	cert := testIdentity(t, dir, "api.test", x509.ExtKeyUsageServerAuth)
	other := testIdentity(t, dir, "other.test", x509.ExtKeyUsageServerAuth)
	identity := testIdentity(t, dir, "client.test", x509.ExtKeyUsageClientAuth)
	completed := registerTestHooks(t)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/abort" {
			fmt.Fprint(w, "partial")
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		fmt.Fprint(w, r.URL.Path)
	}))
	t.Cleanup(origin.Close)
	_, originPort, err := net.SplitHostPort(origin.Listener.Addr().String())
	require.NoError(t, err)
	path := filepath.Join(dir, "config.yaml")
	writeConfig := func(protected string) {
		data := fmt.Sprintf(`HTTP3: true
CertsPath: %q
Hooks:
  - name: identify
    kind: on_request_received
    match: {path_prefix: /admin}
  - name: record
    kind: on_request_completed
    match: {path_prefix: /admin}
Backends:
  - Hostname: api.test
    TerminateTLS: true
    TlsCertFile: api.test.crt
    TlsKeyFile: api.test.key
    OriginServer: 127.0.0.1
    OriginPort: %q
    MtlsEnabled: true
    RootCAFile: client.test.crt
    MtlsPolicy:
      Paths: [%s]
    Hooks:
      on_request_received: [identify]
      on_request_completed: [record]
  - Hostname: other.test
    TerminateTLS: true
    TlsCertFile: other.test.crt
    TlsKeyFile: other.test.key
    OriginServer: 127.0.0.1
    OriginPort: %q
  - Hostname: pass.test
    OriginServer: 127.0.0.1
    OriginPort: %q
`, dir, originPort, protected, originPort, originPort)
		require.NoError(t, os.WriteFile(path, []byte(data), 0600))
	}
	writeConfig("/admin")
	cfg, err := config.LoadConfig(path)
	require.NoError(t, err)
	cfg, backends, err := prepareConfig(cfg)
	require.NoError(t, err)
	initial := newStaticRoutes(cfg, backends)
	metrics := &backend.Metrics{}
	initial.SetMetrics(metrics)
	routes := newReloadableRoutes(initial)
	plain, secure := lifecycleListener(t), lifecycleListener(t)
	addr := secure.Addr().String()
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, plain, secure, routes, 2*time.Second) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(4 * time.Second):
			t.Fatal("HTTP/3 shutdown blocked")
		}
		rebound, err := net.ListenPacket("udp", addr)
		require.NoError(t, err)
		rebound.Close()
	})

	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	roots.AddCert(other.Leaf)
	get := func(c *http.Client, host, p string) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodGet, "https://"+addr+p, nil)
		require.NoError(t, err)
		req.Host = host
		return c.Do(req)
	}
	tcp := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "api.test"}, ForceAttemptHTTP2: true}
	t.Cleanup(tcp.CloseIdleConnections)
	res, err := get(&http.Client{Transport: tcp, Timeout: 3 * time.Second}, "api.test", "/")
	require.NoError(t, err)
	res.Body.Close()
	tcp.CloseIdleConnections()
	require.Equal(t, 2, res.ProtoMajor)
	require.Equal(t, `h3=":`+port+`"; ma=86400`, res.Header.Get("Alt-Svc"))

	var clients []*http3.Transport
	client := func(name string, certs ...tls.Certificate) *http.Client {
		tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: name, Certificates: certs}}
		clients = append(clients, tr)
		t.Cleanup(func() { tr.Close() })
		return &http.Client{Transport: tr, Timeout: 3 * time.Second}
	}
	check := func(c *http.Client, host, p string, status int) {
		t.Helper()
		res, err := get(c, host, p)
		require.NoError(t, err)
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.Equal(t, 3, res.ProtoMajor)
		require.Equal(t, "h3", res.TLS.NegotiatedProtocol)
		require.Empty(t, res.Header.Get("Alt-Svc"))
		require.Equal(t, status, res.StatusCode)
		if status == 200 {
			require.Equal(t, p, string(data))
		}
	}
	// Pin the anonymous client to one QUIC connection. A pooled transport
	// can discard its cached connection when the abort resets a stream
	// before its headers arrive, then reconnect under the new policy.
	dialCtx, stopDial := context.WithTimeout(t.Context(), 3*time.Second)
	defer stopDial()
	conn, err := quic.DialAddr(dialCtx, addr, &tls.Config{
		RootCAs: roots, ServerName: "api.test", NextProtos: []string{"h3"},
	}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	anon := &http.Client{Transport: (&http3.Transport{}).NewClientConn(conn), Timeout: 3 * time.Second}
	check(anon, "api.test", "/public", 200)
	check(anon, "api.test", "/admin", 401)
	partial, err := get(anon, "api.test", "/abort")
	if err == nil {
		_, err = io.ReadAll(partial.Body)
		partial.Body.Close()
	}
	require.Error(t, err, "an interrupted body must reset the HTTP/3 stream")
	require.NotErrorIs(t, err, context.DeadlineExceeded)
	check(client("api.test", identity), "api.test", "/admin", 200)
	select {
	case result := <-completed:
		require.Equal(t, 3, result.ReqCtx.Req.ProtoMajor)
		require.NotEmpty(t, result.ReqCtx.Meta["fingerprint"])
	case <-time.After(time.Second):
		t.Fatal("missing completion hook")
	}
	check(client("other.test"), "other.test", "/public", 200)
	for _, name := range []string{"pass.test", "unknown.test"} {
		_, err := client(name).Get("https://" + addr + "/")
		require.Error(t, err)
		require.NotErrorIs(t, err, context.DeadlineExceeded)
	}
	// A new connection must apply the changed mTLS policy, while existing
	// streams and new requests on the previous connection stay pinned.
	previous := clients
	writeConfig("/public")
	require.NoError(t, routes.reload(cfg, path))
	fresh := client("api.test")
	check(fresh, "api.test", "/public", 401)
	check(anon, "api.test", "/public", 200)
	require.NoError(t, conn.CloseWithError(0, ""))
	for _, c := range previous {
		require.NoError(t, c.Close())
	}
	require.Eventually(t, func() bool {
		routes.mu.Lock()
		defer routes.mu.Unlock()
		return len(routes.refs) == 1
	}, 3*time.Second, 10*time.Millisecond)
	expectActive := func(count int) {
		t.Helper()
		require.Eventually(t, func() bool {
			record := httptest.NewRecorder()
			metrics.ServeHTTP(record, nil)
			return strings.Contains(record.Body.String(), fmt.Sprintf(`suhaibserver_active_connections{mode="http"} %d`, count))
		}, 3*time.Second, 10*time.Millisecond)
	}
	expectActive(1)
	require.NoError(t, fresh.Transport.(*http3.Transport).Close())
	expectActive(0)
}

func TestHTTP3BindFailure(t *testing.T) {
	a, b := lifecycleListener(t), lifecycleListener(t)
	occupied, err := net.ListenPacket("udp", b.Addr().String())
	require.NoError(t, err)
	defer occupied.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	disabled, err := listenHTTP3(b.Addr().String(), newStaticRoutes(&Config{}, nil))
	require.NoError(t, err)
	require.Nil(t, disabled)
	err = serve(ctx, a, b, newStaticRoutes(&Config{HTTP3: true}, nil), time.Second)
	require.ErrorContains(t, err, "listen HTTP/3")
	for _, ln := range []net.Listener{a, b} {
		rebound, err := net.Listen("tcp", ln.Addr().String())
		require.NoError(t, err)
		rebound.Close()
	}
	require.ErrorContains(t, checkRestartRequired(&Config{}, &Config{HTTP3: true}), "HTTP3")
}

func TestHTTP3Shutdown(t *testing.T) {
	for _, force := range []bool{false, true} {
		t.Run(fmt.Sprintf("force=%t", force), func(t *testing.T) {
			dir := t.TempDir()
			cert := testIdentity(t, dir, "api.test", x509.ExtKeyUsageServerAuth)
			started, release, aborted := make(chan struct{}), make(chan struct{}), make(chan struct{})
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(started)
				select {
				case <-release:
					fmt.Fprint(w, "complete")
				case <-r.Context().Done():
					close(aborted)
				}
			}))
			defer origin.Close()
			_, port, err := net.SplitHostPort(origin.Listener.Addr().String())
			require.NoError(t, err)
			cfg, backends, err := prepareConfig(&Config{HTTP3: true, CertsPath: dir, Backends: []BackendConfig{{
				Hostname: "api.test", TerminateTLS: true, TLSCertFile: "api.test.crt", TLSKeyFile: "api.test.key",
				OriginServer: "127.0.0.1", OriginPort: port,
			}}})
			require.NoError(t, err)
			plain := lifecycleListener(t)
			secure := &shutdownListener{lifecycleListener(t), make(chan struct{})}
			grace := 2 * time.Second
			if force {
				grace = 100 * time.Millisecond
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- serve(ctx, plain, secure, newStaticRoutes(cfg, backends), grace) }()
			// The redirect listener starts accepting only once UDP has bound.
			resp, err := (&http.Client{Timeout: 2 * time.Second}).Get("http://" + plain.Addr().String())
			require.NoError(t, err)
			resp.Body.Close()
			roots := x509.NewCertPool()
			roots.AddCert(cert.Leaf)
			tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "api.test"}}
			defer tr.Close()
			client := &http.Client{Transport: tr, Timeout: 4 * time.Second}
			req, err := http.NewRequest(http.MethodGet, "https://"+secure.Addr().String(), nil)
			require.NoError(t, err)
			req.Host = "api.test"
			result := make(chan error, 1)
			go func() {
				r, err := client.Do(req)
				if err == nil {
					defer r.Body.Close()
					var data []byte
					data, err = io.ReadAll(r.Body)
					if err == nil && string(data) != "complete" {
						err = fmt.Errorf("unexpected body %q", data)
					}
				}
				result <- err
			}()
			select {
			case <-started:
			case err := <-result:
				t.Fatalf("early request failure: %v", err)
			case <-time.After(3 * time.Second):
				t.Fatal("origin request missing")
			}
			cancel()
			select {
			case <-secure.closed:
			case <-time.After(time.Second):
				t.Fatal("could not stop accepting")
			}
			if !force {
				close(release)
			}
			select {
			case err := <-done:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(3 * time.Second):
				t.Fatal("shutdown blocked")
			}
			if force {
				select {
				case <-aborted:
				case <-time.After(time.Second):
					t.Fatal("shutdown left an origin request active")
				}
				require.Error(t, <-result)
			} else {
				require.NoError(t, <-result)
			}
		})
	}
}
