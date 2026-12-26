package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

// A hook may be what protects a host, so a client must not be able to avoid it
// by writing the host or path in another way.
func TestHooksCannotBeAvoided(t *testing.T) {
	t.Cleanup(hooks.ResetRegistryForTesting)
	require.NoError(t, hooks.Register(hooks.Registration{
		Name: "deny", Kind: hooks.OnRequestReceived,
		Handler: hooks.RequestHook(func(context.Context, hooks.RequestCtx) error { return errors.New("denied") }),
	}))
	p := startPolicyProxy(t,
		[]HookConfig{{Name: "deny", Kind: hooks.OnRequestReceived, Match: HookMatchConfig{Host: "www.hook.test", PathPrefix: "/api"}}},
		BackendConfig{Hostname: "*.hook.test", Hooks: BackendHooks{OnRequestReceived: []string{"deny"}}},
	)
	const sni = "www.hook.test"
	for _, proto := range []string{"h1", "h2", "h3"} {
		tr := p.transport(t, sni, proto)
		check := func(host, target string, status int) {
			t.Helper()
			require.Equal(t, status, p.send(t, tr, host, "GET", target), "%s %s %s", proto, host, target)
			if status == http.StatusOK {
				require.Equal(t, target, p.received())
			} else {
				require.Empty(t, p.received(), "%s %s %s", proto, host, target)
			}
		}
		for _, host := range []string{sni, "WWW.hook.test", sni + ".", sni + ":443", sni + ".:8443"} {
			check(host, "/api/x", http.StatusForbidden)
			check(host, "/public", http.StatusOK)
		}
		for _, target := range []string{"//api", "/./api", "/x/../api", "/x/%2e%2e/api", "/%61pi", "/API", "/;x/api"} {
			check(sni, target, http.StatusForbidden)
		}
		check("other.hook.test", "/api", http.StatusOK) // another name of the same backend
		check("other.hook.test", "//api", http.StatusOK)
	}
}

// Completion hooks outlive their requests, but not the server.
func TestShutdownEndsCompletionHooks(t *testing.T) {
	t.Cleanup(hooks.ResetRegistryForTesting)
	started, canceled := make(chan struct{}), make(chan struct{})
	require.NoError(t, hooks.Register(hooks.Registration{
		Name: "slow", Kind: hooks.OnRequestCompleted,
		Handler: hooks.CompletionHook(func(ctx context.Context, _ hooks.ResponseCtx) error {
			close(started)
			<-ctx.Done()
			close(canceled)
			return ctx.Err()
		}),
	}))
	p := startPolicyProxy(t, []HookConfig{{Name: "slow", Kind: hooks.OnRequestCompleted}},
		BackendConfig{Hostname: "slow.test", Hooks: BackendHooks{OnRequestCompleted: []string{"slow"}}})
	require.Equal(t, http.StatusOK, p.send(t, p.transport(t, "slow.test", "h1"), "slow.test", "GET", "/"))
	<-started
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	err := p.routes.shutdown(ctx, nil)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, "slow.test: requests or their completion hooks still running")
	<-canceled
}

// quic-go waits for its handlers, so a hook that ignores its context could keep
// the server from stopping. Clients still learn that their connection is closed.
func TestShutdownDoesNotWaitForHTTP3Hooks(t *testing.T) {
	t.Cleanup(hooks.ResetRegistryForTesting)
	started, release := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(release) }) // after the proxy has stopped
	require.NoError(t, hooks.Register(hooks.Registration{
		Name: "stuck", Kind: hooks.OnRequestReceived,
		Handler: hooks.RequestHook(func(context.Context, hooks.RequestCtx) error {
			close(started)
			<-release
			return nil
		}),
	}))
	p := startPolicyProxy(t, []HookConfig{{Name: "stuck", Kind: hooks.OnRequestReceived}},
		BackendConfig{Hostname: "stuck.test", Hooks: BackendHooks{OnRequestReceived: []string{"stuck"}}},
		BackendConfig{Hostname: "slow.test"})
	tr := p.transport(t, "stuck.test", "h3")
	req, err := http.NewRequestWithContext(t.Context(), "GET", "https://"+p.secure, nil)
	require.NoError(t, err)
	req.Host = "stuck.test"
	failed := make(chan error, 1)
	go func() {
		_, err := tr.RoundTrip(req)
		failed <- err
	}()
	select {
	case <-started:
	case err := <-failed:
		t.Fatalf("the request ended before its hook: %v", err)
	}
	// quic-go also waits for a handshake, but that time must not come on top.
	shaking, shaken := make(chan struct{}), make(chan struct{})
	p.routes.GetBackend("slow.test").InboundTLSConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		close(shaking)
		<-shaken
		return nil, errors.New("no certificate")
	}
	p.routes.release(p.routes.acquire()) // Its mutex makes the change visible to the server.
	go func() {
		_, _ = quic.DialAddr(t.Context(), p.secure, &tls.Config{ServerName: "slow.test", NextProtos: []string{"h3"}}, nil)
	}()
	<-shaking
	time.AfterFunc(1900*time.Millisecond, func() { close(shaken) })
	start := time.Now()
	require.NoError(t, p.stop())
	require.Less(t, time.Since(start), 3*time.Second)
	var closed *quic.ApplicationError
	require.ErrorAs(t, <-failed, &closed)
}

// Beyond a limit, clients wait for completion hooks. A shutdown waits for HTTP/3
// requests first, so these must not wait for hooks that only the shutdown ends.
func TestShutdownEndsHooksThatClientsWaitFor(t *testing.T) {
	t.Cleanup(hooks.ResetRegistryForTesting)
	started, giveUp := make(chan struct{}), make(chan struct{})
	require.NoError(t, hooks.Register(hooks.Registration{
		Name: "stuck", Kind: hooks.OnRequestCompleted,
		Handler: hooks.CompletionHook(func(ctx context.Context, _ hooks.ResponseCtx) error {
			started <- struct{}{}
			select {
			case <-ctx.Done():
			case <-giveUp:
			}
			return ctx.Err()
		}),
	}))
	p := startPolicyProxy(t, []HookConfig{{Name: "stuck", Kind: hooks.OnRequestCompleted}},
		BackendConfig{Hostname: "stuck.test", Hooks: BackendHooks{OnRequestCompleted: []string{"stuck"}}})
	tr := p.transport(t, "stuck.test", "h3")
	done := make(chan struct{})
	for held := false; !held; {
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			p.send(t, tr, "stuck.test", "GET", "/")
		}()
		<-started
		select {
		case <-ended:
		case <-time.After(500 * time.Millisecond):
			held = true
			go func() { <-ended; close(done) }()
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		_ = p.routes.shutdown(ctx, done)
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Error("the shutdown waits for a hook that waits for the shutdown")
	}
	close(giveUp)
	<-done
}

// auditedProxy runs a completion hook for host audit.test, and reloads.
type auditedProxy struct {
	*policyProxy
	started chan struct{}
	ended   chan error // the state of the hook's context at its end
	running atomic.Int32
}

func startAuditedProxy(t *testing.T, origin http.HandlerFunc, wait func(context.Context)) *auditedProxy {
	t.Helper()
	t.Cleanup(hooks.ResetRegistryForTesting)
	a := &auditedProxy{started: make(chan struct{}, 99), ended: make(chan error, 99)}
	require.NoError(t, hooks.Register(hooks.Registration{
		Name: "audit", Kind: hooks.OnRequestCompleted,
		Handler: hooks.CompletionHook(func(ctx context.Context, _ hooks.ResponseCtx) error {
			a.running.Add(1)
			a.started <- struct{}{}
			wait(ctx)
			a.running.Add(-1)
			a.ended <- ctx.Err()
			return nil
		}),
	}))
	srv := httptest.NewServer(origin)
	t.Cleanup(srv.Close)
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	require.NoError(t, err)
	a.policyProxy = startPolicyProxy(t, []HookConfig{{Name: "audit", Kind: hooks.OnRequestCompleted}}, BackendConfig{
		Hostname: "audit.test", OriginServer: host, OriginPort: port, Hooks: BackendHooks{OnRequestCompleted: []string{"audit"}},
	})
	return a
}

// reload replaces the configuration by the same one.
func (a *auditedProxy) reload(t *testing.T) {
	t.Helper()
	b := a.cfg.Backends[0]
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, `HTTP3: true
Hooks: [{name: audit, kind: on_request_completed}]
Backends:
  - Hostname: audit.test
    TerminateTLS: true
    TlsCertFile: %q
    TlsKeyFile: %q
    OriginServer: %q
    OriginPort: %q
    Hooks: {on_request_completed: [audit]}
`, b.TLSCertFile, b.TLSKeyFile, b.OriginServer, b.OriginPort), 0600))
	require.NoError(t, a.routes.reload(a.cfg, path))
}

func (a *auditedProxy) hookEnded(t *testing.T) error {
	t.Helper()
	select {
	case err := <-a.ended:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("no completion hook has ended")
		return nil
	}
}

// waitBriefly is a hook that uses its context, for example for a database.
func waitBriefly(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-time.After(20 * time.Millisecond):
	}
}

// An operator waits for a reload, and the next one waits as well. Hooks of the
// old configuration must not hold them up, but the shutdown must wait for them.
func TestReloadDoesNotWaitForCompletionHooks(t *testing.T) {
	release := make(chan struct{})
	a := startAuditedProxy(t, func(http.ResponseWriter, *http.Request) {}, func(context.Context) {
		<-release
		time.Sleep(20 * time.Millisecond)
	})
	old := a.routes.current
	require.Equal(t, http.StatusOK, a.sendRaw(t, "audit.test", "GET /"))
	<-a.started
	refs := func() int {
		a.routes.mu.Lock()
		defer a.routes.mu.Unlock()
		return a.routes.refs[old]
	}
	require.Eventually(t, func() bool { return refs() == 1 }, 5*time.Second, time.Millisecond, "the connection is closed")

	reloaded := make(chan struct{})
	go func() {
		defer close(reloaded)
		a.reload(t)
	}()
	select {
	case <-reloaded:
	case <-time.After(5 * time.Second):
		t.Error("the reload waits for the hook")
	}
	require.Zero(t, refs())
	require.EqualValues(t, 1, a.running.Load())
	close(release)
	<-reloaded
	require.NoError(t, a.routes.shutdown(t.Context(), nil))
	require.Zero(t, a.running.Load(), "shutdown did not wait for the hook")
}

// When a client leaves, the connection is gone before the handlers of its
// requests end. The hooks that these start then need a usable context.
func TestCompletionHooksOfReplacedConfiguration(t *testing.T) {
	arrived := make(chan struct{})
	a := startAuditedProxy(t, func(_ http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-r.Context().Done()
	}, waitBriefly)
	for _, proto := range []string{"h1", "h2", "h3"} {
		for range 8 {
			client := a.transport(t, "audit.test", proto)
			leave := closeConnections(client)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+a.secure, nil)
			require.NoError(t, err)
			req.Host = "audit.test"
			go func() { _, _ = client.RoundTrip(req) }()
			<-arrived
			a.reload(t)
			leave()
			require.NoError(t, a.hookEnded(t), proto)
		}
	}
}

// closeConnections returns a function that closes all connections of client.
// Unlike a request that the client cancels, this ends the connection as well.
func closeConnections(client http.RoundTripper) func() {
	tr, ok := client.(*http.Transport)
	if !ok {
		return func() { _ = client.(io.Closer).Close() }
	}
	conns := make(chan net.Conn, 9)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := new(net.Dialer).DialContext(ctx, network, addr)
		if err == nil {
			conns <- conn
		}
		return conn, err
	}
	return func() {
		for len(conns) > 0 {
			_ = (<-conns).Close()
		}
	}
}

// The HTTP server does not wait for upgraded connections. Still, a session that
// ends during the shutdown must not lose its completion hooks.
func TestShutdownWaitsForHooksOfUpgradedConnections(t *testing.T) {
	a := startAuditedProxy(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_, _ = io.Copy(io.Discard, conn)
	}, waitBriefly)
	conn, err := tls.Dial("tcp", a.secure, &tls.Config{RootCAs: a.roots, ServerName: "audit.test", NextProtos: []string{"http/1.1"}})
	require.NoError(t, err)
	defer conn.Close()
	_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: audit.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)

	routes := a.routes.current
	stopped := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := a.routes.shutdown(ctx, nil)
		if len(a.ended) != 1 {
			err = errors.Join(err, errors.New("the hook has not ended"))
		}
		stopped <- err
	}()
	// The server refuses new connections once it shuts down.
	require.Eventually(t, func() bool {
		client, server := net.Pipe()
		client.Close()
		return errors.Is(routes.backends["audit.test"].HandleContext(t.Context(), server, "audit.test"), http.ErrServerClosed)
	}, 5*time.Second, time.Millisecond)
	conn.Close()
	require.NoError(t, <-stopped)
	require.NoError(t, a.hookEnded(t))
}
