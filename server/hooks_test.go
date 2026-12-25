package server

import (
	"context"
	"errors"
	"net/http"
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
	require.ErrorContains(t, err, "slow.test: completion hooks still running")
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
		BackendConfig{Hostname: "stuck.test", Hooks: BackendHooks{OnRequestReceived: []string{"stuck"}}})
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
	require.NoError(t, p.stop())
	var closed *quic.ApplicationError
	require.ErrorAs(t, <-failed, &closed)
}
