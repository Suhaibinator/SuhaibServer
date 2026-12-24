package backend

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
)

// Give the transport exactly one connection. A second dial cannot hide a
// broken keep-alive path, and the peer can observe closure directly.
func directTestPipe(t *testing.T) (*directTransport, net.Conn) {
	t.Helper()
	client, origin := net.Pipe()
	t.Cleanup(func() {
		client.Close()
		origin.Close()
	})
	deadline := time.Now().Add(5 * time.Second)
	require.NoError(t, client.SetDeadline(deadline))
	require.NoError(t, origin.SetDeadline(deadline))
	p := &directTransport{
		base:        http.DefaultTransport.(*http.Transport).Clone(),
		maxIdle:     2,
		idleTimeout: time.Minute,
	}
	p.base.Proxy = nil
	var dialed atomic.Bool
	p.base.DialContext = func(context.Context, string, string) (net.Conn, error) {
		if dialed.Swap(true) {
			return nil, errors.New("unexpected second dial")
		}
		return client, nil
	}
	return p, origin
}

func directTestGET(t *testing.T, ctx context.Context) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://origin.test/", nil)
	require.NoError(t, err)
	req.Header.Set("Accept-Encoding", "identity")
	return req
}

func TestDirectCancelWaitingForHeaders(t *testing.T) {
	p, origin := directTestPipe(t)
	defer p.shutdown()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req := directTestGET(t, ctx)
	done := make(chan error, 1)
	go func() {
		_, err := p.send(req, nil)
		done <- err
	}()
	reader := bufio.NewReader(origin)
	_, err := http.ReadRequest(reader)
	require.NoError(t, err)
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("cancel did not unblock RoundTrip")
	}
	_, err = reader.ReadByte()
	require.ErrorIs(t, err, io.EOF)
	require.Nil(t, p.take())
}

func directTestResponse(t *testing.T, p *directTransport, origin net.Conn, ctx context.Context, wire string) *http.Response {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := http.ReadRequest(bufio.NewReader(origin))
		if err == nil {
			_, err = io.WriteString(origin, wire)
		}
		done <- err
	}()
	// net.Pipe has no TCP idle probe. Exercise the exchange on the
	// checked-out connection directly for the second request.
	var resp *http.Response
	var err error
	if c := p.take(); c != nil {
		resp, _, err = p.exchange(c, directTestGET(t, ctx), nil)
	} else {
		resp, err = p.send(directTestGET(t, ctx), nil)
	}
	require.NoError(t, err)
	require.NoError(t, <-done)
	return resp
}

func TestDirectDiscardIncompleteBody(t *testing.T) {
	for _, tc := range []struct{ name, response string }{
		{"early close", "Content-Length: 8\r\n\r\nabc"},
		{"cancel", "Content-Length: 8\r\n\r\nabc"},
		{"bad chunk", "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nz\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, origin := directTestPipe(t)
			defer p.shutdown()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			resp := directTestResponse(t, p, origin, ctx, "HTTP/1.1 200 OK\r\n"+tc.response)
			prefix := make([]byte, 3)
			_, err := io.ReadFull(resp.Body, prefix)
			require.NoError(t, err)
			require.Equal(t, "abc", string(prefix))
			if tc.name == "cancel" {
				cancel()
			}
			if tc.name != "early close" {
				_, err = io.ReadAll(resp.Body)
				require.Error(t, err)
				require.NotErrorIs(t, err, os.ErrDeadlineExceeded)
			}
			// Close may report the same read error while cleaning up.
			_ = resp.Body.Close()
			_, err = origin.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
			require.Nil(t, p.take())
		})
	}
}

func TestDirectReuseAfterEOFAndTrailers(t *testing.T) {
	p, origin := directTestPipe(t)
	defer p.shutdown()
	const chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Result\r\n\r\n" +
		"3\r\none\r\n0\r\nX-Result: done\r\n\r\n"
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := directTestResponse(t, p, origin, ctx, chunked)
	body, err := io.ReadAll(first.Body)
	require.NoError(t, err)
	require.Equal(t, "one", string(body))
	require.Equal(t, "done", first.Trailer.Get("X-Result"))
	require.NoError(t, first.Body.Close())
	cancel() // A finished request must no longer own the connection.

	second := directTestResponse(t, p, origin, t.Context(), "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
	body, err = io.ReadAll(second.Body)
	require.NoError(t, err)
	require.Equal(t, "two", string(body))
	require.NoError(t, second.Body.Close())
}

func TestDirectEligibility(t *testing.T) {
	if !supportsIdleCheck {
		t.Skip("direct forwarding unavailable")
	}
	base := http.DefaultTransport.(*http.Transport)
	custom := http.ProxyURL(&url.URL{Scheme: "http", Host: "proxy.test:3128"})
	proxy, err := OriginProxy(custom)(directTestGET(t, t.Context()))
	require.NoError(t, err)
	require.Equal(t, "proxy.test:3128", proxy.Host, "lost the selector of an application")
	require.Nil(t, OriginProxy(nil))
	for _, tc := range []struct {
		name string
		set  func(*http.Transport)
		want bool
	}{
		// What the server uses unless an application has changed the transport.
		{"default", func(tr *http.Transport) { tr.Proxy = OriginProxy(base.Proxy) }, true},
		{"no proxy", func(tr *http.Transport) { tr.Proxy = nil }, true},
		{"response timeout", func(tr *http.Transport) { tr.Proxy, tr.ResponseHeaderTimeout = nil, time.Second }, true},
		{"custom proxy", func(tr *http.Transport) { tr.Proxy = OriginProxy(custom) }, false},
		{"unlimited environment proxy", func(tr *http.Transport) { tr.Proxy = http.ProxyFromEnvironment }, false},
		{"no reuse", func(tr *http.Transport) { tr.Proxy, tr.DisableKeepAlives = nil, true }, false},
		{"limited connections", func(tr *http.Transport) { tr.Proxy, tr.MaxConnsPerHost = nil, 1 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := NewBackendFromConfig(config.BackendConfig{OriginServer: "origin.test", OriginPort: "80"}, config.BackendHookPlan{})
			require.NoError(t, err)
			b.directMaxIdle = 8
			tr := base.Clone()
			tc.set(tr)
			b.SetOriginTransport(tr)
			require.Equal(t, tc.want, b.direct != nil)
		})
	}
}
