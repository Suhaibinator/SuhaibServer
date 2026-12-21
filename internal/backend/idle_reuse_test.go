package backend

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDirectSendDiscardsQueuedIdleResponse(t *testing.T) {
	if !supportsIdleCheck {
		t.Skip("direct socket checks unavailable")
	}

	// Capture the origin end of the first connection after net/http has
	// flushed the response. Keep it open even after sending the idle 408.
	idle := make(chan net.Conn, 1)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.URL.Path)
	}))
	origin.Config.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateIdle {
			select {
			case idle <- c:
			default:
			}
		}
	}
	origin.Start()
	defer origin.Close()

	p := &directTransport{base: &http.Transport{DialContext: (&net.Dialer{}).DialContext}, maxIdle: 1}
	defer p.shutdown()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	send := func(path string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.URL+path, nil)
		require.NoError(t, err)
		req.Header.Set("Accept-Encoding", "identity")
		resp, err := p.send(req, nil)
		require.NoError(t, err)
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, resp.Body.Close())
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, path, string(data))
	}

	send("/first")
	require.Len(t, p.idle, 1)
	first := p.idle[0]
	require.True(t, idleSocketOK(first.Conn))
	select {
	case peer := <-idle:
		defer peer.Close()
		_, err := io.WriteString(peer, "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("origin never entered idle state")
	}

	// Wait for the queued bytes without consuming them. The stale response
	// must not be interpreted as the reply to the second request.
	require.Eventually(t, func() bool { return !idleSocketOK(first.Conn) }, time.Second, time.Millisecond)
	send("/second")
	require.Len(t, p.idle, 1)
	require.NotSame(t, first, p.idle[0])
}
