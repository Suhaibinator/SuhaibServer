package backend

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/stretchr/testify/require"
)

func directFlowBackend(t *testing.T, handler http.HandlerFunc) *Backend {
	t.Helper()
	if !supportsIdleCheck {
		t.Skip("direct forwarding unavailable")
	}
	origin := localOrigin(t, handler)
	b := localHTTPBackend(t, config.BackendConfig{
		OriginServer: origin.OriginServer, OriginPort: origin.OriginPort,
		DirectHTTPMaxIdle: 4,
	})
	tr := &http.Transport{DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, DisableCompression: true}
	b.SetOriginTransport(tr)
	t.Cleanup(tr.CloseIdleConnections)
	t.Cleanup(b.CloseDirectConnections)
	require.NotNil(t, b.direct)
	return b
}

func TestDirectFlowRequestReuse(t *testing.T) {
	b := directFlowBackend(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin-Peer", r.RemoteAddr)
		fmt.Fprintln(w, r.Method, r.Host, r.RequestURI, r.Header.Get("Accept-Encoding"),
			r.Header.Get("X-Forwarded-For"), r.Header.Get("X-Original-Remote-IP"), r.Header.Get("X-Forwarded-Proto"))
		// Include every per-request key so any leftover field fails the comparison.
		for k, v := range r.Header {
			if strings.HasPrefix(k, "X-Flow-") {
				fmt.Fprintln(w, k, v)
			}
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var peer string
	for i := range 16 {
		host := fmt.Sprintf("edge-%d.test", i)
		path := "/plain"
		if i%2 == 0 {
			path = fmt.Sprintf("/item%%2F%d?q=a+b&q=%%3D", i)
		}
		ip := fmt.Sprintf("192.0.2.%d", i+1)
		key := "X-Flow-" + strconv.Itoa(i)
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil)
		r.Header.Set("Accept-Encoding", "identity")
		r.Header.Set("X-Forwarded-Proto", "original")
		r.Header.Set("X-Original-Remote-IP", "original")
		r.Header[key] = []string{"first", host}
		before := r.Header.Clone()
		w := httptest.NewRecorder()
		require.True(t, b.serveBodyless(w, r, ip), "GET must use the synchronous path")
		require.Equal(t, http.StatusOK, w.Code)
		require.Equal(t, fmt.Sprintf("GET %s %s identity %s %s https\n%s [first %s]\n", host, path, ip, ip, key, host), w.Body.String())
		require.Equal(t, before, r.Header)
		require.Equal(t, "https://"+host+path, r.URL.String())
		if i == 0 {
			peer = w.Header().Get("X-Origin-Peer")
			require.NotEmpty(t, peer)
		}
		require.Equal(t, peer, w.Header().Get("X-Origin-Peer"))
	}
}

func TestDirectFlowConcurrentBodies(t *testing.T) {
	const workers = 4
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var arrivals atomic.Int32
	ready := make(chan struct{})
	payload := func(path string) string { return strings.Repeat(path, 8192) }
	b := directFlowBackend(t, func(w http.ResponseWriter, r *http.Request) {
		// Require overlapping requests before the first response is written.
		if arrivals.Add(1) == workers {
			close(ready)
		}
		select {
		case <-ready:
		case <-ctx.Done():
			return
		}
		body := payload(r.URL.Path)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("X-Path", r.URL.Path)
		io.WriteString(w, body)
	})
	var wg sync.WaitGroup
	for worker := range workers {
		wg.Go(func() {
			for round := range 5 {
				path := fmt.Sprintf("/worker-%d-%d", worker, round)
				r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://edge.test"+path, nil)
				r.Header.Set("Accept-Encoding", "identity")
				w := httptest.NewRecorder()
				b.serveHTTP(w, r)
				if w.Code != http.StatusOK || w.Header().Get("X-Path") != path || w.Body.String() != payload(path) {
					t.Errorf("request %s returned status %d, path %q and %d bytes", path, w.Code, w.Header().Get("X-Path"), w.Body.Len())
					return
				}
			}
		})
	}
	wg.Wait()
	require.Equal(t, int32(workers*5), arrivals.Load())
}

func TestDirectFlowInterimResponseAndPost(t *testing.T) {
	var calls atomic.Int32
	b := directFlowBackend(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("X-Origin-Peer", r.RemoteAddr)
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Link", "</app.css>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Del("Link")
			w.Header().Set("Trailer", "X-End")
			io.WriteString(w, "stream")
			w.Header().Set("X-End", "complete")
		case http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			io.Copy(w, r.Body)
		}
	})
	proxy := httptest.NewTLSServer(http.HandlerFunc(b.serveHTTP))
	defer proxy.Close()
	client := proxy.Client()
	client.Timeout = 5 * time.Second
	hints := make(chan string, 1)
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
		select {
		case hints <- fmt.Sprintf("%d %s", code, h.Get("Link")):
		default:
			t.Error("duplicate interim response")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), trace), http.MethodGet, proxy.URL+"/stream", nil)
	require.NoError(t, err)
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "stream", string(body))
	require.Empty(t, resp.Header.Get("Link"))
	require.Equal(t, "complete", resp.Trailer.Get("X-End"))
	select {
	case got := <-hints:
		require.Equal(t, "103 </app.css>; rel=preload", got)
	default:
		t.Fatal("missing interim response")
	}
	peer := resp.Header.Get("X-Origin-Peer")
	require.NotEmpty(t, peer)
	// The POST uses the standard transport and cannot borrow the GET socket.
	resp, err = client.Post(proxy.URL+"/upload", "text/plain", strings.NewReader("upload"))
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	require.Equal(t, "upload", string(body))
	require.NotEqual(t, peer, resp.Header.Get("X-Origin-Peer"))
	require.Equal(t, int32(2), calls.Load(), "response handoff must not replay requests")
}

// A direct-enabled backend can also be observed. Hooks and metrics must
// still see a complete response through the regular proxy and its own pool.
func TestDirectFlowObservedRequests(t *testing.T) {
	b := directFlowBackend(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin-Peer", r.RemoteAddr)
		io.WriteString(w, "ok")
	})
	send := func() string {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://edge.test/get", nil)
		r.Header.Set("Accept-Encoding", "identity")
		w := httptest.NewRecorder()
		b.serveHTTP(w, r)
		require.Equal(t, http.StatusOK, w.Code)
		require.Equal(t, "ok", w.Body.String())
		peer := w.Header().Get("X-Origin-Peer")
		require.NotEmpty(t, peer)
		return peer
	}

	direct := send()
	b.metrics = &Metrics{}
	require.NotEqual(t, direct, send())
	require.Equal(t, uint64(1), b.metrics.requests.count)
	b.metrics = nil

	var completed hooks.ResponseCtx
	b.hookPlan.Completion = []hooks.ResolvedHook{{Registration: hooks.Registration{
		Kind: hooks.OnRequestCompleted,
		Handler: hooks.CompletionHook(func(_ context.Context, rc hooks.ResponseCtx) error {
			completed = rc
			return nil
		}),
	}}}
	observed := send()
	require.NotEqual(t, direct, observed)
	finishHooks(t, b)
	require.Equal(t, http.StatusOK, completed.Status)
	require.Equal(t, observed, completed.Headers.Get("X-Origin-Peer"))
	require.NoError(t, completed.Err)
}
