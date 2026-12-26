package backend

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestBodylessUsesCustomProxyOnce(t *testing.T) {
	b := forwardingBackend(t, nil)
	b.directMaxIdle = 1
	calls := 0
	tr := &http.Transport{
		DialContext: (&net.Dialer{}).DialContext,
		Proxy: func(*http.Request) (*url.URL, error) {
			calls++
			return nil, errors.New("selector error")
		},
	}
	b.SetOriginTransport(tr)
	defer tr.CloseIdleConnections()
	require.Nil(t, b.direct)
	require.Zero(t, calls)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.Header.Set("Accept-Encoding", "identity")
	w := httptest.NewRecorder()
	b.serveHTTP(w, r)
	require.Equal(t, 1, calls)
	require.Equal(t, http.StatusBadGateway, w.Code)
	require.Equal(t, "Bad Gateway\n", w.Body.String())
}

func TestBodylessDeclinesComplexRequests(t *testing.T) {
	b := directFlowBackend(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("origin called before fallback")
	})
	b.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}
	for name, prepare := range map[string]func(*http.Request){
		"automatic gzip": func(r *http.Request) { r.Header.Del("Accept-Encoding") },
		"method":         func(r *http.Request) { r.Method = http.MethodPost },
		"body":           func(r *http.Request) { r.ContentLength = 1; r.Body = io.NopCloser(strings.NewReader("x")) },
		"chunked":        func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		"trailers":       func(r *http.Request) { r.Trailer = http.Header{"Foo": nil} },
		"upgrade":        func(r *http.Request) { r.Header.Set("Upgrade", "websocket") },
		"hop":            func(r *http.Request) { r.Header.Set("Connection", "X-Strip") },
		"te":             func(r *http.Request) { r.Header.Set("Te", "trailers") },
		"prior":          func(r *http.Request) { r.Header.Set("X-Forwarded-For", "203.0.113.7") },
		"form":           func(r *http.Request) { _ = r.ParseForm() },
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			r.Header.Set("Accept-Encoding", "identity")
			prepare(r)
			if b.serveBodyless(httptest.NewRecorder(), r, "192.0.2.1") {
				t.Fatal("expected standard proxy")
			}
		})
	}
}

func TestBodylessAbortsPartialResponse(t *testing.T) {
	b := directFlowBackend(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "5")
		io.WriteString(w, "part")
	})
	logs := captureLogs(t, zap.WarnLevel)
	w := httptest.NewRecorder()
	ctx := context.WithValue(t.Context(), http.ServerContextKey, &http.Server{})
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/x?token=s3cret", nil)
	r.Header.Set("Accept-Encoding", "identity")
	require.PanicsWithValue(t, http.ErrAbortHandler, func() { b.serveHTTP(w, r) })
	require.Equal(t, "part", w.Body.String())
	entries := logs.FilterMessage(responseCut).All()
	require.Len(t, entries, 1)
	require.Equal(t, "/x?token=***", entries[0].ContextMap()["url"])
	require.Equal(t, "unexpected EOF", entries[0].ContextMap()["error"])
}

func TestBodylessResponseHeaders(t *testing.T) {
	b := directFlowBackend(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", "origin")
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		if r.URL.Path == "/hop" {
			w.Header().Set("Connection", "X-Private")
			w.Header().Set("X-Private", "private")
		}
		io.WriteString(w, "response")
	})
	for _, path := range []string{"/simple", "/hop"} {
		w := httptest.NewRecorder()
		w.Header().Set("Alt-Svc", "edge")
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		r.Header.Set("Accept-Encoding", "identity")
		require.True(t, b.serveBodyless(w, r, "192.0.2.1"))
		require.Equal(t, "response", w.Body.String())
		require.Equal(t, []string{"edge", "origin"}, w.Header().Values("Alt-Svc"))
		require.Equal(t, []string{"a=1", "b=2"}, w.Header().Values("Set-Cookie"))
		require.Empty(t, w.Header().Get("X-Private"))
		require.Empty(t, w.Header().Get("Connection"))
	}
}
