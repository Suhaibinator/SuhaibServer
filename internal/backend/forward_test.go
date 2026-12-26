package backend

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
)

type forwardTransport func(*http.Request) (*http.Response, error)

func (f forwardTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func forwardingBackend(t testing.TB, transport forwardTransport) *Backend {
	t.Helper()
	b, err := NewBackendFromConfig(config.BackendConfig{OriginServer: "localhost", OriginPort: "9000"}, config.BackendHookPlan{})
	if err != nil {
		t.Fatal(err)
	}
	b.ReverseProxy.Transport = transport
	return b
}

func TestForwardWithoutCompletionHooks(t *testing.T) {
	called := 0
	be := forwardingBackend(t, func(r *http.Request) (*http.Response, error) {
		called++
		if r.Header.Get("X-Original-Remote-IP") != "192.0.2.1" || r.Header.Get("X-Forwarded-Proto") != "https" {
			t.Errorf("forwarding headers missing: %v", r.Header)
		}
		return nil, errors.New("test origin error")
	})
	be.UseMTLS = buildMTLSLogic(config.BackendConfig{
		MTLSEnabled: true, MTLSPolicy: &config.MTLSPolicy{Queries: []string{"token"}},
	})
	request := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://example.com"+path, nil)
		req.RemoteAddr = "192.0.2.1:1234"
		be.serveHTTP(w, req)
		return w
	}
	if w := request("/?token"); w.Code != http.StatusUnauthorized || called != 0 {
		t.Fatalf("mTLS check returned %d and forwarded %d requests", w.Code, called)
	}
	if w := request("/"); w.Code != http.StatusBadGateway || w.Body.String() != "Bad Gateway\n" || called != 1 {
		t.Fatalf("origin failure returned %d %q and forwarded %d requests", w.Code, w.Body, called)
	}

	be.hookPlan.Request = []hooks.ResolvedHook{{Registration: hooks.Registration{
		Kind: hooks.OnRequestReceived,
		Handler: hooks.RequestHook(func(_ context.Context, req hooks.RequestCtx) error {
			if req.ClientIP != "192.0.2.1" || req.TraceID == "" || req.Meta == nil {
				t.Errorf("missing request metadata: %+v", req)
			}
			return errors.New("blocked")
		}),
	}}}
	if w := request("/"); w.Code != http.StatusForbidden || w.Body.String() != "Forbidden\n" || called != 1 {
		t.Fatalf("request hook returned %d %q and forwarded %d requests total", w.Code, w.Body, called)
	}
}

func TestForwardWithCompletionHookOnly(t *testing.T) {
	be := forwardingBackend(t, func(*http.Request) (*http.Response, error) {
		return &http.Response{Header: make(http.Header), StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
	var result hooks.ResponseCtx
	be.hookPlan.Completion = []hooks.ResolvedHook{{Registration: hooks.Registration{
		Kind: hooks.OnRequestCompleted,
		Handler: hooks.CompletionHook(func(_ context.Context, rc hooks.ResponseCtx) error {
			result = rc
			return nil
		}),
	}}}
	req := httptest.NewRequest(http.MethodGet, "https://example.com/payload", nil)
	req.Header.Set("X-Request-Id", "test-request")
	be.serveHTTP(httptest.NewRecorder(), req)
	finishHooks(t, be)
	if result.Status != http.StatusNoContent || result.ReqCtx.Path != "/payload" || result.ReqCtx.TraceID != "test-request" {
		t.Fatalf("unexpected completion: %+v", result)
	}
}

// BenchmarkForwardHTTP exercises request handling and the 1 KiB response
// copy without the variability of sockets, handshakes or an external origin.
func BenchmarkForwardHTTP(b *testing.B) {
	const size = 1024
	payload := strings.Repeat("x", size)
	for _, mode := range []string{"plain", "metrics"} {
		b.Run(mode, func(b *testing.B) {
			be := forwardingBackend(b, func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    http.StatusOK,
					Header:        http.Header{"Content-Type": {"application/octet-stream"}},
					Body:          io.NopCloser(strings.NewReader(payload)),
					ContentLength: size,
				}, nil
			})
			if mode == "metrics" {
				be.metrics = &Metrics{}
			}
			req := httptest.NewRequest(http.MethodGet, "https://example.com/payload", nil)
			b.ReportAllocs()
			for b.Loop() {
				w := httptest.NewRecorder()
				be.serveHTTP(w, req)
				if w.Code != http.StatusOK || w.Body.Len() != size {
					b.Fatalf("status %d, body length %d", w.Code, w.Body.Len())
				}
			}
		})
	}
}
