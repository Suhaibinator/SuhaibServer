package backend

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
)

type returningOrigin struct{}

func (returningOrigin) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{Request: r, Body: http.NoBody, StatusCode: http.StatusOK}, nil
}

func warmedOriginRouter(second config.OriginConfig) *originRouter {
	router := newOriginRouter(config.BackendConfig{Origins: []config.OriginConfig{
		{OriginServer: "origin-a", OriginPort: "80"},
		second,
	}})
	router.transport = returningOrigin{}
	for _, o := range router.fallback.members {
		o.healthy = true
		o.until = time.Now().Add(time.Hour)
	}
	return router
}

// Alternate destinations on the same input request. The first member is
// already the selected destination after the reverse proxy's director runs.
func TestPooledOriginPreservesRequest(t *testing.T) {
	router := warmedOriginRouter(config.OriginConfig{
		OriginServer: "origin-b", OriginPort: "443", OriginScheme: "https",
	})
	req := httptest.NewRequest("GET", "http://origin-a:80/api/x%2Fy?a=2", nil)
	req.Host = "edge.test"
	req.Header.Set("X-Test", "ok")
	original := req.URL.String()
	for _, authority := range []string{"http://origin-a:80", "https://origin-b:443"} {
		resp, err := router.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		r := resp.Request
		if r.URL.String() != authority+"/api/x%2Fy?a=2" || r.Host != "edge.test" ||
			r.Header.Get("X-Test") != "ok" || r.Context() != req.Context() {
			t.Errorf("incorrect forwarding to %s: %v", authority, r)
		}
		if req.URL.String() != original {
			t.Errorf("router changed incoming URL to %q", req.URL)
		}
	}
}

// BenchmarkPooledOrigin isolates origin selection and request rewriting
// without network I/O, response copying or health checks.
func BenchmarkPooledOrigin(b *testing.B) {
	router := warmedOriginRouter(config.OriginConfig{OriginServer: "origin-b", OriginPort: "80"})
	req := httptest.NewRequest("GET", "http://origin-a:80/api/x?a=2", nil)
	req.Header = http.Header{
		"User-Agent":           {"proxybench"},
		"Accept-Encoding":      {"identity"},
		"X-Original-Remote-Ip": {"127.0.0.1"},
		"X-Forwarded-For":      {"127.0.0.1"},
		"X-Forwarded-Proto":    {"https"},
	}
	b.ReportAllocs()
	for b.Loop() {
		res, err := router.RoundTrip(req)
		if err != nil || res.StatusCode != http.StatusOK {
			b.Fatalf("unexpected response %v, error %v", res, err)
		}
	}
}
