package backend

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestResponseBufferClearedOnReturn(t *testing.T) {
	var pool responseBufferPool
	buf := pool.Get()
	if len(buf) != responseBufferSize {
		t.Fatalf("got %d bytes, want %d", len(buf), responseBufferSize)
	}
	buf[0], buf[len(buf)-1] = 1, 2
	pool.Put(buf[:1])
	// This pool is private to the test. Inspect the original slice because
	// sync.Pool is free to discard the buffer instead of returning it again.
	if buf[0] != 0 || buf[len(buf)-1] != 0 {
		t.Fatal("released buffer retained response data")
	}
}

type bufferTestOrigin map[string][]byte

func (o bufferTestOrigin) RoundTrip(r *http.Request) (*http.Response, error) {
	data := o[r.URL.Path]
	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        make(http.Header),
		ContentLength: int64(len(data)),
		Body:          io.NopCloser(bytes.NewReader(data)),
	}, nil
}

func TestProxyResponseBufferIsolation(t *testing.T) {
	proxy, err := (&Backend{OriginScheme: "http", OriginServer: "example.test", OriginPort: "80"}).buildReverseProxy()
	if err != nil {
		t.Fatal(err)
	}
	if proxy.BufferPool == nil {
		t.Fatal("proxy has no response buffer pool")
	}
	origin := bufferTestOrigin{}
	proxy.Transport = origin
	for i := range 12 {
		path := fmt.Sprintf("/response-%d", i)
		// Alternate between a tiny response and one spanning several copies.
		origin[path] = bytes.Repeat([]byte{byte(i + 1)}, 1+i+(i%2)*2*responseBufferSize)
	}
	for path, want := range origin {
		t.Run(path[1:], func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, path, nil)
			for range 5 {
				w := httptest.NewRecorder()
				proxy.ServeHTTP(w, req)
				if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), want) {
					t.Fatalf("wrong response for %s, status %d, size %d", path, w.Code, w.Body.Len())
				}
			}
		})
	}
}

// Use an in-memory origin and discard writes to isolate the response copy
// cost from socket I/O and output buffering. Both cases use the same handler.
func BenchmarkProxyResponseBuffer(b *testing.B) {
	for _, pooled := range []bool{false, true} {
		b.Run(fmt.Sprintf("pooled=%t", pooled), func(b *testing.B) {
			proxy, err := (&Backend{OriginScheme: "http", OriginServer: "example.test", OriginPort: "80"}).buildReverseProxy()
			if err != nil {
				b.Fatal(err)
			}
			if !pooled {
				proxy.BufferPool = nil
			}
			proxy.Transport = bufferTestOrigin{"/": make([]byte, 1024)}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			b.ReportAllocs()
			for b.Loop() {
				proxy.ServeHTTP(new(httptest.ResponseRecorder), req)
			}
		})
	}
}
