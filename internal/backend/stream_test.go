package backend

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type streamDiscard struct {
	headers http.Header
	n       int
}

func (w *streamDiscard) Header() http.Header         { return w.headers }
func (w *streamDiscard) WriteHeader(int)             {}
func (w *streamDiscard) Write(p []byte) (int, error) { w.n += len(p); return len(p), nil }

// Exercise forwarding with both short and multi-buffer responses without
// measuring the cost of retaining a copy in httptest.ResponseRecorder.
func BenchmarkForwardStream(b *testing.B) {
	for _, size := range []int{1024, 64 << 10} {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			payload := strings.Repeat("x", size)
			be := forwardingBackend(b, func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    http.StatusOK,
					Header:        http.Header{"Content-Type": {"application/octet-stream"}},
					Body:          io.NopCloser(strings.NewReader(payload)),
					ContentLength: int64(size),
				}, nil
			})
			req := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "https://example.com/payload", nil)
			req.Header.Set("User-Agent", "benchmark")
			req.Header.Set("Accept", "*/*")
			req.Header.Set("Accept-Encoding", "gzip")
			w := &streamDiscard{headers: make(http.Header)}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				w.n = 0
				clear(w.headers)
				be.serveHTTP(w, req)
				if w.n != size {
					b.Fatalf("forwarded %d bytes, want %d", w.n, size)
				}
			}
		})
	}
}
