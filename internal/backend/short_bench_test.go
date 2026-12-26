package backend

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
)

// Compare persistent HTTP/1.1 requests over loopback, including origin work.
func BenchmarkBodylessTransport(b *testing.B) {
	payload := make([]byte, 1024)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(payload)
	}))
	defer origin.Close()
	host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	for _, mode := range []string{"standard", "direct"} {
		b.Run(mode, func(b *testing.B) {
			be, err := NewBackendFromConfig(config.BackendConfig{OriginServer: host, OriginPort: port}, config.BackendHookPlan{})
			if err != nil {
				b.Fatal(err)
			}
			if mode == "direct" {
				if !supportsIdleCheck {
					b.Skip("direct forwarding unavailable")
				}
				be.directMaxIdle = 1
			}
			tr := &http.Transport{DialContext: (&net.Dialer{}).DialContext, DisableCompression: true}
			be.SetOriginTransport(tr)
			defer tr.CloseIdleConnections()
			defer be.CloseDirectConnections()
			w := &streamDiscard{headers: make(http.Header)}
			req := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "https://edge.test/payload", nil)
			req.Header.Set("User-Agent", "proxybench")
			req.Header.Set("Accept-Encoding", "identity")
			b.ReportAllocs()
			for b.Loop() {
				w.n = 0
				clear(w.headers)
				be.serveHTTP(w, req)
				if w.n != 1024 {
					b.Fatalf("forwarded %d bytes, want 1024", w.n)
				}
			}
		})
	}
}
