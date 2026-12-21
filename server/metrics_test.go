package server

import (
	"bytes"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/backend"
)

func TestMetricsListener(t *testing.T) {
	fail := func(_, _ string) (net.Listener, error) { return nil, errors.New("in use") }
	m, stop, err := startMetrics("", fail)
	if err != nil || m != nil {
		t.Fatal("disabled metrics listener attempted to start")
	}
	stop()
	if _, _, err = startMetrics("localhost:9091", fail); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("expected bind error, got %v", err)
	}

	var addr string
	_, stop, err = startMetrics("127.0.0.1:0", func(network, address string) (net.Listener, error) {
		ln, err := net.Listen(network, address)
		if err == nil {
			addr = ln.Addr().String()
		}
		return ln, err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	client := http.Client{Timeout: 3 * time.Second}
	for path, status := range map[string]int{"/metrics": 200, "/": 404} {
		resp, err := client.Get("http://" + addr + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != status {
			t.Errorf("%s: status %d, want %d", path, resp.StatusCode, status)
		}
		if path == "/metrics" && !strings.Contains(resp.Header.Get("Content-Type"), "text/plain; version=0.0.4") {
			t.Errorf("unexpected content type %q", resp.Header.Get("Content-Type"))
		}
	}
	stop()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("metrics listener not released: %v", err)
	}
	ln.Close()
}

func TestMetricsAddressValidation(t *testing.T) {
	cfg := &Config{Backends: []BackendConfig{{Hostname: "example.com", OriginServer: "localhost", OriginPort: "8080"}}}
	for _, addr := range []string{"localhost", "localhost:70000", "127.0.0.1:443", "bad host:9091"} {
		cfg.MetricsAddr = addr
		if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "MetricsAddr") {
			t.Errorf("address %q: expected MetricsAddr error, got %v", addr, err)
		}
	}
	for _, addr := range []string{"", "localhost:9091", "[::1]:9091", "127.0.0.1:0", ":9091"} {
		cfg.MetricsAddr = addr
		if err := Validate(cfg); err != nil {
			t.Errorf("address %q: %v", addr, err)
		}
	}
}

func TestMetricsSharedAfterReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := []byte(`MetricsAddr: 127.0.0.1:9091
Backends:
  - Hostname: example.com
    OriginServer: localhost
    OriginPort: "8080"
`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, backends, err := prepareConfig(&Config{
		MetricsAddr: "127.0.0.1:9091",
		Backends:    []BackendConfig{{Hostname: "example.com", OriginServer: "localhost", OriginPort: "8080"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	initial := newStaticRoutes(cfg, backends)
	m := &backend.Metrics{}
	initial.SetMetrics(m)
	routes := newReloadableRoutes(initial)
	defer routes.shutdown(t.Context(), nil)
	failSniff := func() {
		a, b := net.Pipe()
		go func() {
			defer a.Close()
			_, _ = a.Write([]byte("end"))
		}()
		routes.HandleConnectionContext(t.Context(), b)
	}
	failSniff()
	if err := routes.reload(cfg, path); err != nil {
		t.Fatal(err)
	}
	failSniff()
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if !bytes.Contains(w.Body.Bytes(), []byte(`suhaibserver_handshake_errors_total{stage="sniff"} 2`)) {
		t.Fatalf("expected cumulative metrics after reload, got %s", w.Body.String())
	}
	if err := os.WriteFile(path, bytes.ReplaceAll(data, []byte("9091"), []byte("9092")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := routes.reload(cfg, path); err == nil || !strings.Contains(err.Error(), "restart") {
		t.Fatalf("expected restart error, got %v", err)
	}
}
