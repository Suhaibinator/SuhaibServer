package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/backend"
)

func TestRedirectHandler(t *testing.T) {
	routes := newStaticRoutes(&Config{}, map[string]*backend.Backend{
		"example.com":     {TerminateTLS: true},
		"tcp.example.com": {},
	})
	for _, tc := range []struct{ host, port, want string }{
		{"example.com", "443", "example.com"},
		{"EXAMPLE.com:8080", "8443", "example.com:8443"},
		{"tcp.example.com:8080", "443", "tcp.example.com"},
		{"tcp.example.com", "8443", "tcp.example.com:8443"},
		{"unknown.example.com", "8443", ""},
		{"example.com:65536", "443", ""},
	} {
		t.Run(tc.host, func(t *testing.T) {
			const uri = "/a%2Fb?q=a+b&q=2"
			r := httptest.NewRequest(http.MethodGet, "http://"+tc.host+uri, nil)
			w := httptest.NewRecorder()
			redirectHandler(routes, tc.port).ServeHTTP(w, r)
			if tc.want == "" {
				if w.Code != http.StatusNotFound {
					t.Fatalf("got %d, want 404", w.Code)
				}
				return
			}
			if got := w.Header().Get("Location"); got != "https://"+tc.want+uri || w.Code != http.StatusMovedPermanently {
				t.Fatalf("got %d redirect to %q", w.Code, got)
			}
		})
	}
}

func TestRedirectRefusesInvalidTargets(t *testing.T) {
	routes := newStaticRoutes(&Config{}, map[string]*backend.Backend{"example.com": {}})
	for _, target := range []string{"x:@other.test/", "x:.other.test/", "x:/a", "http:/a", "*"} {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		r.Host = "example.com"
		w := httptest.NewRecorder()
		redirectHandler(routes, "443").ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
			t.Errorf("%s: got %d redirect to %q, want 400", target, w.Code, w.Header().Get("Location"))
		}
	}
}

func lifecycleListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func TestRunBindFailure(t *testing.T) {
	for _, proto := range []string{"HTTP", "HTTPS"} {
		t.Run(proto, func(t *testing.T) {
			occupied := lifecycleListener(t)
			_, port, err := net.SplitHostPort(occupied.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			cfg := &Config{
				HttpPort: "0", HttpsPort: "0",
				Backends: []BackendConfig{{Hostname: "tcp.example.com", OriginServer: "127.0.0.1", OriginPort: "443"}},
			}
			if proto == "HTTP" {
				cfg.HttpPort = port
			} else {
				cfg.HttpsPort = port
			}
			var opened []string
			listen := func(network, addr string) (net.Listener, error) {
				ln, err := net.Listen(network, "127.0.0.1"+addr)
				if err == nil {
					opened = append(opened, ln.Addr().String())
				}
				return ln, err
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err = run(ctx, cfg, listen, time.Second)
			if err == nil || !strings.Contains(err.Error(), "listen "+proto+" on port "+port) {
				t.Fatalf("expected %s bind error, got %v", proto, err)
			}
			for _, addr := range opened {
				ln, err := net.Listen("tcp", addr)
				if err != nil {
					t.Fatalf("leaked listener %s: %v", addr, err)
				}
				ln.Close()
			}
		})
	}
}

func TestServeStopsOnListenerFailure(t *testing.T) {
	for _, proto := range []string{"HTTP", "HTTPS"} {
		t.Run(proto, func(t *testing.T) {
			a, b := lifecycleListener(t), lifecycleListener(t)
			if proto == "HTTP" {
				a.Close()
			} else {
				b.Close()
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err := serve(ctx, a, b, newStaticRoutes(&Config{}, nil), time.Second)
			if !errors.Is(err, net.ErrClosed) || !strings.Contains(err.Error(), proto) {
				t.Fatalf("listener error = %v", err)
			}
			for _, ln := range []net.Listener{a, b} {
				rebound, err := net.Listen("tcp", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				rebound.Close()
			}
		})
	}
}

type shutdownListener struct {
	net.Listener
	closed chan struct{}
}

func (l *shutdownListener) Close() error {
	err := l.Listener.Close()
	close(l.closed)
	return err
}

func TestServeDrainsTunnel(t *testing.T) {
	for _, force := range []bool{false, true} {
		t.Run(fmt.Sprintf("force=%t", force), func(t *testing.T) {
			upstream := httptest.NewTLSServer(nil)
			defer upstream.Close()
			host, port, err := net.SplitHostPort(upstream.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			cfg, backends, err := prepareConfig(&Config{
				Backends: []BackendConfig{{Hostname: "example.com", OriginServer: host, OriginPort: port}},
			})
			if err != nil {
				t.Fatal(err)
			}
			a := lifecycleListener(t)
			b := &shutdownListener{lifecycleListener(t), make(chan struct{})}
			grace := 3 * time.Second
			if force {
				grace = 100 * time.Millisecond
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- serve(ctx, a, b, newStaticRoutes(cfg, backends), grace) }()

			pool := x509.NewCertPool()
			pool.AddCert(upstream.Certificate())
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", b.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "example.com"})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			cancel()
			cancel()
			select {
			case <-b.closed:
			case <-time.After(time.Second):
				t.Fatal("did not stop accepting promptly")
			}
			if !force {
				// The listener has closed, but the existing tunnel must still work.
				conn.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Read(make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
				conn.Close()
			}
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("serve error = %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("server did not finish shutdown")
			}
			if force {
				conn.SetReadDeadline(time.Now().Add(time.Second))
				_, err := conn.Read(make([]byte, 1))
				var netErr net.Error
				if err == nil || errors.As(err, &netErr) && netErr.Timeout() {
					t.Fatalf("stalled tunnel left open: %v", err)
				}
			}
		})
	}
}
