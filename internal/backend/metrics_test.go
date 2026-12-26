package backend

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/proxy_router"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
)

func scrape(t *testing.T, m *Metrics, want ...string) {
	t.Helper()
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := w.Body.String()
	for _, line := range want {
		if !strings.Contains(body, "\nsuhaibserver_"+line+"\n") {
			t.Errorf("missing %q in scrape:\n%s", line, body)
		}
	}
	if strings.Contains(body, "example.com") || strings.Contains(body, "private") {
		t.Errorf("request data in scrape:\n%s", body)
	}
}

func TestMetricsHistogram(t *testing.T) {
	m := &Metrics{}
	for _, d := range []time.Duration{250 * time.Millisecond, time.Second, 11 * time.Second} {
		m.observeResponse(hooks.ResponseCtx{Latency: d, Status: 200})
	}
	scrape(t, m,
		`http_requests_total{status_class="2xx"} 3`,
		`http_request_duration_seconds_bucket{le="0.1"} 0`,
		`http_request_duration_seconds_bucket{le="0.25"} 1`,
		`http_request_duration_seconds_bucket{le="1"} 2`,
		`http_request_duration_seconds_bucket{le="+Inf"} 3`,
		"http_request_duration_seconds_count 3",
		"http_request_duration_seconds_sum 12.25")
}

func TestMetricsSniffAndTCP(t *testing.T) {
	m := &Metrics{}
	b := &Backend{OriginServer: "127.0.0.1", OriginPort: "0"}
	p := NewProxy(proxy_router.SniSniffer{MaxReadSize: 4096}, map[string]*Backend{"example.com": b}, nil)
	p.SetMetrics(m)
	a, c := net.Pipe()
	go func(peer net.Conn) {
		defer peer.Close()
		_, _ = peer.Write([]byte("end"))
	}(a)
	p.HandleConnectionContext(t.Context(), c)
	a, c = net.Pipe()
	defer a.Close()
	if err := b.HandleContext(t.Context(), c, "example.com"); err == nil {
		t.Fatal("expected origin dial to fail")
	}
	scrape(t, m, `handshake_errors_total{stage="sniff"} 1`, `origin_errors_total{mode="tcp"} 1`, `active_connections{mode="tcp"} 0`)

	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = ln.SetDeadline(time.Now().Add(3 * time.Second))
	_, b.OriginPort, _ = net.SplitHostPort(ln.Addr().String())
	a, c = net.Pipe()
	defer a.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = b.HandleContext(t.Context(), c, "example.com")
	}()
	origin, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	scrape(t, m, `active_connections{mode="tcp"} 1`)
	origin.Close()
	a.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("tunnel did not close")
	}
	scrape(t, m, `active_connections{mode="tcp"} 0`, `origin_errors_total{mode="tcp"} 1`)
}

func TestMetricsHTTP(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	defer cert.Close()
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := &Backend{TerminateTLS: true, InboundTLSConfig: cert.TLS.Clone(), OriginServer: host, OriginPort: port, OriginScheme: "http"}
	b.InboundTLSConfig.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello.ServerName == "reject.example.com" {
			return nil, errors.New("test handshake failure")
		}
		return nil, nil
	}
	defer b.Shutdown(t.Context())
	b.ReverseProxy, err = b.buildReverseProxy()
	if err != nil {
		t.Fatal(err)
	}
	m := &Metrics{}
	p := NewProxy(proxy_router.SniSniffer{MaxReadSize: 65536, Timeout: 3 * time.Second}, map[string]*Backend{"example.com": b, "reject.example.com": b}, nil)
	p.SetMetrics(m)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{}, 2)
	go func() {
		for range 2 {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			p.HandleConnectionContext(t.Context(), conn)
			done <- struct{}{}
		}
	}()
	waitForClose := func() {
		t.Helper()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Fatal("connection did not close")
		}
	}
	addr := ln.Addr().String()
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	if c, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: "reject.example.com", RootCAs: roots}); err == nil {
		c.Close()
		t.Fatal("expected handshake failure")
	}
	waitForClose()
	// net/http publishes StateClosed after the wrapped connection has closed.
	for deadline := time.Now().Add(3 * time.Second); m.handshakeErrors.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com"}}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 3 * time.Second}
	req, err := http.NewRequest(http.MethodGet, "https://"+addr+"/private?name=private", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "example.com"
	for _, want := range []int{204, 502} {
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("status %d, want %d", resp.StatusCode, want)
		}
		origin.Close()
	}
	scrape(t, m, `active_connections{mode="http"} 1`)
	transport.CloseIdleConnections()
	waitForClose()
	scrape(t, m,
		`active_connections{mode="http"} 0`,
		`handshake_errors_total{stage="tls"} 1`,
		`origin_errors_total{mode="http"} 1`,
		`http_requests_total{status_class="2xx"} 1`,
		`http_requests_total{status_class="5xx"} 1`,
		"http_request_duration_seconds_count 2")
}
