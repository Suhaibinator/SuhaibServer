package backend

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"golang.org/x/net/http2"
)

func TestConnectionListenerClose(t *testing.T) {
	l := newConnectionListener(&net.TCPAddr{})
	results := make(chan error, 4)
	for range 4 {
		go func() {
			_, err := l.Accept()
			results <- err
		}()
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { _ = l.Close() })
	}
	wg.Wait()
	for range 4 {
		select {
		case err := <-results:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Accept returned %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("Accept blocked after Close")
		}
	}
}

func TestHTTPShutdownBeforeFirstConnection(t *testing.T) {
	b := &Backend{TerminateTLS: true, InboundTLSConfig: &tls.Config{}}
	if err := b.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	if err := b.Handle(left, "one.test"); !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("late handoff returned %v", err)
	}
}

func TestHTTPSetupFailureUnblocksHandoff(t *testing.T) {
	b := &Backend{TerminateTLS: true, InboundTLSConfig: &tls.Config{}} // No certificate
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	result := make(chan error, 1)
	go func() { result <- b.Handle(left, "one.test") }()
	select {
	case err := <-result:
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("missing setup error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("handoff blocked after setup error")
	}
}

func TestSharedHTTPServer(t *testing.T) {
	certPEM, keyPEM, err := generateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)

	// Require two concurrent streams before letting either response finish.
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			started <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		fmt.Fprint(w, r.Header.Get("X-Test-TLS"))
	}))
	defer origin.Close()
	host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	b := &Backend{
		TerminateTLS: true, OriginServer: host, OriginPort: port, OriginScheme: "http",
		InboundTLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert},
	}
	b.ReverseProxy, err = b.buildReverseProxy()
	if err != nil {
		t.Fatal(err)
	}
	b.hookPlan.Request = []hooks.ResolvedHook{{Registration: hooks.Registration{
		Name: "metadata", Kind: hooks.OnRequestReceived,
		Handler: hooks.RequestHook(func(_ context.Context, rc hooks.RequestCtx) error {
			r := rc.Req
			if r.TLS == nil || rc.ClientCert == nil || rc.ClientCert.Fingerprint == "" {
				return errors.New("missing client metadata")
			}
			if r.Context().Value(http.ServerContextKey) != b.httpServer.server {
				return errors.New("unexpected server instance")
			}
			r.Header.Set("X-Test-TLS", r.TLS.ServerName+"/"+r.TLS.NegotiatedProtocol)
			return nil
		}),
	}}}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := b.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	}()
	closed := make(chan error, 4)
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() { closed <- b.Handle(c, "one.test") }()
		}
	}()
	clientFor := func(name string, h2 bool) *http.Client {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cert}, ServerName: name},
			Protocols:       &http.Protocols{},
		}
		tr.Protocols.SetHTTP1(true)
		tr.Protocols.SetHTTP2(h2)
		if !h2 {
			tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
		}
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}
	}
	check := func(client *http.Client, path string, expected string) error {
		resp, err := client.Get("https://" + ln.Addr().String() + path)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		if string(data) != expected || resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%s: %s body %q, want %q", path, resp.Status, data, expected)
		}
		return nil
	}
	h1 := clientFor("one.test", false)
	defer h1.CloseIdleConnections()
	h2 := clientFor("two.test", true)
	defer h2.CloseIdleConnections()
	for range 2 {
		if err := check(h1, "/", "one.test/http/1.1"); err != nil {
			t.Fatal(err)
		}
	}
	wantH2 := "two.test/" + http2.NextProtoTLS
	if err := check(h2, "/", wantH2); err != nil {
		t.Fatal(err)
	}

	results := make(chan error, 2)
	for range 2 {
		go func() { results <- check(h2, "/stream", wantH2) }()
	}
	for range 2 {
		select {
		case <-started:
		case err := <-results:
			t.Fatalf("stream exited early: %v", err)
		case <-time.After(3 * time.Second):
			t.Fatal("concurrent HTTP/2 streams did not start")
		}
	}
	if got := accepted.Load(); got != 2 {
		t.Fatalf("got %d connections, want one per protocol", got)
	}
	h1.CloseIdleConnections()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("client disconnect did not unblock Handle")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	drained := make(chan error, 1)
	go func() { drained <- b.Shutdown(ctx) }()
	select {
	case <-b.httpServer.listener.closed:
	case <-ctx.Done():
		t.Fatal("Shutdown did not close listener")
	}
	close(release)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if err := <-drained; err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("HTTP/2 handler did not finish")
	}
}
