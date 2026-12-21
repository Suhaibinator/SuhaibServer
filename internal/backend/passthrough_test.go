package backend

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// TestTunnelTCP verifies that data is tunneled correctly over a raw TCP connection.
func TestTunnelTCP(t *testing.T) {
	_, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// This is your "client" connection:
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	// Start a real TCP listener to represent the backend.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on backend: %v", err)
	}
	defer backendLn.Close()

	// Handle one incoming connection in the backend by simply echoing data
	go func() {
		backendConn, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer backendConn.Close()
		// In a real scenario, you'd read/write to backendConn
		// For testing, maybe just echo the data
		_, _ = io.Copy(backendConn, backendConn)
	}()

	// Launch tunnelTCP in a goroutine, using the real backend address
	go func() {
		_ = tunnelTCP(serverConn, backendLn.Addr().String())
	}()

	// Now test that data from clientConn goes through the tunnel -> backend -> back
	testMsg := []byte("hello tunnel")
	_, err = clientConn.Write(testMsg)
	if err != nil {
		t.Fatalf("failed to write to clientConn: %v", err)
	}

	// In this simple echo example, read it back on clientConn
	buf := make([]byte, len(testMsg))
	_, err = io.ReadFull(clientConn, buf)
	if err != nil {
		t.Fatalf("failed to read echoed data: %v", err)
	}
	if string(buf) != string(testMsg) {
		t.Errorf("expected %q, got %q", string(testMsg), string(buf))
	}
}

func TestBackendHandle_PassThrough(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer l.Close()
	host, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := &Backend{OriginServer: host, OriginPort: port}

	go func() {
		conn, err2 := l.Accept()
		if err2 != nil {
			return
		}
		defer conn.Close()
		// echo server
		io.Copy(conn, conn)
	}()

	// net.Pipe to simulate client -> b.Handle -> server
	clientConn, serverSide := net.Pipe()
	defer clientConn.Close()
	defer serverSide.Close()
	if err := clientConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	// We'll run b.Handle in a goroutine
	go func() {
		_ = b.Handle(serverSide, "some-sni")
	}()

	// Write data from client side
	testMsg := []byte("hello pass-through")
	if _, err := clientConn.Write(testMsg); err != nil {
		t.Fatalf("client write error: %v", err)
	}

	// We'll read from the client side as well to see if the echo came back
	echoBuf := make([]byte, len(testMsg))
	if _, err := io.ReadFull(clientConn, echoBuf); err != nil {
		t.Fatalf("client read error: %v", err)
	}
	if string(echoBuf) != string(testMsg) {
		t.Errorf("expected echo %q, got %q", string(testMsg), string(echoBuf))
	}
}
