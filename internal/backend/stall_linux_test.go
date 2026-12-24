package backend

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The kernel reports space for more data only once a good part of the send
// buffer is free. A slow client takes longer than the limit for that.
func TestSlowClientWithLargeSendBuffer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer client.Close()
	server, err := ln.Accept()
	require.NoError(t, err)
	defer server.Close()
	require.NoError(t, client.(*net.TCPConn).SetReadBuffer(32<<10))

	const (
		limit = time.Second
		size  = 16 << 20
	)
	c := &stallConn{Conn: server, limit: limit}
	written := make(chan error, 1)
	go func() {
		_, err := c.Write(make([]byte, size))
		written <- err
	}()
	buf := make([]byte, 32<<10)
	stop := time.Now().Add(3 * limit)
	n := 0
	for time.Now().Before(stop) {
		m, err := io.ReadFull(client, buf)
		n += m
		require.NoError(t, err)
		time.Sleep(limit / 10)
	}
	select {
	case err := <-written:
		t.Fatalf("write ended early: %v", err)
	default:
	}
	_, err = io.CopyN(io.Discard, client, int64(size-n))
	require.NoError(t, err)
	require.NoError(t, <-written)
}
