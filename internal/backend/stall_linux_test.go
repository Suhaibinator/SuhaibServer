package backend

import (
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	client, err = net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	server, err = ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
	require.NoError(t, client.(*net.TCPConn).SetReadBuffer(32<<10))
	return client, server
}

// The kernel must not go on to keep megabytes for a client that has stalled.
func TestStalledConnDropsSendBuffer(t *testing.T) {
	client, server := tcpPair(t)
	c := &stallConn{Conn: server, limit: 100 * time.Millisecond}
	_, err := c.Write(make([]byte, 16<<20))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	_, err = io.Copy(io.Discard, client)
	require.ErrorIs(t, err, syscall.ECONNRESET)
}

// The kernel reports space for more data only once a good part of the send
// buffer is free. A slow client takes longer than the limit for that.
func TestSlowClientWithLargeSendBuffer(t *testing.T) {
	client, server := tcpPair(t)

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
	_, err := io.CopyN(io.Discard, client, int64(size-n))
	require.NoError(t, err)
	require.NoError(t, <-written)
}
