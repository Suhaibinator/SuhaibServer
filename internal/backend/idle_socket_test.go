package backend

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestIdleSocketUnsupportedConn(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	require.False(t, idleSocketOK(a))
}

func TestIdleSocketTCP(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer listener.Close()
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	require.NoError(t, err)
	defer client.Close()
	require.NoError(t, listener.SetDeadline(time.Now().Add(time.Second)))
	peer, err := listener.AcceptTCP()
	require.NoError(t, err)
	defer peer.Close()
	require.NoError(t, client.SetDeadline(time.Now().Add(3*time.Second)))
	if !supportsIdleCheck {
		require.False(t, idleSocketOK(client))
		return
	}

	require.True(t, idleSocketOK(client))
	_, err = peer.Write([]byte("pending"))
	require.NoError(t, err)
	// Wait for delivery without draining the socket or relying on a sleep.
	require.Eventually(t, func() bool { return !idleSocketOK(client) }, time.Second, time.Millisecond)
	buf := make([]byte, len("pending"))
	_, err = io.ReadFull(client, buf)
	require.NoError(t, err)
	require.Equal(t, "pending", string(buf))
	require.True(t, idleSocketOK(client))

	require.NoError(t, peer.CloseWrite())
	require.Eventually(t, func() bool { return !idleSocketOK(client) }, time.Second, time.Millisecond)
	_, err = client.Read(buf)
	require.ErrorIs(t, err, io.EOF)
	require.NoError(t, client.Close())
	require.False(t, idleSocketOK(client))
}
