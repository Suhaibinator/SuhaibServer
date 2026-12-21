package server

import (
	"net"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Verify the kernel option directly. No particular distribution of incoming
// connections or datagrams across the two sockets is guaranteed.
func requireReusePort(t *testing.T, socket any) {
	t.Helper()
	conn, ok := socket.(syscall.Conn)
	require.True(t, ok, "%T does not expose its socket", socket)
	raw, err := conn.SyscallConn()
	require.NoError(t, err)
	var value int
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		value, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT)
	})
	require.NoError(t, err)
	require.NoError(t, sockErr)
	require.Equal(t, 1, value, "SO_REUSEPORT on %T", socket)
}

func TestReusePortTCP(t *testing.T) {
	cfg := reusePortConfig()
	first, err := cfg.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer first.Close()
	addr := first.Addr().String()

	ordinary, err := net.Listen("tcp4", addr)
	if ordinary != nil {
		ordinary.Close()
	}
	require.ErrorIs(t, err, unix.EADDRINUSE)

	second, err := cfg.Listen(t.Context(), "tcp4", addr)
	require.NoError(t, err)
	defer second.Close()
	require.Equal(t, addr, second.Addr().String())
	requireReusePort(t, first)
	requireReusePort(t, second)
}

func TestReusePortUDP(t *testing.T) {
	cfg := reusePortConfig()
	first, err := cfg.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer first.Close()
	addr := first.LocalAddr().String()

	ordinary, err := net.ListenPacket("udp4", addr)
	if ordinary != nil {
		ordinary.Close()
	}
	require.ErrorIs(t, err, unix.EADDRINUSE)

	second, err := cfg.ListenPacket(t.Context(), "udp4", addr)
	require.NoError(t, err)
	defer second.Close()
	require.Equal(t, addr, second.LocalAddr().String())
	requireReusePort(t, first)
	requireReusePort(t, second)
}
