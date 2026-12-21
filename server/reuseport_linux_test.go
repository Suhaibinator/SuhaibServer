//go:build linux && !android

package server

import (
	"errors"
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

func TestReusePortPublicListenersOnly(t *testing.T) {
	cfg := &Config{
		ReusePort: true, HTTP3: true, HttpPort: "0", HttpsPort: "0", MetricsAddr: "127.0.0.1:0",
		Backends: []BackendConfig{{Hostname: "example.org", OriginServer: "localhost", OriginPort: "443"}},
	}
	// The two public TCP listeners should bind successfully before the
	// unshared listener factory sees the metrics address.
	stop := errors.New("stop at metrics bind")
	err := run(t.Context(), cfg, func(network, address string) (net.Listener, error) {
		require.Equal(t, "tcp", network)
		require.Equal(t, cfg.MetricsAddr, address)
		return nil, stop
	}, defaultGrace)
	require.ErrorIs(t, err, stop)

	routes := newStaticRoutes(cfg, nil)
	service, err := listenHTTP3("127.0.0.1:0", routes)
	require.NoError(t, err)
	require.NotNil(t, service)
	defer service.close()
	requireReusePort(t, service.transport.Conn)
}
