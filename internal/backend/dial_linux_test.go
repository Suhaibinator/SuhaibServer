package backend

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
)

// silentAddress returns a loopback address that ignores connection attempts,
// like a host that is down. Linux drops them once the accept queue is full.
func silentAddress(t *testing.T) string {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { syscall.Close(fd) })
	require.NoError(t, syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}))
	require.NoError(t, syscall.Listen(fd, 0))
	sa, err := syscall.Getsockname(fd)
	require.NoError(t, err)
	addr := (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: sa.(*syscall.SockaddrInet4).Port}).String()
	for range 8 {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return addr
		}
		t.Cleanup(func() { c.Close() })
	}
	t.Skip("this kernel accepts connections beyond the backlog")
	return ""
}

func TestTunnelDialTimeout(t *testing.T) {
	defer func(d time.Duration) { tunnelDialTimeout = d }(tunnelDialTimeout)
	tunnelDialTimeout = 100 * time.Millisecond
	origin := originAt(t, silentAddress(t))
	b, err := NewBackendFromConfig(config.BackendConfig{OriginServer: origin.OriginServer, OriginPort: origin.OriginPort}, config.BackendHookPlan{})
	require.NoError(t, err)
	b.metrics = &Metrics{}
	// A deadline of the context would limit the dial as well.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	defer time.AfterFunc(5*time.Second, cancel).Stop()
	client, conn := net.Pipe()
	defer client.Close()
	err = b.HandleContext(ctx, conn, "one.test")
	require.NoError(t, ctx.Err(), "the dial has no timeout of its own")
	var ne net.Error
	require.ErrorAs(t, err, &ne)
	require.True(t, ne.Timeout())
	require.Equal(t, uint64(1), b.metrics.tcpErrors.Load())
	_, err = client.Read(make([]byte, 1))
	require.Error(t, err, "the client is still connected")
}

// A member that is down must not hold up tunnels each time its state expires.
func TestTunnelsPassByUnreachableMember(t *testing.T) {
	good, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer good.Close()
	router := newOriginRouter(config.BackendConfig{Origins: []config.OriginConfig{
		originAt(t, silentAddress(t)), originAt(t, good.Addr().String()),
	}})
	defer router.stop()
	pool := router.fallback
	pool.markFailed(pool.members[0], net.ErrClosed, true)
	expireOrigins(pool)
	start := time.Now()
	for range 8 {
		conn, err := pool.dial(t.Context())
		require.NoError(t, err)
		require.Equal(t, good.Addr().String(), conn.RemoteAddr().String())
		conn.Close()
	}
	require.Less(t, time.Since(start), healthTimeout)
}
