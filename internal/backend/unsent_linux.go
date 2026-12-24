package backend

import (
	"net"

	"github.com/Suhaibinator/SuhaibServer/internal/proxy_router"
	"golang.org/x/sys/unix"
)

// unsentBytes returns how much of what was written to a client's socket the
// client has not acknowledged yet.
func unsentBytes(conn net.Conn) int {
	for {
		switch c := conn.(type) {
		case *corkConn:
			conn = c.Conn
		case *stallConn:
			conn = c.Conn
		case *proxy_router.PeekedConn:
			conn = c.Conn
		case *net.TCPConn:
			raw, err := c.SyscallConn()
			if err != nil {
				return 0
			}
			var n uint32
			_ = raw.Control(func(fd uintptr) {
				n, _ = unix.IoctlGetUint32(int(fd), unix.SIOCOUTQ)
			})
			return int(n)
		default:
			return 0
		}
	}
}
