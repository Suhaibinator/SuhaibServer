//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package backend

import (
	"net"

	"golang.org/x/sys/unix"
)

const supportsIdleCheck = true

// idleSocketOK checks a checked-out, plain TCP connection without consuming
// any bytes. The caller must also check its buffered reader. A successful
// check cannot rule out the peer closing immediately afterwards.
func idleSocketOK(conn net.Conn) bool {
	tcp, ok := conn.(*net.TCPConn)
	if !ok || tcp == nil {
		return false
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return false
	}
	var idle bool
	err = raw.Control(func(fd uintptr) {
		var buf [1]byte
		for {
			_, _, err := unix.Recvfrom(int(fd), buf[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
			if err == unix.EINTR {
				continue
			}
			// Both a byte of unexpected data and EOF return a nil error.
			idle = err == unix.EAGAIN || err == unix.EWOULDBLOCK
			return
		}
	})
	return err == nil && idle
}
