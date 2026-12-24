//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package backend

import (
	"net"
	"syscall"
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
			// syscall.Recvfrom keeps the unused peer address on the stack
			// on Linux, where x/sys/unix.Recvfrom allocates it per request.
			_, _, err := syscall.Recvfrom(int(fd), buf[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
			if err == syscall.EINTR {
				continue
			}
			// Both a byte of unexpected data and EOF return a nil error.
			idle = err == syscall.EAGAIN || err == syscall.EWOULDBLOCK
			return
		}
	})
	return err == nil && idle
}

// readAvailable reads what a plain TCP connection has already received, up to
// len(p) bytes, without waiting. It returns 0 at the end of the stream and on
// errors, which the next ordinary Read reports.
func readAvailable(conn net.Conn, p []byte) int {
	tcp, ok := conn.(*net.TCPConn)
	if !ok || tcp == nil || len(p) == 0 {
		return 0
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return 0
	}
	n := 0
	_ = raw.Read(func(fd uintptr) bool {
		for {
			var err error
			n, err = syscall.Read(int(fd), p)
			if err != syscall.EINTR {
				return true
			}
		}
	})
	return max(n, 0)
}
