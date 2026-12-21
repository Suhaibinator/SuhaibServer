//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package backend

import "net"

const supportsIdleCheck = false

func idleSocketOK(net.Conn) bool { return false }
