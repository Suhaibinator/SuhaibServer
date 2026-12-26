//go:build !linux

package backend

import "net"

func unsentBytes(net.Conn) int { return 0 } // not known
