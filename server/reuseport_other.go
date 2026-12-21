//go:build !linux

package server

import "net"

// Configuration validation rejects ReusePort before binding on other systems.
func reusePortConfig() net.ListenConfig { return net.ListenConfig{} }
