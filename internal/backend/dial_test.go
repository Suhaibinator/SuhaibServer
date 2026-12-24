package backend

import (
	"context"
	"errors"
	"net"
	"syscall"
	"time"
)

// dialLoopback connects like net.Dialer but retries a connect that times out
// or is reset. macOS drops an occasional loopback SYN when a test opens many
// connections, which says nothing about the proxy.
func dialLoopback(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 500 * time.Millisecond}
	for try := 0; ; try++ {
		c, err := d.DialContext(ctx, network, addr)
		var ne net.Error
		retry := errors.As(err, &ne) && ne.Timeout() || errors.Is(err, syscall.ECONNRESET)
		if !retry || try == 39 || ctx.Err() != nil {
			return c, err
		}
	}
}
