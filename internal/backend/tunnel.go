package backend

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// tunnelDialTimeout is longer than healthTimeout, because there is no other
// origin to try. It leaves time to repeat a lost packet or two.
var tunnelDialTimeout = 10 * time.Second

func tunnelTCP(client net.Conn, backendAddr string) error {
	return tunnelTCPContext(context.Background(), client, backendAddr)
}

func tunnelTCPContext(ctx context.Context, client net.Conn, backendAddr string) error {
	server, err := (&net.Dialer{Timeout: tunnelDialTimeout}).DialContext(ctx, "tcp", backendAddr)
	if err != nil {
		client.Close()
		return fmt.Errorf("dial origin %s: %w", backendAddr, err)
	}
	return relayTCP(ctx, client, server)
}

// relayTCP takes ownership of both connections. EOF in one direction need
// not end the stream in the other direction, e.g. a response after a FIN.
func relayTCP(ctx context.Context, client, server net.Conn) error {
	closeBoth := sync.OnceFunc(func() {
		client.Close()
		server.Close()
	})
	defer closeBoth()
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()

	type result struct {
		halfClosed bool
		err        error
	}
	done := make(chan result, 2)
	copyTo := func(dst, src net.Conn) {
		if _, err := io.Copy(dst, src); err != nil {
			done <- result{err: err}
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			err := cw.CloseWrite()
			if !errors.Is(err, errors.ErrUnsupported) {
				done <- result{halfClosed: err == nil, err: err}
				return
			}
		}
		// Without a half-close, only a full close can signal EOF.
		done <- result{}
	}

	go copyTo(server, client)
	go copyTo(client, server)
	first := <-done
	if !first.halfClosed {
		closeBoth()
	}
	second := <-done
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !first.halfClosed {
		// Ignore follow-on errors caused by closing the peer above.
		return first.err
	}
	return second.err
}
