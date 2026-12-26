package backend

import (
	"context"
	"net/http"
)

// HTTP3Handler uses the same request path as TLS over TCP. The connection
// context covers all streams and is cancelled when QUIC closes the session.
func (b *Backend) HTTP3Handler(ctx context.Context) http.Handler {
	if b.metrics != nil {
		b.metrics.activeHTTP.Add(1)
		context.AfterFunc(ctx, func() { b.metrics.activeHTTP.Add(-1) })
	}
	return b.limitStalls(http.HandlerFunc(b.serveHTTP), new(connActivity))
}
