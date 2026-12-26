package backend

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// The server hands a response to the kernel long before a slow client has
// received it. Shutdown must not take away the rest, even if the client sends
// nothing until the backend has finished. When the client reads on, it also sends
// WINDOW_UPDATE, which a closed socket would answer with a reset.
func TestShutdownLosesNoResponse(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789abcdef"), 1<<14) // 256 KiB
	for name, directIdle := range map[string]int{"standard": 0, "direct": 8} {
		t.Run(name, func(t *testing.T) {
			t.Parallel() // to wait at the same time
			requested, release := make(chan struct{}), make(chan struct{})
			p := startBubbleProxy(t, directIdle, func(w http.ResponseWriter, r *http.Request) {
				close(requested)
				<-release
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				_, _ = w.Write(body)
			})
			client, server := tcpPair(t)
			require.NoError(t, server.(*net.TCPConn).SetWriteBuffer(2*len(body)))
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				p.HandleConnectionContext(p.ctx, server)
			}()
			conn := tls.Client(client, &tls.Config{RootCAs: p.roots, ServerName: "one.test", NextProtos: []string{"h2"}})
			require.NoError(t, conn.SetDeadline(time.Now().Add(30*time.Second)))
			require.NoError(t, conn.Handshake())
			c := newRawH2ClientOn(t, conn, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})
			require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<30))
			id := c.get("/")
			<-requested

			done := make(chan error, 1)
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				done <- p.b.Shutdown(ctx)
			}()
			_, ok := c.waitGoAway()
			require.True(t, ok)
			close(release)
			require.NoError(t, <-done)
			require.Greater(t, unsentBytes(server), len(body)/4, "nothing left to receive, or the socket is closed")
			require.True(t, bytes.Equal(body, c.wait(id).body))
			_ = conn.Close()
			<-ended
		})
	}
}
