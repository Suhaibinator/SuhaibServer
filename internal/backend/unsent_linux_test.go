package backend

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// The server may have handed all of a response to the kernel long before the
// client has received it. Shutdown must not end the connection until then, even
// if the client sends nothing.
func TestDirectH2ShutdownWaitsForUnsentData(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789abcdef"), 1<<14) // 256 KiB
	release := make(chan struct{})
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/held" {
			<-release
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	})
	for path, held := range map[string]bool{"/written": false, "/held": true} {
		t.Run(path[1:], func(t *testing.T) {
			t.Parallel() // to wait for both at once
			b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{wrapConn: func(c net.Conn) net.Conn {
				require.NoError(t, c.(*net.TCPConn).SetWriteBuffer(2*len(body)))
				return c
			}})
			c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})
			require.NoError(t, c.conn.NetConn().(*net.TCPConn).SetReadBuffer(32<<10))
			require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<30))
			id := c.get(path)
			sc := onlyH2Conn(t, b)
			state := func(f func() bool) func() bool {
				return func() bool {
					sc.mu.Lock()
					defer sc.mu.Unlock()
					return f()
				}
			}
			written := state(func() bool {
				return sc.fastStreams.Load() == 1 && sc.handlers == 0 && !sc.flushing && len(sc.wbuf) == 0
			})
			if held {
				eventually(t, "the request", state(func() bool { return sc.handlers == 1 }))
			} else {
				eventually(t, "the response to be written", written)
			}

			done := make(chan error, 1)
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				done <- b.Shutdown(ctx)
			}()
			if held {
				eventually(t, "the shutdown to start", state(func() bool { return sc.goAwaySent }))
				close(release)
				eventually(t, "the response to be written", written)
			}
			require.NotZero(t, unsentBytes(sc.tlsConn.NetConn()))
			// The client is slow, but still there. When it reads on, it also sends
			// WINDOW_UPDATE. A closed socket would answer that with a reset.
			time.Sleep(2 * h2LingerTimeout)
			require.True(t, bytes.Equal(body, c.wait(id).body))
			start := time.Now()
			require.NoError(t, <-done)
			require.Less(t, time.Since(start), 5*time.Second)
		})
	}
}
