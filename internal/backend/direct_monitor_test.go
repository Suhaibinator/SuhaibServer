package backend

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// Looking at thousands of idle connections 20 times a second takes CPU time for
// nothing.
func TestDirectMonitorRestsWhileQuiet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		left := make(chan time.Time, 1)
		p := startBubbleProxy(t, 8, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/wait" {
				<-r.Context().Done()
				left <- time.Now()
			}
			_, _ = io.WriteString(w, "ok")
		})

		idle := p.dial(t, "http/1.1")
		fmt.Fprintf(idle, rawGet, "/")
		resp, err := http.ReadResponse(bufio.NewReader(idle), nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		h := directH1Conns(p.b)[0]
		// nextScan sleeps until the monitor takes a buffer from the idle connection.
		nextScan := func() {
			h.scratch.Store(directH1ScratchPool.Get().(*directH1Scratch))
			for h.scratch.Load() != nil {
				time.Sleep(time.Millisecond)
				synctest.Wait()
			}
		}
		interval := func() time.Duration {
			nextScan()
			start := time.Now()
			nextScan()
			return time.Since(start)
		}
		rests := func(why string) {
			t.Helper()
			time.Sleep(3 * time.Second)
			require.Equal(t, directH1MonitorQuiet, interval(), why)
		}
		rests("with an idle HTTP/1.1 connection")

		idleH2 := newRawH2ClientOn(t, p.dial(t, "h2"))
		require.Equal(t, http.StatusOK, idleH2.wait(idleH2.get("/")).status)
		rests("with an idle HTTP/2 connection")

		busyH2 := newRawH2ClientOn(t, p.dial(t, "h2"))
		require.Equal(t, http.StatusOK, busyH2.wait(busyH2.get("/")).status)
		busyH2.get("/wait")
		rests("with an HTTP/2 request that waits for the origin")

		require.NoError(t, busyH2.conn.Close())
		<-left
		// A client that leaves is noticed as soon as ever, no matter how
		// long ago the last scan was.
		for _, since := range []time.Duration{0, 300 * time.Millisecond, 999 * time.Millisecond} {
			nextScan()
			time.Sleep(since)
			client := p.dial(t, "http/1.1")
			fmt.Fprintf(client, rawGet, "/wait")
			time.Sleep(time.Millisecond)
			require.NoError(t, client.Close())
			start := time.Now()
			require.Less(t, (<-left).Sub(start), 4*directH1MonitorInterval, "%v after a scan", since)
			rests("after a request")
		}

		waiting := p.dial(t, "http/1.1")
		fmt.Fprintf(waiting, rawGet, "/wait")
		rests("with an HTTP/1.1 request that waits for the origin")
		start := time.Now()
		require.NoError(t, waiting.Close())
		require.Zero(t, (<-left).Sub(start), "a waiting request has been watched since it began")
	})
}
