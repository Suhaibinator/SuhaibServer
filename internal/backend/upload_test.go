package backend

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// countUploads answers with the size of the request body. It reports when the
// connection of an upload that breaks off is free again.
func countUploads(broken chan<- time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/early" { // Answer before the upload.
			_ = http.NewResponseController(w).EnableFullDuplex()
			_ = http.NewResponseController(w).Flush()
		}
		if r.URL.Path == "/busy" {
			time.Sleep(2 * testStallTimeout)
		}
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			broken <- time.Now()
			return
		}
		_, _ = fmt.Fprint(w, n)
	}
}

func TestStalledUploadH1(t *testing.T) {
	eachPath(t, func(t *testing.T, directIdle int) {
		broken := make(chan time.Time, 1)
		p := startBubbleProxy(t, directIdle, countUploads(broken))

		c := p.dial(t, "http/1.1")
		br := bufio.NewReader(c)
		fmt.Fprint(c, "POST / HTTP/1.1\r\nHost: one.test\r\nContent-Length: 10\r\n\r\nabc")
		start := time.Now()
		resp, err := http.ReadResponse(br, nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusRequestTimeout, resp.StatusCode)
		require.True(t, resp.Close)
		within(t, testStallTimeout, time.Second, start)
		require.LessOrEqual(t, (<-broken).Sub(start), testStallTimeout+time.Second)
		_, err = io.Copy(io.Discard, br)
		require.NoError(t, err) // The connection is closed.
		time.Sleep(time.Second) // net/http waits a little before it closes a connection.
	})
}

// Only the time without any data counts, and only if there should be some.
func TestSlowUploadIsNotStalledH1(t *testing.T) {
	eachPath(t, func(t *testing.T, directIdle int) {
		p := startBubbleProxy(t, directIdle, countUploads(nil))
		c := p.dial(t, "http/1.1")
		br := bufio.NewReader(c)
		expect := func(want string) {
			t.Helper()
			resp, err := http.ReadResponse(br, nil)
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, want, string(body))
		}
		// All of these use the same connection, so nothing is left of a limit.
		fmt.Fprint(c, "POST / HTTP/1.1\r\nHost: one.test\r\nContent-Length: 4\r\n\r\n")
		for range 4 {
			time.Sleep(testStallTimeout - time.Second)
			_, _ = io.WriteString(c, "x")
		}
		expect("4")
		fmt.Fprint(c, "POST /busy HTTP/1.1\r\nHost: one.test\r\nContent-Length: 4\r\n\r\nabcd")
		expect("4")
		fmt.Fprint(c, "POST / HTTP/1.1\r\nHost: one.test\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n")
		time.Sleep(3 * testStallTimeout)
		_, _ = io.WriteString(c, "2\r\nbc\r\n0\r\n\r\n")
		expect("3")
	})
}

func TestStalledUploadH2(t *testing.T) {
	eachPath(t, func(t *testing.T, directIdle int) {
		broken := make(chan time.Time, 1)
		p := startBubbleProxy(t, directIdle, countUploads(broken))
		c := newRawH2ClientOn(t, p.dial(t, "h2"))
		post := func(path string, extra ...[2]string) uint32 {
			fields := [][2]string{{":method", "POST"}, {":scheme", "https"}, {":authority", "one.test"}, {":path", path}}
			return c.send(append(fields, extra...), false)
		}
		data := func(id uint32, data string, end bool) {
			t.Helper()
			require.NoError(t, c.fr.WriteData(id, end, []byte(data)))
		}
		wait := func(id uint32) *rawH2Resp {
			t.Helper()
			for !c.resp(id).done && !c.resp(id).rst {
				require.True(t, c.readFrame())
			}
			return c.resp(id)
		}

		// A stream of unknown length can pause, but does not count for the others.
		stream := post("/")
		data(stream, "a", false)
		stalled := post("/", [2]string{"content-length", "10"})
		data(stalled, "abc", false)
		start := time.Now()
		resp := wait(stalled)
		require.Equal(t, http.StatusRequestTimeout, resp.status)
		within(t, testStallTimeout, time.Second, start)
		require.LessOrEqual(t, (<-broken).Sub(start), testStallTimeout+time.Second)

		// A client may send one upload after the other.
		waiting := post("/", [2]string{"content-length", "3"})
		busy := post("/", [2]string{"content-length", "20"})
		for i := range 20 {
			time.Sleep(testStallTimeout / 11)
			data(busy, "x", i == 19)
			require.NoError(t, c.fr.WritePing(false, [8]byte{byte(i)}))
			for len(c.pingAcks) <= i { // The client also has to read.
				require.True(t, c.readFrame())
			}
		}
		require.Equal(t, "20", string(wait(busy).body))
		data(waiting, "abc", true)
		require.Equal(t, "3", string(wait(waiting).body))

		// Then nothing moves any more.
		waiting = post("/", [2]string{"content-length", "3"})
		start = time.Now()
		require.Equal(t, http.StatusRequestTimeout, wait(waiting).status)
		within(t, testStallTimeout, time.Second, start)
		<-broken

		data(stream, "bc", true) // The connection has been of use all the time.
		require.Equal(t, "3", string(wait(stream).body))
	})
}

// stuckUpload sends a few bytes and then nothing until it is closed.
type stuckUpload struct {
	io.Reader
	*io.PipeReader
}

func (u stuckUpload) Read(p []byte) (int, error) { return u.Reader.Read(p) }

func newStuckUpload() stuckUpload {
	pr, _ := io.Pipe()
	return stuckUpload{io.MultiReader(strings.NewReader("abc"), pr), pr}
}

func TestStalledUploadH3(t *testing.T) {
	const limit = 300 * time.Millisecond
	broken := make(chan time.Time, 1)
	for path, b := range uploadPaths(t, localOrigin(t, countUploads(broken))) {
		t.Run(path, func(t *testing.T) {
			b.ClientStallTimeout = limit
			results := observeUploads(b)
			_, udp, roots := serveLocalBackend(t, b)
			client := clientsOf(t, "", udp, roots)["h3"]
			stuck := newStuckUpload()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://one.test/", stuck)
			require.NoError(t, err)
			req.ContentLength = 10
			start := time.Now()
			resp, err := client.RoundTrip(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, http.StatusRequestTimeout, resp.StatusCode)
			within(t, limit, 5*time.Second, start)
			<-broken
			result := <-results
			require.Equal(t, http.StatusRequestTimeout, result.Status)
			require.ErrorIs(t, result.Err, errUploadStalled)
			if b.origins != nil {
				pool := b.origins.fallback
				pool.mu.Lock()
				defer pool.mu.Unlock()
				require.True(t, pool.members[0].healthy, "the origin is set aside")
			}
		})
	}
}

// If the origin has answered before the upload stalls, the answer can only break off.
func TestStalledUploadAfterAnswer(t *testing.T) {
	const limit = 300 * time.Millisecond
	broken := make(chan time.Time, 1)
	for path, b := range uploadPaths(t, localOrigin(t, countUploads(broken))) {
		b.ClientStallTimeout = limit
		results := observeUploads(b)
		tcp, udp, roots := serveLocalBackend(t, b)
		for proto, client := range clientsOf(t, tcp, udp, roots) {
			t.Run(path+"/"+proto, func(t *testing.T) {
				stuck := newStuckUpload()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://one.test/early", stuck)
				require.NoError(t, err)
				req.ContentLength = 10
				start := time.Now()
				resp, err := client.RoundTrip(req)
				if err == nil {
					require.Equal(t, http.StatusOK, resp.StatusCode)
					_, err = io.ReadAll(resp.Body)
					resp.Body.Close()
				}
				require.Error(t, err)
				within(t, limit, 5*time.Second, start)
				<-broken
				require.Error(t, (<-results).Err)
			})
		}
	}
}

// A stalled client must not hold flow-control credit of the connection either.
func TestStalledUploadReturnsCredit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		broken := make(chan time.Time, 1)
		p := startBubbleProxy(t, 8, countUploads(broken))
		c := newRawH2ClientOn(t, p.dial(t, "h2"))
		fields := [][2]string{{":method", "POST"}, {":scheme", "https"}, {":authority", "one.test"}, {":path", "/"}, {"content-length", "100000"}}
		id := c.send(fields, false)
		for !c.resp(id).done && !c.resp(id).rst {
			require.True(t, c.readFrame())
		}
		require.Equal(t, http.StatusRequestTimeout, c.resp(id).status)
		<-broken
		require.NoError(t, c.fr.WriteData(id, false, make([]byte, 16<<10))) // was on its way
		id = c.get("/")
		for !c.resp(id).done {
			require.True(t, c.readFrame())
		}
		require.Equal(t, http.StatusOK, c.resp(id).status)
		p.b.directMu.Lock()
		defer p.b.directMu.Unlock()
		require.Len(t, p.b.directH2Conns, 1)
		for conn := range p.b.directH2Conns {
			conn.mu.Lock()
			require.GreaterOrEqual(t, conn.connRecvAvail, int64(h2ConnRecvWindow-16<<10))
			conn.mu.Unlock()
		}
	})
}
