package backend

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/internal/proxy_router"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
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

// The server gets a frame as a whole. That must not take too long.
func TestSlowFrameIsNotStalledH2(t *testing.T) {
	eachPath(t, func(t *testing.T, directIdle int) {
		p := startBubbleProxy(t, directIdle, countUploads(nil))
		c := newRawH2ClientOn(t, p.dial(t, "h2"))
		c.wait(c.get("/"))
		size := cmp.Or(int(c.settings[http2.SettingMaxFrameSize]), 16<<10) // as large as allowed
		id := c.send(h2Req("POST", "/", [2]string{"content-length", fmt.Sprint(size)}), false)
		var frame bytes.Buffer
		require.NoError(t, http2.NewFramer(&frame, nil).WriteData(id, true, make([]byte, size)))
		for frame.Len() > 0 {
			_, err := c.conn.Write(frame.Next(1 << 10))
			require.NoError(t, err)
			time.Sleep(testStallTimeout / 70) // The limit is enough for 70 KB.
		}
		require.Equal(t, fmt.Sprint(size), string(c.wait(id).body))
		require.Equal(t, http.StatusOK, c.resp(id).status)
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

		// A stream of unknown length can pause, but this spares no other.
		stream := post("/")
		data(stream, "a", false)
		stalled := post("/", [2]string{"content-length", "10"})
		data(stalled, "abc", false)
		start := time.Now()
		resp := wait(stalled)
		require.Equal(t, http.StatusRequestTimeout, resp.status)
		within(t, testStallTimeout, time.Second, start)
		require.LessOrEqual(t, (<-broken).Sub(start), testStallTimeout+time.Second)

		// A client may send one upload after the other and pause in between.
		for _, length := range [][][2]string{{{"content-length", "20"}}, nil} {
			waiting := post("/", [2]string{"content-length", "3"})
			busy := post("/", length...)
			acks := len(c.pingAcks)
			for i := range 20 {
				time.Sleep(testStallTimeout / 11)
				data(busy, "x", i == 19)
				require.NoError(t, c.fr.WritePing(false, [8]byte{byte(i)}))
				for len(c.pingAcks) <= acks+i { // The client also has to read.
					require.True(t, c.readFrame())
				}
			}
			require.Equal(t, "20", string(wait(busy).body))
			time.Sleep(testStallTimeout * 3 / 4)
			data(waiting, "abc", true)
			require.Equal(t, "3", string(wait(waiting).body))
		}

		// Then nothing moves any more.
		waiting := post("/", [2]string{"content-length", "3"})
		start = time.Now()
		require.Equal(t, http.StatusRequestTimeout, wait(waiting).status)
		within(t, testStallTimeout, time.Second, start)
		<-broken

		data(stream, "bc", true) // The connection has been of use all the time.
		require.Equal(t, "3", string(wait(stream).body))
	})
}

// All uploads of a connection share its credit. If an origin does not read one of
// them, the client cannot send the others either.
func TestUploadWaitsForCredit(t *testing.T) {
	const size = 8 << 20
	for name, length := range map[string]int64{"known": size, "unknown": -1} {
		t.Run(name, func(t *testing.T) {
			eachPath(t, func(t *testing.T, directIdle int) {
				p := startBubbleProxy(t, directIdle, countUploads(nil))
				cc, err := (&http2.Transport{}).NewClientConn(p.dial(t, "h2"))
				require.NoError(t, err)
				post := func(path string, size, length int64) string {
					req, err := http.NewRequest(http.MethodPost, "https://one.test"+path, io.LimitReader(zeros{}, size))
					require.NoError(t, err)
					req.ContentLength = length
					resp, err := cc.RoundTrip(req)
					if err != nil {
						return err.Error()
					}
					defer resp.Body.Close()
					body, _ := io.ReadAll(resp.Body)
					return resp.Status + " " + string(body)
				}
				busy := make(chan string, 1)
				go func() { busy <- post("/busy", size, length) }()
				time.Sleep(time.Second)
				start := time.Now()
				require.Equal(t, "200 OK 100000", post("/", 100_000, 100_000))
				require.Greater(t, time.Since(start), testStallTimeout) // It did have to wait.
				require.Equal(t, fmt.Sprint("200 OK ", size), <-busy)
			})
		})
	}
}

// The time for one upload starts anew whenever something happens to another.
func TestUploadsShareLimit(t *testing.T) {
	b := &Backend{ClientStallTimeout: testStallTimeout}
	for name, other := range map[string]func(body io.Reader, client *io.PipeWriter){
		// The origin starts to read it, and only then the client can send more.
		"read late": func(body io.Reader, _ *io.PipeWriter) {
			time.Sleep(3 * testStallTimeout)
			go func() { _, _ = body.Read(make([]byte, 1)) }()
		},
		// Its last data comes together with its end.
		"ends": func(body io.Reader, client *io.PipeWriter) {
			go func() { _, _ = body.Read(make([]byte, 1)) }()
			time.Sleep(testStallTimeout * 9 / 10)
			_, _ = client.Write([]byte("x"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				activity := new(connActivity)
				open := func(wrap func(io.Reader) io.Reader, length int64) (io.Reader, *io.PipeWriter) {
					pr, pw := io.Pipe()
					r := httptest.NewRequestWithContext(context.WithValue(t.Context(), connActivityKey{}, activity), http.MethodPost, "https://one.test/", nil)
					r.Body, r.ContentLength, r.ProtoMajor = struct {
						io.Reader
						io.Closer
					}{wrap(pr), pr}, length, 2
					_, leave := b.limitUpload(httptest.NewRecorder(), r)
					t.Cleanup(func() { pw.Close(); leave() })
					return r.Body, pw
				}
				body, client := open(func(r io.Reader) io.Reader { return eofReader{r} }, -1)
				waiting, waitingClient := open(func(r io.Reader) io.Reader { return r }, 3)
				result := make(chan error, 1)
				go func() {
					_, err := io.ReadFull(waiting, make([]byte, 3))
					result <- err
				}()
				other(body, client)
				time.Sleep(testStallTimeout * 9 / 10)
				_, err := waitingClient.Write([]byte("abc"))
				require.NoError(t, err)
				require.NoError(t, <-result)
			})
		})
	}
}

// eofReader returns data and the end at once.
type eofReader struct{ io.Reader }

func (r eofReader) Read(p []byte) (int, error) {
	n, _ := r.Reader.Read(p)
	return n, io.EOF
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// The HTTP/1.1 server reads the rest of a body by itself before it answers.
func TestUploadThatNothingReads(t *testing.T) {
	for name, test := range map[string]struct {
		host, header string
		hook         func(context.Context, hooks.RequestCtx) error
		status       int
		atOnce       bool
	}{
		"origin down":    {status: 502},
		"expect":         {status: 502, header: "Expect: 100-continue\r\n", atOnce: true},
		"other host":     {status: 421, host: "two.test"},
		"refused":        {status: 403, hook: func(context.Context, hooks.RequestCtx) error { return errors.New("no") }},
		"read by a hook": {status: 403, hook: func(_ context.Context, c hooks.RequestCtx) error { _, err := io.ReadAll(c.Req.Body); return err }},
	} {
		t.Run(name, func(t *testing.T) {
			eachPath(t, func(t *testing.T, directIdle int) {
				p := startBubbleProxy(t, directIdle, nil)
				p.b.SetOriginTransport(&http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
					return nil, errors.New("down")
				}})
				if test.hook != nil {
					p.b.hookPlan.Request = []hooks.ResolvedHook{{Registration: hooks.Registration{
						Name: "test", Kind: hooks.OnRequestReceived, Handler: hooks.RequestHook(test.hook),
					}}}
				}
				c := p.dial(t, "http/1.1")
				br := bufio.NewReader(c)
				start := time.Now()
				fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: %s\r\n%sContent-Length: 10\r\n\r\n", cmp.Or(test.host, "one.test"), test.header)
				if !test.atOnce {
					_, _ = io.WriteString(c, "abc")
				}
				resp, err := http.ReadResponse(br, nil)
				require.NoError(t, err)
				require.Equal(t, test.status, resp.StatusCode)
				require.True(t, resp.Close)
				if test.atOnce {
					within(t, 0, time.Second, start)
				} else {
					within(t, testStallTimeout, time.Second, start)
				}
				_, err = io.ReadAll(br)
				require.NoError(t, err)
				time.Sleep(time.Second)
			})
		})
	}
}

// As before, but the origin has answered without the upload and has closed its connection.
func TestStalledUploadAfterEarlyAnswer(t *testing.T) {
	const limit = 300 * time.Millisecond
	origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 5000\r\n\r\n"+strings.Repeat("x", 5000))
		_ = c.Close()
	})
	for path, b := range uploadPaths(t, origin) {
		b.ClientStallTimeout = limit
		closed := make(chan struct{}, 1)
		b.SetOriginTransport(&http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dialLoopback(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return closeNotifier{c, closed}, nil
		}})
		tcp, _, roots := serveLocalBackend(t, b)
		// The client can notice nothing before it has sent everything. So it may send more.
		for _, more := range []int{0, 1, 3} {
			t.Run(fmt.Sprint(path, "/", more), func(t *testing.T) {
				c := dialDirectH1TLS(t, tcp, roots, "http/1.1")
				start := time.Now()
				fmt.Fprint(c, "POST / HTTP/1.1\r\nHost: one.test\r\nContent-Length: 100000\r\n\r\nabc")
				for range more {
					time.Sleep(limit / 10)
					_, _ = c.Write(make([]byte, 9000))
				}
				resp, err := http.ReadResponse(bufio.NewReader(c), nil)
				require.NoError(t, err)
				require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
				require.True(t, resp.Close)
				_, _ = io.Copy(io.Discard, resp.Body) // It can break off.
				<-closed
				within(t, limit, 5*time.Second, start)
			})
		}
	}
}

type closeNotifier struct {
	net.Conn
	closed chan<- struct{}
}

func (c closeNotifier) Close() error {
	select {
	case c.closed <- struct{}{}:
	default:
	}
	return c.Conn.Close()
}

// serveUploads runs a handler behind limitUpload and an HTTP/1.1 server, with fake
// time. It returns the client's end of a connection.
func serveUploads(t *testing.T, handler http.HandlerFunc) net.Conn {
	b := &Backend{ClientStallTimeout: testStallTimeout}
	ln := newConnectionListener(&net.TCPAddr{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w, leave := b.limitUpload(w, r)
		defer leave()
		handler(w, r)
	})}
	go func() { _ = srv.Serve(ln) }()
	c, server := pipePair()
	ln.incoming <- server
	t.Cleanup(func() { _, _ = c.Close(), srv.Close() })
	return c
}

// In each of these calls, the server can wait for the rest of the body.
func TestServerWaitsForUpload(t *testing.T) {
	for name, call := range map[string]func(http.ResponseWriter, *http.Request){
		"Write": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 8<<10)) },
		"Flush": func(w http.ResponseWriter, _ *http.Request) { _ = http.NewResponseController(w).Flush() },
		"Close": func(_ http.ResponseWriter, r *http.Request) {
			_, _ = r.Body.Read(make([]byte, 1))
			_ = r.Body.Close()
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				took := make(chan time.Duration, 1)
				c := serveUploads(t, func(w http.ResponseWriter, r *http.Request) {
					start := time.Now()
					call(w, r)
					took <- time.Since(start)
				})
				fmt.Fprint(c, "POST / HTTP/1.1\r\nHost: one.test\r\nContent-Length: 6\r\n\r\nabc")
				resp, err := http.ReadResponse(bufio.NewReader(c), nil)
				require.NoError(t, err)
				require.True(t, resp.Close)
				_, _ = io.Copy(io.Discard, resp.Body)
				require.Equal(t, testStallTimeout, <-took)
				time.Sleep(time.Second)
			})
		})
	}
}

// Such a call leaves no limit behind.
func TestLongAnswerAfterUpload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := serveUploads(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/close" {
				_, _ = r.Body.Read(make([]byte, 1))
				_ = r.Body.Close()
			}
			for _, part := range []string{"first ", "second ", "last"} {
				_, _ = io.WriteString(w, part)
				_ = http.NewResponseController(w).Flush()
				time.Sleep(2 * testStallTimeout)
			}
			if r.URL.Path == "/large" { // The server does not wait for so much.
				if n, err := io.Copy(io.Discard, r.Body); err != nil || n != 1<<20 {
					t.Error(n, err)
				}
			}
			if r.Context().Err() != nil {
				t.Error("the request has ended")
			}
		})
		br := bufio.NewReader(c)
		for _, path := range []string{"/", "/close", "/", "/large"} {
			size := 6
			if path == "/large" {
				size = 1 << 20
			}
			fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: one.test\r\nContent-Length: %d\r\n\r\nabc", path, size)
			time.Sleep(testStallTimeout / 2)
			_, _ = c.Write(make([]byte, size-3))
			resp, err := http.ReadResponse(br, nil)
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, "first second last", string(body))
			time.Sleep(3 * testStallTimeout) // Nothing is left for the next request either.
		}
	})
}

// A client can pause a download for longer than ClientStallTimeout: see stallLimit.
// This must not count for an upload that the server has read by itself, neither
// during the response nor at its end.
func TestPausedDownloadAfterUpload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := serveUploads(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Context().Err() != nil {
				t.Error("the previous request has ended the connection")
			}
			_, _ = w.Write(make([]byte, 64<<10))
			_, _ = io.WriteString(w, "more")
			_ = http.NewResponseController(w).Flush()
			if r.Context().Err() != nil {
				t.Error("the request has ended")
			}
			_, _ = io.WriteString(w, "last") // goes out after the handler
		})
		br := bufio.NewReader(c)
		for range 3 {
			fmt.Fprint(c, "POST / HTTP/1.1\r\nHost: one.test\r\nContent-Length: 3\r\n\r\nabc")
			resp, err := http.ReadResponse(br, nil)
			require.NoError(t, err)
			for _, n := range []int64{64 << 10, 4} {
				time.Sleep(3 * testStallTimeout)
				_, err = io.CopyN(io.Discard, resp.Body, n)
				require.NoError(t, err)
			}
			time.Sleep(3 * testStallTimeout)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, "last", string(body))
		}
	})
}

// An origin can answer early and still take the upload. Real connections, because
// net/http waits for a mutex.
func TestSlowUploadAfterEarlyAnswer(t *testing.T) {
	const (
		limit = time.Second
		size  = 32 << 20
		parts = 6
		// The server does not read the last part by itself.
		length = parts*20_000 + 300<<10
	)
	origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		c := http.NewResponseController(w)
		_ = c.EnableFullDuplex()
		_ = c.Flush()
		done := make(chan struct{})
		go func() {
			defer close(done)
			if n, err := io.Copy(io.Discard, r.Body); err != nil || n != length {
				t.Error("the origin got", n, err)
			}
		}()
		if r.URL.Path == "/large" {
			_, _ = w.Write(make([]byte, size))
		}
		<-done
	})
	for path, b := range uploadPaths(t, origin) {
		b.ClientStallTimeout, b.ClientIdleTimeout = limit, time.Minute
		p := NewProxy(proxy_router.SniSniffer{MaxReadSize: 16 << 10, Timeout: 5 * time.Second}, map[string]*Backend{"one.test": b}, nil)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go p.HandleConnectionContext(t.Context(), c)
			}
		}()
		_, _, roots := serveLocalBackend(t, b)
		upload := func(c net.Conn, target string, download int64) error {
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: one.test\r\nContent-Length: %d\r\n\r\n", target, length)
			go func() {
				for range parts {
					_, _ = c.Write(make([]byte, 20_000))
					time.Sleep(limit * 6 / 10)
				}
				_, _ = c.Write(make([]byte, 300<<10))
			}()
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				return err
			}
			if download > 0 { // Pause it.
				if _, err := io.CopyN(io.Discard, resp.Body, download/2); err != nil {
					return err
				}
				time.Sleep(3 * limit)
				download -= download / 2
			}
			if n, err := io.Copy(io.Discard, resp.Body); err != nil || n != download {
				return fmt.Errorf("got %d of %d bytes: %w", n, download, err)
			}
			return nil
		}
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			results := make(chan error)
			start := func(target string, download int64) {
				c := dialDirectH1TLS(t, ln.Addr().String(), roots, "http/1.1")
				go func() { results <- upload(c, target, download) }()
			}
			// The header has to wait for the Read in progress, and often for the next
			// one as well. Whether it does is a matter of luck, so there are several.
			const several = 5
			for range several {
				start("/", 0)
			}
			start("/large", size)
			for range several + 1 {
				if err := <-results; err != nil {
					t.Error(err)
				}
			}
		})
	}
}

// Most uploads are complete before the response. They need no deadlines and no
// separate packet for the header.
func TestCompleteUploadHasNoDeadlines(t *testing.T) {
	b := &Backend{ClientStallTimeout: testStallTimeout}
	r := httptest.NewRequest(http.MethodPost, "https://one.test/", strings.NewReader("abc"))
	r.Body = io.NopCloser(iotest.DataErrReader(r.Body)) // as net/http
	recorder := deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	w, leave := b.limitUpload(&recorder, r)
	_, err := io.ReadAll(r.Body)
	require.NoError(t, err)
	_, _ = w.Write(make([]byte, 64<<10))
	require.NoError(t, r.Body.Close())
	leave()
	require.False(t, recorder.Flushed)
	require.Empty(t, recorder.deadlines)
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
	onFlush   func()
}

func (r *deadlineRecorder) SetReadDeadline(t time.Time) error {
	r.deadlines = append(r.deadlines, t)
	return nil
}

func (r *deadlineRecorder) FlushError() error {
	r.Flush()
	r.onFlush()
	return nil
}

func (r *deadlineRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) { return nil, nil, nil }

// A Read can outlive the handler. The connection then belongs to its server again.
func TestReadAfterHandler(t *testing.T) {
	b := &Backend{ClientStallTimeout: testStallTimeout}
	for _, version := range []int{1, 2} {
		t.Run(fmt.Sprint("h", version), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				activity := new(connActivity)
				pr, pw := io.Pipe()
				r := httptest.NewRequestWithContext(context.WithValue(t.Context(), connActivityKey{}, activity), http.MethodPost, "https://one.test/", pr)
				r.ProtoMajor, r.ContentLength = version, 3
				recorder := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
				_, leave := b.limitUpload(recorder, r)
				read := make(chan error)
				go func() {
					_, err := io.ReadFull(r.Body, make([]byte, 1))
					read <- err
				}()
				_, err := pw.Write(nil) // returns once the Read has begun
				require.NoError(t, err)
				leave()
				deadlines := len(recorder.deadlines)
				time.Sleep(2 * testStallTimeout)
				_, _ = pw.Write([]byte("a"))
				require.NoError(t, <-read)
				require.Zero(t, activity.unread.Load(), "the other uploads of the connection would have no limit")
				require.Len(t, recorder.deadlines, deadlines)
			})
		})
	}
}

// No other test would notice if these deadlines were wrong.
func TestUploadDeadlines(t *testing.T) {
	b := &Backend{ClientStallTimeout: testStallTimeout}
	for name, onFlush := range map[string]func(body io.Closer, current func() bool){
		"closed": func(io.Closer, func() bool) {},
		// The transport closes the body while the server still reads it.
		"closed during the header": func(body io.Closer, current func() bool) {
			_ = body.Close()
			if !current() {
				t.Error("the deadline of the header is gone")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "https://one.test/", strings.NewReader("abc"))
			recorder := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			current := func() bool {
				return len(recorder.deadlines) > 0 && !recorder.deadlines[len(recorder.deadlines)-1].IsZero()
			}
			w, leave := b.limitUpload(recorder, r)
			recorder.onFlush = func() { onFlush(r.Body, current) }
			_, err := r.Body.Read(make([]byte, 1))
			require.NoError(t, err)
			require.NoError(t, http.NewResponseController(w).Flush())
			require.False(t, current())
			require.NoError(t, r.Body.Close())
			require.False(t, current())
			n := len(recorder.deadlines)
			leave()
			require.Len(t, recorder.deadlines, n, "the body is closed")
		})
	}

	t.Run("hijacked", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "https://one.test/", strings.NewReader("abc"))
		recorder := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		w, leave := b.limitUpload(recorder, r)
		_, _, err := http.NewResponseController(w).Hijack()
		require.NoError(t, err)
		require.NoError(t, r.Body.Close())
		leave()
		require.Empty(t, recorder.deadlines)
	})
}

func TestUpgradeWithUpload(t *testing.T) {
	eachPath(t, func(t *testing.T, directIdle int) {
		p := startBubbleProxy(t, directIdle, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n")
			_, _ = io.Copy(conn, rw)
		})
		c := p.dial(t, "http/1.1")
		br := bufio.NewReader(c)
		fmt.Fprint(c, "POST / HTTP/1.1\r\nHost: one.test\r\nContent-Length: 3\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\nabc")
		resp, err := http.ReadResponse(br, nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
		time.Sleep(3 * testStallTimeout)
		_, _ = io.WriteString(c, "echo")
		echo := make([]byte, 4)
		_, err = io.ReadFull(br, echo)
		require.NoError(t, err)
		require.Equal(t, "echo", string(echo))
		_ = c.Close()
		time.Sleep(time.Second)
	})
}

// The client has sent everything, but not the end of the stream. Go's transport
// holds back the last data for an HTTP/2 origin until then.
func TestUploadWithoutEndOfStream(t *testing.T) {
	const limit = 300 * time.Millisecond
	for _, h2 := range []bool{false, true} {
		origin := httptest.NewUnstartedServer(countUploads(make(chan time.Time, 10)))
		origin.EnableHTTP2 = h2
		origin.StartTLS()
		t.Cleanup(origin.Close)
		at := originAt(t, origin.Listener.Addr().String())
		at.OriginScheme = "https"
		for path, cfg := range map[string]config.BackendConfig{
			"standard": {OriginScheme: "https", OriginServer: at.OriginServer, OriginPort: at.OriginPort},
			"pool":     {Origins: []config.OriginConfig{at}},
		} {
			b := localHTTPBackend(t, cfg)
			b.SetOriginTransport(origin.Client().Transport)
			b.ClientStallTimeout = limit
			tcp, udp, roots := serveLocalBackend(t, b)
			name := fmt.Sprintf("%s/origin with h2=%v/", path, h2)
			t.Run(name+"h2", func(t *testing.T) {
				c := newRawH2Client(t, tcp, roots)
				_ = c.conn.SetDeadline(time.Now().Add(20 * limit))
				id := c.send(h2Req("POST", "/", [2]string{"content-length", "3"}), false)
				require.NoError(t, c.fr.WriteData(id, false, []byte("abc")))
				require.Equal(t, "3", string(c.wait(id).body))
				require.Equal(t, http.StatusOK, c.resp(id).status)
			})
			t.Run(name+"h3", func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 20*limit)
				defer cancel()
				upload := newStuckUpload()
				defer upload.Close()
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://one.test/", upload)
				require.NoError(t, err)
				req.ContentLength = 3
				resp, err := clientsOf(t, "", udp, roots)["h3"].RoundTrip(req)
				require.NoError(t, err)
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.Equal(t, "3", string(body))
			})
		}
	}
}

// Request hooks wait for the end as well.
func TestHookReadsUploadWithoutEndOfStream(t *testing.T) {
	eachPath(t, func(t *testing.T, directIdle int) {
		p := startBubbleProxy(t, directIdle, countUploads(nil))
		p.b.hookPlan.Request = []hooks.ResolvedHook{{Registration: hooks.Registration{
			Name: "test", Kind: hooks.OnRequestReceived, Handler: hooks.RequestHook(func(_ context.Context, c hooks.RequestCtx) error {
				body, err := io.ReadAll(c.Req.Body)
				c.Req.Body = io.NopCloser(bytes.NewReader(body))
				return err
			}),
		}}}
		c := newRawH2ClientOn(t, p.dial(t, "h2"))
		start := time.Now()
		id := c.send(h2Req("POST", "/busy", [2]string{"content-length", "3"}), false)
		require.NoError(t, c.fr.WriteData(id, false, []byte("abc")))
		require.Equal(t, "3", string(c.wait(id).body))
		require.Equal(t, http.StatusOK, c.resp(id).status)
		require.Equal(t, 3*testStallTimeout, time.Since(start))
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

// As over HTTP/2, an upload can wait until the client has sent another one.
func TestUploadsTakeTurnsH3(t *testing.T) {
	const limit = time.Second
	for path, b := range uploadPaths(t, localOrigin(t, countUploads(make(chan time.Time, 2)))) {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			b.ClientStallTimeout = limit
			_, udp, roots := serveLocalBackend(t, b)
			client := clientsOf(t, "", udp, roots)["h3"]
			post := func(length int64) (*io.PipeWriter, <-chan string) {
				pr, pw := io.Pipe()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://one.test/", pr)
				require.NoError(t, err)
				req.ContentLength = length
				result := make(chan string, 1)
				go func() {
					resp, err := client.RoundTrip(req)
					if err != nil {
						result <- err.Error()
						return
					}
					defer resp.Body.Close()
					body, _ := io.ReadAll(resp.Body)
					result <- resp.Status + " " + string(body)
				}()
				return pw, result
			}
			waiting, waited := post(3)
			_, err := io.WriteString(waiting, "a")
			require.NoError(t, err)
			busy, sent := post(40)
			for range 40 { // twice the limit
				time.Sleep(limit / 20)
				_, err := io.WriteString(busy, "x")
				require.NoError(t, err)
			}
			busy.Close()
			require.Equal(t, "200 OK 40", <-sent)
			_, err = io.WriteString(waiting, "bc")
			require.NoError(t, err)
			waiting.Close()
			require.Equal(t, "200 OK 3", <-waited)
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
		credit := func() int64 {
			conns := h2Conns(p.b)
			require.Len(t, conns, 1)
			conns[0].mu.Lock()
			defer conns[0].mu.Unlock()
			return conns[0].connRecvAvail
		}
		require.Equal(t, http.StatusOK, c.wait(c.get("/")).status)
		before := credit()
		fields := [][2]string{{":method", "POST"}, {":scheme", "https"}, {":authority", "one.test"}, {":path", "/"}, {"content-length", "100000"}}
		id := c.send(fields, false)
		for !c.resp(id).done && !c.resp(id).rst {
			require.True(t, c.readFrame())
		}
		require.Equal(t, http.StatusRequestTimeout, c.resp(id).status)
		<-broken
		for range 6 { // These were on their way.
			require.NoError(t, c.fr.WriteData(id, false, make([]byte, 16<<10)))
		}
		id = c.get("/")
		for !c.resp(id).done {
			require.True(t, c.readFrame())
		}
		require.Equal(t, http.StatusOK, c.resp(id).status)
		require.GreaterOrEqual(t, credit(), before-h2WindowUpdateBatch)
	})
}
