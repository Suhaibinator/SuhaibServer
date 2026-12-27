package backend

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
)

// Clients usually send GET without a Content-Length. quic-go then does not say
// whether there is a body, and the direct path takes no request that may have one.
func TestDirectPathServesEveryProtocol(t *testing.T) {
	if !supportsIdleCheck {
		t.Skip("direct connection reuse requires idle socket checks")
	}
	origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, r.ContentLength, r.TransferEncoding)
	})
	for proto := range map[string]bool{"h1": true, "h2": true, "h3": true} {
		t.Run(proto, func(t *testing.T) {
			b := uploadPaths(t, origin)["direct"]
			tcp, udp, roots := serveLocalBackend(t, b)
			_, body, err := get(t, clientsOf(t, tcp, udp, roots)[proto], http.MethodGet, "/", nil)
			require.NoError(t, err)
			require.Equal(t, "0 []", body)
			require.Eventually(t, func() bool {
				b.direct.mu.Lock()
				defer b.direct.mu.Unlock()
				return len(b.direct.idle) == 1
			}, 5*time.Second, time.Millisecond, "the request did not use a direct connection")
		})
	}
}

// An origin may close an idle connection just when the proxy uses it again. A
// request without a body can go out again then, whatever protocol the client uses.
func TestRequestAfterOriginClosedIdleConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	var requests atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				for i := 0; ; i++ {
					r, err := http.ReadRequest(br)
					if err != nil || i > 0 {
						return // It answers one request on each connection.
					}
					requests.Add(1)
					_, _ = io.Copy(io.Discard, r.Body)
					_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
				}
			}()
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	eachForwardingPath(t, config.OriginConfig{OriginServer: host, OriginPort: port}, func(t *testing.T, b *Backend, client http.RoundTripper) {
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
			for range 3 {
				resp, _, err := get(t, client, method, "/", nil)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, resp.StatusCode, method)
				time.Sleep(5 * time.Millisecond) // for the connection to become idle
			}
		}
	})
}

// slowBody is the body of an HTTP/3 request whose client sends part by part.
// Like quic-go, it sets the trailers at its end.
type slowBody struct {
	r       *http.Request
	parts   chan string
	trailer http.Header
	closed  chan struct{}
	left    string
}

func (b *slowBody) Read(p []byte) (int, error) {
	if b.left == "" {
		select {
		case <-b.closed:
			return 0, http.ErrBodyReadAfterClose
		case part, ok := <-b.parts:
			if !ok {
				if b.trailer != nil {
					b.r.Trailer = b.trailer
				}
				return 0, io.EOF
			}
			b.left = part
		}
	}
	n := copy(p, b.left)
	b.left = b.left[n:]
	return n, nil
}

func (b *slowBody) Close() error {
	select {
	case <-b.closed:
	default:
		close(b.closed)
	}
	return nil
}

func TestProbeBody(t *testing.T) {
	probe := func(method string, trailer http.Header) (*http.Request, *slowBody) {
		r := httptest.NewRequest(method, "/", nil)
		body := &slowBody{r: r, parts: make(chan string, 4), closed: make(chan struct{}), trailer: trailer}
		r.Body, r.ContentLength = body, -1
		return r, body
	}
	run := func(name string, test func(t *testing.T)) {
		t.Run(name, func(t *testing.T) { synctest.Test(t, test) })
	}
	run("empty", func(t *testing.T) {
		r, body := probe(http.MethodGet, nil)
		time.AfterFunc(probeTime/2, func() { close(body.parts) })
		got := probeBody(r)
		require.Zero(t, got.ContentLength)
		require.Equal(t, http.NoBody, got.Body)
	})
	run("with body", func(t *testing.T) {
		r, body := probe(http.MethodGet, http.Header{"X-End": {"1"}})
		body.parts <- "ab"
		body.parts <- "c"
		close(body.parts)
		got := probeBody(r)
		require.EqualValues(t, -1, got.ContentLength)
		n, err := got.Body.Read(nil)
		require.NoError(t, err)
		require.Zero(t, n)
		all, err := io.ReadAll(got.Body)
		require.NoError(t, err)
		require.Equal(t, "abc", string(all))
		require.Equal(t, http.Header{"X-End": {"1"}}, got.Trailer)
	})
	run("only trailers", func(t *testing.T) {
		r, body := probe(http.MethodGet, http.Header{"X-End": {"1"}})
		close(body.parts)
		got := probeBody(r)
		require.EqualValues(t, -1, got.ContentLength)
		all, err := io.ReadAll(got.Body)
		require.NoError(t, err)
		require.Empty(t, all)
		require.Equal(t, http.Header{"X-End": {"1"}}, got.Trailer)
	})
	run("late", func(t *testing.T) { // The request does not wait for long.
		r, body := probe(http.MethodGet, http.Header{"X-End": {"1"}})
		start := time.Now()
		got := probeBody(r)
		require.Equal(t, probeTime, time.Since(start))
		require.EqualValues(t, -1, got.ContentLength)
		time.AfterFunc(time.Minute, func() { body.parts <- "late"; close(body.parts) })
		for range 100 { // for the race detector
			_ = got.Clone(t.Context())
		}
		all, err := io.ReadAll(got.Body)
		require.NoError(t, err)
		require.Equal(t, "late", string(all))
		require.Equal(t, http.Header{"X-End": {"1"}}, got.Trailer)
	})
	run("closed", func(t *testing.T) {
		r, _ := probe(http.MethodGet, nil)
		got := probeBody(r)
		time.AfterFunc(time.Second, func() { _ = got.Body.Close() })
		_, err := got.Body.Read(make([]byte, 1))
		require.ErrorIs(t, err, http.ErrBodyReadAfterClose)
	})
	run("upload", func(t *testing.T) { // Nothing waits for the first byte of one.
		r, _ := probe(http.MethodPost, nil)
		require.Same(t, r, probeBody(r))
	})
}

// A GET request over HTTP/3 can have a body, and its end can come late.
func TestHTTP3GetBody(t *testing.T) {
	origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = fmt.Fprint(w, len(body))
	})
	for path, b := range uploadPaths(t, origin) {
		_, udp, roots := serveLocalBackend(t, b)
		client := clientsOf(t, "", udp, roots)["h3"].(*http3.Transport)
		for name, test := range map[string]struct {
			size  int
			delay time.Duration
		}{"empty": {}, "late end": {0, 2 * probeTime}, "body": {100_000, 0}, "late body": {100_000, 2 * probeTime}} {
			t.Run(path+"/"+name, func(t *testing.T) {
				pr, pw := io.Pipe()
				go func() {
					time.Sleep(test.delay)
					_, _ = pw.Write(make([]byte, test.size))
					_ = pw.Close()
				}()
				resp, body, err := get(t, client, http.MethodGet, "/", pr)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, resp.StatusCode)
				require.Equal(t, strconv.Itoa(test.size), body)
			})
		}
	}
}

// quic-go cancels requests with the reason for which the connection closed.
// Go's transport can hand it to a request of another client: see roundTrip.
func TestHTTP3CancelledLikeOtherProtocols(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	origin := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		cancel(&quic.IdleTimeoutError{})
		<-r.Context().Done()
	}))
	defer origin.Close()
	b, results := completionBackend(t, origin)
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", nil)
	r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/3.0", 3, 0
	b.HTTP3Handler(t.Context()).ServeHTTP(httptest.NewRecorder(), r)
	require.ErrorIs(t, (<-results).Err, context.Canceled)
}
