package backend

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// rawH2Resp is one stream's response as seen on the wire.
type rawH2Resp struct {
	infos    []int
	infoHdrs []http.Header
	status   int
	header   http.Header
	body     []byte
	trailer  http.Header
	rst      bool
	rstCode  http2.ErrCode
	done     bool
	frames   int
}

// rawH2Client speaks HTTP/2 frame by frame so tests control every byte.
type rawH2Client struct {
	t          *testing.T
	conn       *tls.Conn
	fr         *http2.Framer
	encBuf     bytes.Buffer
	enc        *hpack.Encoder
	nextID     uint32
	resps      map[uint32]*rawH2Resp
	autoWindow bool
	goAway     *http2.GoAwayFrame
	goAwayCode http2.ErrCode
	goAwayLast uint32
	settings   map[http2.SettingID]uint32
	pingAcks   [][8]byte
	maxData    int
}

func newRawH2Client(t *testing.T, addr string, roots *x509.CertPool, settings ...http2.Setting) *rawH2Client {
	t.Helper()
	return newRawH2ClientOn(t, dialDirectH1TLS(t, addr, roots, "h2"), settings...)
}

func newRawH2ClientOn(t *testing.T, conn *tls.Conn, settings ...http2.Setting) *rawH2Client {
	t.Helper()
	require.Equal(t, "h2", conn.ConnectionState().NegotiatedProtocol)
	_, err := io.WriteString(conn, http2.ClientPreface)
	require.NoError(t, err)
	fr := http2.NewFramer(conn, conn)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	fr.MaxHeaderListSize = 16 << 20
	c := &rawH2Client{t: t, conn: conn, fr: fr, nextID: 1, resps: map[uint32]*rawH2Resp{}, autoWindow: true, settings: map[http2.SettingID]uint32{}}
	c.enc = hpack.NewEncoder(&c.encBuf)
	require.NoError(t, fr.WriteSettings(settings...))
	return c
}

func (c *rawH2Client) encode(fields [][2]string) []byte {
	c.encBuf.Reset()
	for _, f := range fields {
		require.NoError(c.t, c.enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]}))
	}
	return slices.Clone(c.encBuf.Bytes())
}

func (c *rawH2Client) send(fields [][2]string, endStream bool) uint32 {
	id := c.nextID
	c.nextID += 2
	require.NoError(c.t, c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: id, BlockFragment: c.encode(fields), EndStream: endStream, EndHeaders: true,
	}))
	return id
}

func (c *rawH2Client) get(path string, extra ...[2]string) uint32 {
	fields := [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "one.test"}, {":path", path}, {"accept-encoding", "identity"}}
	return c.send(append(fields, extra...), true)
}

func (c *rawH2Client) resp(id uint32) *rawH2Resp {
	r := c.resps[id]
	if r == nil {
		r = &rawH2Resp{}
		c.resps[id] = r
	}
	return r
}

// readFrame processes one frame. It reports false once the connection ends.
func (c *rawH2Client) readFrame() bool {
	f, err := c.fr.ReadFrame()
	if err != nil {
		return false
	}
	switch f := f.(type) {
	case *http2.SettingsFrame:
		if !f.IsAck() {
			_ = f.ForeachSetting(func(s http2.Setting) error {
				c.settings[s.ID] = s.Val
				return nil
			})
			_ = c.fr.WriteSettingsAck()
		}
	case *http2.PingFrame:
		if f.IsAck() {
			c.pingAcks = append(c.pingAcks, f.Data)
		} else {
			_ = c.fr.WritePing(true, f.Data)
		}
	case *http2.GoAwayFrame:
		c.goAway = f
		c.goAwayCode = f.ErrCode
		c.goAwayLast = f.LastStreamID
	case *http2.MetaHeadersFrame:
		r := c.resp(f.StreamID)
		r.frames++
		status := f.PseudoValue("status")
		h := make(http.Header)
		for _, hf := range f.RegularFields() {
			h.Add(hf.Name, hf.Value)
		}
		switch {
		case status == "":
			r.trailer = h
		case status[0] == '1':
			code, _ := strconv.Atoi(status)
			r.infos = append(r.infos, code)
			r.infoHdrs = append(r.infoHdrs, h)
		default:
			r.status, _ = strconv.Atoi(status)
			r.header = h
		}
		if f.StreamEnded() {
			r.done = true
		}
	case *http2.DataFrame:
		r := c.resp(f.StreamID)
		r.frames++
		data := f.Data()
		if len(data) > c.maxData {
			c.maxData = len(data)
		}
		r.body = append(r.body, data...)
		if c.autoWindow && f.Length > 0 {
			_ = c.fr.WriteWindowUpdate(0, f.Length)
			if !f.StreamEnded() {
				_ = c.fr.WriteWindowUpdate(f.StreamID, f.Length)
			}
		}
		if f.StreamEnded() {
			r.done = true
		}
	case *http2.RSTStreamFrame:
		r := c.resp(f.StreamID)
		r.rst = true
		r.rstCode = f.ErrCode
		r.done = true
	}
	return true
}

func (c *rawH2Client) wait(id uint32) *rawH2Resp {
	c.t.Helper()
	for !c.resp(id).done {
		if !c.readFrame() {
			c.t.Fatalf("connection ended before stream %d finished (goaway=%v)", id, c.goAwayCode)
		}
	}
	return c.resp(id)
}

// waitGoAway reads until GOAWAY or EOF and reports the GOAWAY error code.
func (c *rawH2Client) waitGoAway() (http2.ErrCode, bool) {
	for c.goAway == nil {
		if !c.readFrame() {
			break
		}
	}
	return c.goAwayCode, c.goAway != nil
}

func h2Conns(b *Backend) []*directH2Conn {
	b.directMu.Lock()
	defer b.directMu.Unlock()
	out := make([]*directH2Conn, 0, len(b.directH2Conns))
	for c := range b.directH2Conns {
		out = append(out, c)
	}
	return out
}

// h2PathCounts returns how many streams of one client connection took the
// fast path and how many the handler path. It leaves out other connections,
// such as an earlier subtest's, because the backend forgets those some time
// after their clients close them.
func h2PathCounts(b *Backend, client net.Conn) (fast, slow uint64) {
	for _, c := range h2Conns(b) {
		if c.remoteAddr == client.LocalAddr().String() {
			return c.fastStreams.Load(), c.slowStreams.Load()
		}
	}
	return 0, 0
}

// echoRequestHandler reports everything the origin saw about the request.
func echoRequest(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var lines []string
	for k, vv := range r.Header {
		lines = append(lines, k+": "+strings.Join(vv, "|"))
	}
	sort.Strings(lines)
	var trailers []string
	for k, vv := range r.Trailer {
		trailers = append(trailers, k+": "+strings.Join(vv, "|"))
	}
	sort.Strings(trailers)
	reply := fmt.Sprintf("method=%s uri=%s host=%s proto=%s cl=%d te=%v\n%s\ntrailers:%s\nbody=%s",
		r.Method, r.RequestURI, r.Host, r.Proto, r.ContentLength, r.TransferEncoding,
		strings.Join(lines, "\n"), strings.Join(trailers, ","), body)
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Length", strconv.Itoa(len(reply)))
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, reply)
	}
}

func h2DiffOrigin(largeBody []byte, bigHeaderVal string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/head-fail":
			if r.Method == http.MethodHead {
				if hj, ok := w.(http.Hijacker); ok {
					if c, _, err := hj.Hijack(); err == nil {
						_ = c.Close()
						return
					}
				}
			}
			w.Header().Set("Content-Length", "2")
			_, _ = io.WriteString(w, "ok")
		case "/204":
			w.WriteHeader(http.StatusNoContent)
		case "/304":
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusNotModified)
		case "/404":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Length", "9")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "not found")
		case "/nodate":
			w.Header()["Date"] = nil
			w.Header().Set("Content-Length", "6")
			_, _ = io.WriteString(w, "nodate")
		case "/notype":
			w.Header()["Content-Type"] = nil
			w.Header().Set("Content-Length", "15")
			_, _ = io.WriteString(w, "<html>hi</html>")
		case "/multi-cookie":
			w.Header().Add("Set-Cookie", "a=1; Path=/")
			w.Header().Add("Set-Cookie", "b=2; HttpOnly")
			w.Header().Set("Content-Length", "7")
			_, _ = io.WriteString(w, "cookies")
		case "/large":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(largeBody)))
			_, _ = w.Write(largeBody)
		case "/chunked":
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = io.WriteString(w, "{\"n\":1}\n")
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, "{\"n\":2}\n")
		case "/hints-trailer":
			w.Header().Set("Link", "</a.js>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Del("Link")
			w.Header().Set("Trailer", "X-Digest")
			_, _ = io.WriteString(w, "streamed")
			w.Header().Set("X-Digest", "abc123")
		case "/hop":
			w.Header().Set("Connection", "X-Internal")
			w.Header().Set("X-Internal", "strip-me")
			w.Header().Set("Keep-Alive", "timeout=5")
			w.Header().Set("Content-Length", "5")
			_, _ = io.WriteString(w, "clean")
		case "/origin-close":
			w.Header().Set("Connection", "close")
			w.Header().Set("Content-Length", "6")
			_, _ = io.WriteString(w, "closed")
		case "/big-resp-hdr":
			w.Header().Set("X-Big-Resp", bigHeaderVal)
			w.Header().Set("Content-Length", "3")
			_, _ = io.WriteString(w, "big")
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Content-Length", "12")
			_, _ = io.WriteString(w, "data: hi\n\n\n\n"[:12])
		default:
			echoRequest(w, r)
		}
	}
}

type h2Step struct {
	fields   [][2]string
	body     []byte
	trailers [][2]string
	is502    bool
	wantFast bool
	wantSlow bool
	rstOK    bool // a stream reset is the expected answer
	// directRST: the direct path must reset with PROTOCOL_ERROR even where
	// the running Go version's net/http serves the request.
	directRST bool
}

func h2Req(method, path string, extra ...[2]string) [][2]string {
	return append([][2]string{{":method", method}, {":scheme", "https"}, {":authority", "one.test"}, {":path", path}}, extra...)
}

var ae = [2]string{"accept-encoding", "identity"}

func runH2Step(t *testing.T, c *rawH2Client, st h2Step) *rawH2Resp {
	t.Helper()
	end := st.body == nil && st.trailers == nil
	id := c.send(st.fields, end)
	if st.body != nil {
		require.NoError(t, c.fr.WriteData(id, st.trailers == nil, st.body))
	}
	if st.trailers != nil {
		require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID: id, BlockFragment: c.encode(st.trailers), EndStream: true, EndHeaders: true,
		}))
	}
	return c.wait(id)
}

func normalizeH2Header(t *testing.T, h http.Header, is502 bool) http.Header {
	t.Helper()
	cp := h.Clone()
	if cp == nil {
		return nil
	}
	if d := cp.Get("Date"); d != "" {
		_, err := http.ParseTime(d)
		require.NoError(t, err, "invalid Date %q", d)
		cp.Del("Date")
	}
	if alt := cp.Get("Alt-Svc"); alt != "" {
		require.True(t, strings.HasPrefix(alt, `h3=":`) && strings.HasSuffix(alt, `"; ma=86400`), "Alt-Svc %q", alt)
		cp.Set("Alt-Svc", `h3=":PORT"; ma=86400`)
	}
	if is502 {
		cp.Del("Content-Length")
	}
	for k, v := range cp {
		slices.Sort(v)
		cp[k] = v
	}
	return cp
}

// TestDirectH2DifferentialAgainstNetHTTP sends identical frames to a backend
// served by net/http's HTTP/2 server and to one served by the direct HTTP/2
// loop, and requires the same responses and the same origin-side requests.
func TestDirectH2DifferentialAgainstNetHTTP(t *testing.T) {
	largeBody := bytes.Repeat([]byte("diff-payload-012"), 4096) // 64 KiB
	bigHeaderVal := strings.Repeat("x", 5000)
	handler := h2DiffOrigin(largeBody, bigHeaderVal)
	_, stdAddr, stdRoots := startTLSBackendMode(t, handler, 0, true)
	dirB, dirAddr, dirRoots := startTLSBackendMode(t, handler, 8, true)

	cases := []struct {
		name  string
		steps []h2Step
	}{
		{"basic_and_query", []h2Step{
			{fields: h2Req("GET", "/hello?a=1&b=two", ae), wantFast: true},
			{fields: h2Req("GET", "/a%2Fb/c%20d?k=1%202", ae), wantFast: true},
			{fields: h2Req("GET", "/q?", ae), wantFast: true},
			{fields: h2Req("GET", "/authority-port", ae, [2]string{"user-agent", "  ua/1.0 "}), wantFast: true},
		}},
		{"unusual_paths_take_handler", []h2Step{
			{fields: h2Req("GET", "/a{b}", ae), wantSlow: true},
			{fields: h2Req("GET", "//evil.test/foo", ae), wantSlow: true},
			{fields: h2Req("GET", "/caf%C3%A9?x=%ZZ", ae), wantFast: true},
		}},
		{"forwarding_headers", []h2Step{
			{fields: h2Req("GET", "/hdrs", ae,
				[2]string{"x-forwarded-proto", "http"}, [2]string{"x-original-remote-ip", "10.9.9.9"},
				[2]string{"x-custom", "one"}, [2]string{"x-custom", "two"}, [2]string{"user-agent", "test-agent"},
				[2]string{"x-a", "first"}, [2]string{"a-lower", "v"}), wantFast: true},
			{fields: h2Req("GET", "/cookies", ae, [2]string{"cookie", "a=1"}, [2]string{"x-mid", "m"}, [2]string{"cookie", "b=2"}), wantFast: true},
			{fields: h2Req("GET", "/one-cookie", ae, [2]string{"cookie", "solo=1"}), wantFast: true},
			{fields: h2Req("GET", "/xff", ae, [2]string{"x-forwarded-for", "198.51.100.1"}), wantFast: true},
			{fields: h2Req("GET", "/no-ae"), wantFast: true},
			{fields: h2Req("GET", "/empty-ae", [2]string{"accept-encoding", ""}), wantSlow: true},
			{fields: h2Req("GET", "/te", ae, [2]string{"te", "trailers"}), wantSlow: true},
			{fields: h2Req("GET", "/host-hdr", ae, [2]string{"host", "one.test"}), wantSlow: true},
		}},
		{"status_codes_and_head", []h2Step{
			{fields: h2Req("HEAD", "/head-ok"), wantFast: true},
			{fields: h2Req("GET", "/204", ae), wantFast: true},
			{fields: h2Req("GET", "/304", ae), wantFast: true},
			{fields: h2Req("GET", "/404", ae), wantFast: true},
			{fields: h2Req("GET", "/nodate", ae), wantFast: true},
			{fields: h2Req("GET", "/notype", ae), wantFast: true},
			{fields: h2Req("GET", "/multi-cookie", ae), wantFast: true},
		}},
		{"head_502_then_get", []h2Step{
			{fields: h2Req("HEAD", "/head-fail", ae), is502: true, wantFast: true},
			{fields: h2Req("GET", "/head-fail", ae), wantFast: true},
		}},
		{"origin_responses_needing_net_http", []h2Step{
			{fields: h2Req("GET", "/large", ae), wantFast: true},
			{fields: h2Req("GET", "/chunked", ae), wantFast: true},
			{fields: h2Req("GET", "/hints-trailer", ae), wantFast: true},
			{fields: h2Req("GET", "/hop", ae), wantFast: true},
			{fields: h2Req("GET", "/origin-close", ae), wantFast: true},
			{fields: h2Req("GET", "/big-resp-hdr", ae), wantFast: true},
			{fields: h2Req("GET", "/sse", ae), wantFast: true},
		}},
		{"bodies_and_trailers", []h2Step{
			{fields: h2Req("POST", "/submit", [2]string{"content-length", "5"}), body: []byte("hello"), wantSlow: true},
			{fields: h2Req("POST", "/no-cl"), body: []byte("streamed body"), wantSlow: true},
			{fields: h2Req("PUT", "/trailers", [2]string{"trailer", "X-Sum"}), body: []byte("abc"), trailers: [][2]string{{"x-sum", "42"}}, wantSlow: true},
			{fields: h2Req("POST", "/continue", [2]string{"expect", "100-continue"}, [2]string{"content-length", "2"}), body: []byte("ok"), wantSlow: true},
			{fields: h2Req("GET", "/after-bodies", ae), wantFast: true},
		}},
		{"large_request_header", []h2Step{
			{fields: h2Req("GET", "/bigreq", ae, [2]string{"x-pad", strings.Repeat("p", 9000)}), wantSlow: true},
		}},
		{"invalid_requests", []h2Step{
			{fields: h2Req("GET", "/conn", ae, [2]string{"connection", "keep-alive"}), wantSlow: true},
			{fields: h2Req("GET", "/te-gzip", ae, [2]string{"te", "gzip"}), wantSlow: true},
			{fields: h2Req("GET", "/upper", ae, [2]string{"X-Upper", "v"}), rstOK: true},
			{fields: [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "one.test"}}, rstOK: true},
			{fields: [][2]string{{":method", "GET"}, {":scheme", "https"}, {":path", "/x"}, {":authority", "one.test"}, {":path", "/y"}}, rstOK: true},
			{fields: [][2]string{{":method", "GET"}, {"x-a", "b"}, {":scheme", "https"}, {":path", "/x"}, {":authority", "one.test"}}, rstOK: true},
			{fields: h2Req("GET", "/ctl", ae, [2]string{"x-bad", "a\x00b"}), rstOK: true},
			// Go 1.27's server rejects differing Content-Length values; Go 1.26
			// serves the request using the first. The direct path always rejects.
			{fields: h2Req("POST", "/dup-cl", [2]string{"content-length", "2"}, [2]string{"content-length", "3"}), body: []byte("ab"), rstOK: true, directRST: true},
			{fields: [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "one.test\r\nX: y"}, {":path", "/"}, ae}, rstOK: true},
			{fields: [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "one\x00test"}, {":path", "/"}, ae}, rstOK: true},
			{fields: [][2]string{{":method", "G\x00T"}, {":scheme", "https"}, {":authority", "one.test"}, {":path", "/"}, ae}, rstOK: true},
			{fields: h2Req("GET", "/ok-after-errors", ae), wantFast: true},
		}},
		{"options_asterisk", []h2Step{
			{fields: h2Req("OPTIONS", "*", ae), wantSlow: true},
			{fields: h2Req("OPTIONS", "*"), body: []byte("ignored"), wantSlow: true},
			{fields: h2Req("OPTIONS", "/path", ae), wantSlow: true},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdC := newRawH2Client(t, stdAddr, stdRoots)
			dirC := newRawH2Client(t, dirAddr, dirRoots)
			for i, st := range tc.steps {
				fast0, slow0 := h2PathCounts(dirB, dirC.conn)
				want := runH2Step(t, stdC, st)
				got := runH2Step(t, dirC, st)
				fast1, slow1 := h2PathCounts(dirB, dirC.conn)
				if st.wantFast {
					require.Equal(t, fast0+1, fast1, "step %d should use the fast path", i)
				}
				if st.wantSlow {
					require.Equal(t, slow0+1, slow1, "step %d should use the handler path", i)
				}
				if st.directRST {
					require.True(t, got.rst, "step %d: direct path must reset", i)
					require.Equal(t, http2.ErrCodeProtocol, got.rstCode, "step %d reset code", i)
					if want.rst {
						require.Equal(t, want.rstCode, got.rstCode, "step %d reset code", i)
					}
					continue
				}
				require.Equal(t, want.rst, got.rst, "step %d reset (std code %v, direct code %v)", i, want.rstCode, got.rstCode)
				if want.rst {
					require.True(t, st.rstOK, "step %d: unexpected reset", i)
					require.Equal(t, want.rstCode, got.rstCode, "step %d reset code", i)
					continue
				}
				require.Equal(t, want.infos, got.infos, "step %d 1xx", i)
				require.Equal(t, len(want.infoHdrs), len(got.infoHdrs))
				for j := range want.infoHdrs {
					require.Equal(t, normalizeH2Header(t, want.infoHdrs[j], false), normalizeH2Header(t, got.infoHdrs[j], false), "step %d 1xx headers", i)
				}
				require.Equal(t, want.status, got.status, "step %d status", i)
				require.Equal(t, normalizeH2Header(t, want.header, st.is502), normalizeH2Header(t, got.header, st.is502), "step %d headers", i)
				require.Equal(t, want.trailer, got.trailer, "step %d trailers", i)
				if st.is502 {
					require.Equal(t, len(want.body) == 0, len(got.body) == 0, "step %d 502 body presence", i)
				} else {
					require.Equal(t, string(want.body), string(got.body), "step %d body", i)
				}
			}
		})
	}
}

// TestDirectH2OriginRequestBytes checks that the fast path sends the origin
// exactly the bytes net/http's HTTP/2 path sends.
func TestDirectH2OriginRequestBytes(t *testing.T) {
	run := func(t *testing.T, directIdle int) []string {
		cp, host, port := startRawOrigin(t, func(req string) string {
			reply := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\n"
			if !strings.HasPrefix(req, "HEAD ") {
				reply += "ok"
			}
			return reply
		})
		b, addr, roots := startBackendForOrigin(t, host, port, directIdle)
		_ = b
		c := newRawH2Client(t, addr, roots)
		reqs := [][][2]string{
			h2Req("GET", "/plain", ae),
			h2Req("GET", "/ua?x=1", ae, [2]string{"user-agent", " spaced ua "}, [2]string{"x-b", "2"}, [2]string{"x-a", "1"}, [2]string{"x-b", " 3 "}),
			h2Req("HEAD", "/head", [2]string{"cookie", "a=1"}, [2]string{"cookie", "b=2"}, [2]string{"x-forwarded-proto", "http"}),
			h2Req("GET", "/dup-ua", ae, [2]string{"user-agent", "first"}, [2]string{"user-agent", "second"}, [2]string{"x-original-remote-ip", "1.2.3.4"}),
			h2Req("GET", "/spoofed", ae, [2]string{"x-forwarded-for", "1.2.3.4"}, [2]string{"x-real-ip", "1.2.3.4"},
				[2]string{"forwarded", "for=1.2.3.4"}, [2]string{"x-forwarded-host", "evil.test"}, [2]string{"x_real.ip", "1.2.3.4"},
				[2]string{"x-real-id", "kept"}),
			h2Req("GET", "/empty-ua", ae, [2]string{"user-agent", ""}),
			h2Req("GET", "/no-ae", [2]string{"x-z", "last"}),
			h2Req("GET", "/no-ae-range", [2]string{"range", "bytes=0-1"}),
		}
		for _, f := range reqs {
			r := c.wait(c.send(f, true))
			require.Equal(t, 200, r.status)
		}
		cp.mu.Lock()
		defer cp.mu.Unlock()
		return slices.Clone(cp.reqs)
	}
	std := run(t, 0)
	dir := run(t, 8)
	require.Equal(t, std, dir)
}

// rawOrigin is an HTTP/1.1 origin that records every request header block
// and answers each one with whatever bytes reply returns.
type rawOrigin struct {
	mu      sync.Mutex
	reqs    []string
	accepts int
}

func startRawOrigin(t *testing.T, reply func(req string) string) (*rawOrigin, string, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	cp := &rawOrigin{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			cp.mu.Lock()
			cp.accepts++
			cp.mu.Unlock()
			go func() {
				defer c.Close()
				buf := make([]byte, 0, 8192)
				tmp := make([]byte, 4096)
				for {
					n, err := c.Read(tmp)
					buf = append(buf, tmp[:n]...)
					for {
						i := bytes.Index(buf, []byte("\r\n\r\n"))
						if i < 0 {
							break
						}
						req := string(buf[:i+4])
						cp.mu.Lock()
						cp.reqs = append(cp.reqs, req)
						cp.mu.Unlock()
						buf = buf[i+4:]
						_, _ = io.WriteString(c, reply(req))
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	return cp, host, port
}

// Origins such as nginx send "Connection: keep-alive" on every persistent
// HTTP/1.1 response. The direct paths must drop it in place, keep the
// origin connection and stay on the fast path, for HTTP/2 and HTTP/1.1.
func TestDirectNginxStyleOriginResponse(t *testing.T) {
	const body = "0123456789"
	reply := func(req string) string {
		r := "HTTP/1.1 200 OK\r\nServer: nginx/1.29.0\r\nDate: Mon, 21 Dec 2026 19:00:00 GMT\r\n" +
			"Content-Type: application/octet-stream\r\nContent-Length: 10\r\n" +
			"Last-Modified: Mon, 21 Dec 2026 18:00:00 GMT\r\nConnection: keep-alive\r\n" +
			"ETag: \"6767-a\"\r\nAccept-Ranges: bytes\r\n\r\n"
		if !strings.HasPrefix(req, "HEAD ") {
			r += body
		}
		return r
	}

	h2Headers := func(t *testing.T, directIdle int) (http.Header, *rawOrigin, uint64, uint64) {
		origin, host, port := startRawOrigin(t, reply)
		b, addr, roots := startBackendForOrigin(t, host, port, directIdle)
		c := newRawH2Client(t, addr, roots)
		var hdr http.Header
		for _, path := range []string{"/a", "/b", "/c"} {
			r := c.wait(c.get(path))
			require.Equal(t, 200, r.status)
			require.Equal(t, body, string(r.body))
			hdr = r.header
		}
		r := c.wait(c.send(h2Req("HEAD", "/h", ae), true))
		require.Equal(t, 200, r.status)
		require.Empty(t, r.body)
		fast, slow := h2PathCounts(b, c.conn)
		return normalizeH2Header(t, hdr, false), origin, fast, slow
	}
	t.Run("h2", func(t *testing.T) {
		std, _, _, _ := h2Headers(t, 0)
		dir, origin, fast, slow := h2Headers(t, 8)
		require.Equal(t, std, dir)
		require.Empty(t, dir.Values("Connection"))
		require.Equal(t, uint64(4), fast)
		require.Zero(t, slow)
		origin.mu.Lock()
		defer origin.mu.Unlock()
		require.Equal(t, 1, origin.accepts, "origin connection must be reused")
	})

	t.Run("h1", func(t *testing.T) {
		origin, host, port := startRawOrigin(t, reply)
		_, addr, roots := startBackendForOrigin(t, host, port, 8)
		conn := dialDirectH1TLS(t, addr, roots, "http/1.1")
		br := bufio.NewReader(conn)
		for _, path := range []string{"/a", "/b", "/c"} {
			_, err := io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: one.test\r\n\r\n")
			require.NoError(t, err)
			res, err := http.ReadResponse(br, nil)
			require.NoError(t, err)
			got, err := io.ReadAll(res.Body)
			require.NoError(t, err)
			require.Equal(t, body, string(got))
			require.Empty(t, res.Header.Values("Connection"))
			require.Equal(t, `"6767-a"`, res.Header.Get("Etag"))
			require.Equal(t, "nginx/1.29.0", res.Header.Get("Server"))
			require.False(t, res.Close)
		}
		origin.mu.Lock()
		defer origin.mu.Unlock()
		require.Equal(t, 1, origin.accepts, "origin connection must be reused")
	})
}

// startBackendForOrigin starts a TLS backend in front of an existing origin.
func startBackendForOrigin(t *testing.T, host, port string, directIdle int) (*Backend, string, *x509.CertPool) {
	t.Helper()
	return startBackendOnTransport(t, host, port, directIdle, &http.Transport{DialContext: dialLoopback})
}

func startBackendOnTransport(t *testing.T, host, port string, directIdle int, tr *http.Transport) (*Backend, string, *x509.CertPool) {
	t.Helper()
	certPEM, keyPEM, err := generateSelfSignedCert()
	require.NoError(t, err)
	dir := t.TempDir()
	certFile := filepath.Join(dir, "edge.crt")
	keyFile := filepath.Join(dir, "edge.key")
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	b, err := NewBackendFromConfig(config.BackendConfig{
		Hostname:          "one.test",
		TerminateTLS:      true,
		TLSCertFile:       certFile,
		TLSKeyFile:        keyFile,
		OriginServer:      host,
		OriginPort:        port,
		DirectHTTPMaxIdle: directIdle,
	}, config.BackendHookPlan{})
	require.NoError(t, err)
	routeOneTest(b)
	b.SetOriginTransport(tr)
	t.Cleanup(tr.CloseIdleConnections)
	t.Cleanup(b.CloseDirectConnections)
	require.Equal(t, directIdle > 0, b.canServeDirectH1())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	connCtx, cancelConns := context.WithCancel(context.Background())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = b.Shutdown(ctx)
		cancelConns()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = b.HandleContext(connCtx, c, "one.test") }()
		}
	}()
	return b, ln.Addr().String(), roots
}

func TestDirectH2HTTP2TransportEndToEnd(t *testing.T) {
	large := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	b, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/large":
			w.Header().Set("Content-Length", strconv.Itoa(len(large)))
			_, _ = w.Write(large)
		default:
			reply := r.Method + ":" + r.URL.RequestURI()
			w.Header().Set("Content-Length", strconv.Itoa(len(reply)))
			_, _ = io.WriteString(w, reply)
		}
	}, true)

	conn := dialDirectH1TLS(t, addr, roots, "h2")
	_ = conn.SetDeadline(time.Time{})
	cc, err := (&http2.Transport{}).NewClientConn(conn)
	require.NoError(t, err)
	defer cc.Close()

	var wg sync.WaitGroup
	errs := make(chan error, 200)
	// Stay well below macOS's default listen backlog of 128: each stream may
	// dial the test origin.
	slots := make(chan struct{}, 64)
	for i := range 200 {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			path := fmt.Sprintf("/item/%d?q=%d", i, i*7)
			if i%10 == 0 {
				path = "/large"
			}
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://one.test"+path, nil)
			resp, err := cc.RoundTrip(req)
			if err != nil {
				errs <- err
				return
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				errs <- err
				return
			}
			if path == "/large" {
				if !bytes.Equal(body, large) {
					errs <- fmt.Errorf("large body mismatch: %d bytes", len(body))
				}
			} else if string(body) != "GET:"+path {
				errs <- fmt.Errorf("body %q for %s", body, path)
			}
			if !strings.Contains(resp.Header.Get("Alt-Svc"), "h3=") {
				errs <- fmt.Errorf("missing Alt-Svc")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	fast, slow := h2PathCounts(b, conn)
	require.Equal(t, uint64(200), fast, "Go's client sends accept-encoding: gzip, so every GET qualifies")
	require.Zero(t, slow)
	// The direct origin pool is reused across streams.
	b.direct.mu.Lock()
	idle := len(b.direct.idle)
	b.direct.mu.Unlock()
	require.LessOrEqual(t, idle, 8)
	require.Positive(t, idle)
}

func TestDirectH2FlowControlAndFrameSizes(t *testing.T) {
	large := bytes.Repeat([]byte("abcdefgh"), 8192) // 64 KiB
	_, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(large)))
		_, _ = w.Write(large)
	}, false)

	// A 1000-byte stream window: the server may send only 1000 bytes before
	// the client grants more.
	c := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1000})
	c.autoWindow = false
	id := c.get("/large")
	received := 0
	for !c.resp(id).done {
		require.True(t, c.readFrame())
		r := c.resp(id)
		if len(r.body) > received {
			require.LessOrEqual(t, len(r.body), received+1000, "server exceeded the stream window")
			if len(r.body)-received == 1000 || len(r.body) == len(large) {
				granted := len(r.body) - received
				received = len(r.body)
				if received < len(large) {
					require.NoError(t, c.fr.WriteWindowUpdate(id, uint32(granted)))
					require.NoError(t, c.fr.WriteWindowUpdate(0, uint32(granted)))
				}
			}
		}
	}
	require.Equal(t, large, c.resp(id).body)

	// A larger MAX_FRAME_SIZE never produces frames over the TLS-record sized chunk.
	c2 := newRawH2Client(t, addr, roots, http2.Setting{ID: http2.SettingMaxFrameSize, Val: 1 << 20})
	r := c2.wait(c2.get("/large"))
	require.Equal(t, large, r.body)
	require.LessOrEqual(t, c2.maxData, h2DataChunk)

	// The connection window (65535) is shared: two 64 KiB responses need
	// WINDOW_UPDATEs on stream 0 as well.
	c3 := newRawH2Client(t, addr, roots)
	a, bID := c3.get("/large"), c3.get("/large")
	require.Equal(t, large, c3.wait(a).body)
	require.Equal(t, large, c3.wait(bID).body)
}

func TestDirectH2ControlFramesAndContinuation(t *testing.T) {
	_, addr, roots := startDirectH1Backend(t, echoRequest, false)
	c := newRawH2Client(t, addr, roots)

	require.NoError(t, c.fr.WritePing(false, [8]byte{1, 2, 3, 4, 5, 6, 7, 8}))
	for len(c.pingAcks) == 0 {
		require.True(t, c.readFrame())
	}
	require.Equal(t, [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, c.pingAcks[0])
	require.EqualValues(t, h2MaxConcurrentStreams, c.settings[http2.SettingMaxConcurrentStreams])
	require.EqualValues(t, h2StreamRecvWindow, c.settings[http2.SettingInitialWindowSize])

	// A header block split across HEADERS and two CONTINUATION frames.
	block := c.encode(h2Req("GET", "/split", ae, [2]string{"x-long", strings.Repeat("z", 3000)}))
	id := c.nextID
	c.nextID += 2
	require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block[:10], EndStream: true}))
	require.NoError(t, c.fr.WriteContinuation(id, false, block[10:1500]))
	require.NoError(t, c.fr.WriteContinuation(id, true, block[1500:]))
	r := c.wait(id)
	require.Equal(t, 200, r.status)
	require.Contains(t, string(r.body), "X-Long: zzz")

	// PRIORITY frames and unknown frame types are ignored.
	require.NoError(t, c.fr.WritePriority(99, http2.PriorityParam{StreamDep: 0, Weight: 5}))
	require.NoError(t, c.fr.WriteRawFrame(0xfa, 0, 0, []byte("ignored")))
	r = c.wait(c.get("/after-extensions"))
	require.Equal(t, 200, r.status)

	// Request trailers reach the origin.
	id = c.send(h2Req("POST", "/trailers", [2]string{"trailer", "X-Checksum"}), false)
	require.NoError(t, c.fr.WriteData(id, false, []byte("payload")))
	require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: c.encode([][2]string{{"x-checksum", "99"}}), EndStream: true, EndHeaders: true}))
	r = c.wait(id)
	// net/http's HTTP/2 server behaves the same: ReverseProxy clones the
	// request, so declared trailers reach the origin without values.
	require.Contains(t, string(r.body), "trailers:X-Checksum: ")
	require.Contains(t, string(r.body), "body=payload")
}

func TestDirectH2ConnectionErrors(t *testing.T) {
	_, addr, roots := startDirectH1Backend(t, echoRequest, false)

	expect := func(name string, code http2.ErrCode, act func(c *rawH2Client)) {
		t.Run(name, func(t *testing.T) {
			c := newRawH2Client(t, addr, roots)
			act(c)
			got, ok := c.waitGoAway()
			require.True(t, ok, "expected GOAWAY")
			require.Equal(t, code, got)
		})
	}
	expect("data_on_idle_stream", http2.ErrCodeProtocol, func(c *rawH2Client) {
		require.NoError(t, c.fr.WriteData(5, true, []byte("x")))
	})
	expect("even_stream_id", http2.ErrCodeProtocol, func(c *rawH2Client) {
		require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 2, BlockFragment: c.encode(h2Req("GET", "/", ae)), EndStream: true, EndHeaders: true}))
	})
	expect("interleaved_continuation", http2.ErrCodeProtocol, func(c *rawH2Client) {
		block := c.encode(h2Req("GET", "/", ae))
		require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block[:3], EndStream: true}))
		require.NoError(t, c.fr.WritePing(false, [8]byte{}))
	})
	expect("window_overflow", http2.ErrCodeFlowControl, func(c *rawH2Client) {
		require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<31-1))
	})
	expect("bad_max_frame_size", http2.ErrCodeProtocol, func(c *rawH2Client) {
		require.NoError(t, c.fr.WriteSettings(http2.Setting{ID: http2.SettingMaxFrameSize, Val: 100}))
	})
	expect("bad_hpack", http2.ErrCodeCompression, func(c *rawH2Client) {
		require.NoError(t, c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EndStream: true, EndHeaders: true}))
	})
	expect("push_promise", http2.ErrCodeProtocol, func(c *rawH2Client) {
		require.NoError(t, c.fr.WritePushPromise(http2.PushPromiseParam{StreamID: 1, PromiseID: 2, BlockFragment: []byte{0x82}, EndHeaders: true}))
	})
	expect("rst_on_idle_stream", http2.ErrCodeProtocol, func(c *rawH2Client) {
		c.wait(c.get("/"))
		require.NoError(t, c.fr.WriteRSTStream(101, http2.ErrCodeCancel))
	})
	// As in net/http, HEADERS that neither open a new stream nor carry
	// trailers for an open one are a connection error (h2spec 5.1/12 and
	// 5.1.1/2).
	expect("headers_on_closed_stream", http2.ErrCodeProtocol, func(c *rawH2Client) {
		c.wait(c.get("/"))
		c.nextID = 1
		c.get("/")
	})
	expect("stream_id_went_down", http2.ErrCodeProtocol, func(c *rawH2Client) {
		c.nextID = 5
		c.wait(c.get("/"))
		c.nextID = 3
		c.get("/")
	})
	expect("oversized_frame", http2.ErrCodeFrameSize, func(c *rawH2Client) {
		// The server may close before the payload is fully written.
		_ = c.fr.WriteRawFrame(http2.FrameData, 0, 1, make([]byte, h2MinMaxFrameSize+1))
	})

	t.Run("bad_preface", func(t *testing.T) {
		conn := dialDirectH1TLS(t, addr, roots, "h2")
		_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		require.NoError(t, err)
		// The server's SETTINGS, then GOAWAY, then a clean close.
		fr := http2.NewFramer(io.Discard, conn)
		var last http2.Frame
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				require.ErrorIs(t, err, io.EOF)
				break
			}
			last = f
			if g, ok := f.(*http2.GoAwayFrame); ok {
				require.Equal(t, http2.ErrCodeProtocol, g.ErrCode)
			}
		}
		require.IsType(t, &http2.GoAwayFrame{}, last)
	})
}

// A request body that disagrees with its Content-Length is malformed and
// must be reset with PROTOCOL_ERROR before the handler can answer
// (h2spec 8.1.2.6), whether it ends short or runs long.
func TestDirectH2ContentLengthMismatch(t *testing.T) {
	_, addr, roots := startDirectH1Backend(t, echoRequest, false)
	post := func(cl string) [][2]string {
		return [][2]string{{":method", "POST"}, {":scheme", "https"}, {":authority", "one.test"}, {":path", "/upload"}, {"content-length", cl}}
	}
	cases := []struct {
		name   string
		cl     string
		frames [][]byte
	}{
		{"short_single_frame", "4", [][]byte{[]byte("x")}},
		{"short_multiple_frames", "8", [][]byte{[]byte("ab"), []byte("cd")}},
		{"long", "1", [][]byte{[]byte("xyz")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newRawH2Client(t, addr, roots)
			id := c.send(post(tc.cl), false)
			for i, b := range tc.frames {
				require.NoError(t, c.fr.WriteData(id, i == len(tc.frames)-1, b))
			}
			r := c.wait(id)
			require.True(t, r.rst, "expected RST_STREAM, got status %d", r.status)
			require.Equal(t, http2.ErrCodeProtocol, r.rstCode)
			// The connection stays usable.
			require.Equal(t, 200, c.wait(c.get("/after")).status)
		})
	}
}

func TestDirectH2StreamLimitsAndResets(t *testing.T) {
	var inflight atomic.Int32
	var canceled atomic.Int32
	release := make(chan struct{})
	_, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/block" {
			inflight.Add(1)
			defer inflight.Add(-1)
			select {
			case <-release:
			case <-r.Context().Done():
				canceled.Add(1)
				return
			}
		}
		w.Header().Set("Content-Length", "2")
		_, _ = io.WriteString(w, "ok")
	}, false)

	// A client RST_STREAM aborts the origin request.
	c := newRawH2Client(t, addr, roots)
	id := c.get("/block")
	require.Eventually(t, func() bool { return inflight.Load() == 1 }, 3*time.Second, 5*time.Millisecond)
	require.NoError(t, c.fr.WriteRSTStream(id, http2.ErrCodeCancel))
	require.Eventually(t, func() bool { return canceled.Load() == 1 }, 3*time.Second, 5*time.Millisecond)
	r := c.wait(c.get("/after-reset"))
	require.Equal(t, "ok", string(r.body))

	// The 251st concurrent stream is refused.
	c2 := newRawH2Client(t, addr, roots)
	ids := make([]uint32, 0, h2MaxConcurrentStreams+1)
	// Open them in batches: 250 simultaneous origin dials overflow macOS's
	// default listen backlog of 128.
	for len(ids) < h2MaxConcurrentStreams {
		for range 50 {
			ids = append(ids, c2.get("/block"))
		}
		for deadline := time.Now().Add(30 * time.Second); int(inflight.Load()) != len(ids); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				n := inflight.Load()
				require.NoError(t, c2.fr.WritePing(false, [8]byte{}))
				for len(c2.pingAcks) == 0 && c2.readFrame() {
				}
				for id, r := range c2.resps {
					t.Logf("stream %d: status %d reset %v %s", id, r.status, r.rst, r.body)
				}
				t.Fatalf("%d of %d requests reached the origin", n, len(ids))
			}
		}
	}
	extra := c2.get("/block")
	r = c2.wait(extra)
	require.True(t, r.rst)
	require.Equal(t, http2.ErrCodeRefusedStream, r.rstCode)
	close(release)
	for _, id := range ids {
		require.Equal(t, "ok", string(c2.wait(id).body))
	}

	// Rapid reset: hundreds of HEADERS+RST pairs neither break the
	// connection nor leave handlers behind.
	// The server either keeps up or, like net/http, ends the connection
	// with ENHANCE_YOUR_CALM once more than 4x MAX_CONCURRENT_STREAMS
	// handlers are waiting to start.
	c3 := newRawH2Client(t, addr, roots)
	writeFailed := false
	for range 600 {
		id := c3.nextID
		c3.nextID += 2
		if c3.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: c3.encode(h2Req("GET", "/fast", ae)), EndStream: true, EndHeaders: true}) != nil ||
			c3.fr.WriteRSTStream(id, http2.ErrCodeCancel) != nil {
			writeFailed = true
			break
		}
	}
	if !writeFailed {
		id := c3.nextID
		c3.nextID += 2
		writeFailed = c3.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: c3.encode(h2Req("GET", "/final", ae)), EndStream: true, EndHeaders: true}) != nil
		for !writeFailed && !c3.resp(id).done && c3.readFrame() {
		}
		if c3.goAway == nil {
			require.Equal(t, "ok", string(c3.resp(id).body))
		}
	}
	if c3.goAway == nil && writeFailed {
		c3.waitGoAway()
	}
	if c3.goAway != nil {
		require.Equal(t, http2.ErrCodeEnhanceYourCalm, c3.goAwayCode)
	}
	// Either way the backend still serves new connections.
	c4 := newRawH2Client(t, addr, roots)
	require.Equal(t, "ok", string(c4.wait(c4.get("/after-flood")).body))
}

func TestDirectH2GracefulAndForcedShutdown(t *testing.T) {
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	b, addr, roots := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			started <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Length", "2")
		_, _ = io.WriteString(w, "ok")
	}, false)

	idle := newRawH2Client(t, addr, roots)
	idle.wait(idle.get("/warm"))
	active := newRawH2Client(t, addr, roots)
	slowID := active.get("/slow")
	<-started

	shutdownErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownErr <- b.Shutdown(ctx)
	}()

	// The idle connection gets GOAWAY(NO_ERROR) and closes.
	code, ok := idle.waitGoAway()
	require.True(t, ok)
	require.Equal(t, http2.ErrCodeNo, code)
	for idle.readFrame() {
	}

	// The active connection learns of the shutdown but finishes its stream.
	code, ok = active.waitGoAway()
	require.True(t, ok)
	require.Equal(t, http2.ErrCodeNo, code)
	require.Equal(t, slowID, active.goAwayLast)
	// Requests that it sent before it learned of that are ignored, with all their
	// frames, because it can send them again.
	late := active.send(h2Req("POST", "/slow", ae), false)
	require.NoError(t, active.fr.WriteData(late, false, []byte("x")))
	require.NoError(t, active.fr.WriteWindowUpdate(late, 1))
	require.NoError(t, active.fr.WriteRSTStream(late, http2.ErrCodeCancel))
	require.NoError(t, active.fr.WritePing(false, [8]byte{}))
	for len(active.pingAcks) == 0 {
		require.True(t, active.readFrame())
	}
	require.Zero(t, active.resp(late).frames)
	require.False(t, active.resp(late).rst)
	require.Empty(t, started)
	close(release)
	r := active.wait(slowID)
	require.Equal(t, "ok", string(r.body))
	require.NoError(t, <-shutdownErr)

	// Forced shutdown of a stalled stream.
	started2 := make(chan struct{}, 1)
	stall := make(chan struct{})
	defer close(stall)
	b2, addr2, roots2 := startDirectH1Backend(t, func(w http.ResponseWriter, r *http.Request) {
		started2 <- struct{}{}
		select {
		case <-stall:
		case <-r.Context().Done():
		}
	}, false)
	c := newRawH2Client(t, addr2, roots2)
	c.get("/stall")
	<-started2
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, b2.Shutdown(ctx), context.DeadlineExceeded)
	for c.readFrame() {
	}
	require.Empty(t, h2Conns(b2))
}
