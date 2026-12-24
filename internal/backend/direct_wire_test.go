package backend

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseOriginResponseHeaderValid(t *testing.T) {
	fields := make([]rawHeaderField, 0, 32)

	t.Run("standard 1KiB with varied headers", func(t *testing.T) {
		raw := []byte("HTTP/1.1 200 OK\r\n" +
			"Content-Type: application/octet-stream\r\n" +
			"Content-Length: 1024\r\n" +
			"X-Request-Id: a000010000000001\r\n" +
			"Date: Sun, 20 Dec 2026 20:00:00 GMT\r\n\r\n" +
			strings.Repeat("x", 1024))
		p, f, ok := parseOriginResponseHeader(raw, false, fields)
		require.True(t, ok)
		require.Equal(t, 200, p.statusCode)
		require.Equal(t, int64(1024), p.bodyLen)
		require.True(t, p.hasDate)
		require.Len(t, f, 4)
		require.Equal(t, "X-Request-Id", canonicalHeaderKey(f[2].name))
		require.Equal(t, "a000010000000001", string(f[2].val))
	})

	t.Run("HEAD ignores Content-Length for bodyLen", func(t *testing.T) {
		raw := []byte("HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nContent-Type: text/plain\r\n\r\n")
		p, _, ok := parseOriginResponseHeader(raw, true, nil)
		require.True(t, ok)
		require.Equal(t, 200, p.statusCode)
		require.Equal(t, int64(0), p.bodyLen)
		require.False(t, p.hasDate)
	})

	t.Run("204 and 304 without Content-Length", func(t *testing.T) {
		for _, code := range []int{204, 304} {
			raw := []byte("HTTP/1.1 " + strconv.Itoa(code) + " \r\nDate: Sun, 20 Dec 2026 20:00:00 GMT\r\n\r\n")
			p, _, ok := parseOriginResponseHeader(raw, false, nil)
			require.True(t, ok)
			require.Equal(t, code, p.statusCode)
			require.Equal(t, int64(0), p.bodyLen)
		}
	})

	t.Run("multiple Set-Cookie", func(t *testing.T) {
		raw := []byte("HTTP/1.1 201 Created\r\n" +
			"content-length: 5\r\n" +
			"Set-Cookie: a=1\r\n" +
			"Set-Cookie: b=2\r\n\r\nhello")
		p, f, ok := parseOriginResponseHeader(raw, false, fields)
		require.True(t, ok)
		require.Equal(t, 201, p.statusCode)
		require.Equal(t, int64(5), p.bodyLen)
		require.Len(t, f, 3)
	})
}

func TestParseOriginResponseHeaderDropsConnectionKeepAlive(t *testing.T) {
	for _, v := range []string{"keep-alive", "Keep-Alive", " keep-alive ,KEEP-ALIVE", "keep-alive,"} {
		raw := []byte("HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 3\r\nConnection: " + v + "\r\nETag: \"x\"\r\n\r\nabc")
		p, f, ok := parseOriginResponseHeader(raw, false, make([]rawHeaderField, 0, 8))
		require.True(t, ok, v)
		require.Equal(t, int64(3), p.bodyLen)
		require.Len(t, f, 3, "Connection must not be collected")
		for _, fld := range f {
			require.NotEqual(t, "Connection", canonicalHeaderKey(fld.name))
		}
		require.Equal(t, "Connection: "+v+"\r\n", string(raw[p.skipStart:p.skipEnd]))
	}
	for _, v := range []string{"", ",", "close", "keep-alive, close", "keep-alive, X-Secret", "keepalive"} {
		raw := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: " + v + "\r\n\r\n")
		_, _, ok := parseOriginResponseHeader(raw, false, nil)
		require.False(t, ok, "%q", v)
	}
	raw := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\nConnection: keep-alive\r\n\r\n")
	_, _, ok := parseOriginResponseHeader(raw, false, nil)
	require.False(t, ok, "a repeated Connection header takes the full path")
}

func TestParseOriginResponseHeaderRejectsUnsafeOrComplex(t *testing.T) {
	cases := map[string]struct {
		raw    string
		isHEAD bool
	}{
		"100 continue":             {raw: "HTTP/1.1 100 Continue\r\n\r\n"},
		"101 switching":            {raw: "HTTP/1.1 101 Switching Protocols\r\n\r\n"},
		"103 early hints":          {raw: "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n"},
		"http 1.0":                 {raw: "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"},
		"missing content-length":   {raw: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"},
		"chunked":                  {raw: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"},
		"connection close":         {raw: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"},
		"connection custom":        {raw: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: X-Secret\r\n\r\n"},
		"keep-alive":               {raw: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nKeep-Alive: timeout=5\r\n\r\n"},
		"upgrade":                  {raw: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nUpgrade: h2c\r\n\r\n"},
		"trailer":                  {raw: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTrailer: X-End\r\n\r\n"},
		"te":                       {raw: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTe: trailers\r\n\r\n"},
		"proxy-connection":         {raw: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nProxy-Connection: keep-alive\r\n\r\n"},
		"proxy-authenticate":       {raw: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nProxy-Authenticate: Basic\r\n\r\n"},
		"proxy-authorization":      {raw: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nProxy-Authorization: Basic x\r\n\r\n"},
		"sse":                      {raw: "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/event-stream\r\n\r\n"},
		"sse with params":          {raw: "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: TEXT/EVENT-STREAM ; charset=utf-8\r\n\r\n"},
		"conflicting cl":           {raw: "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\n"},
		"bad cl":                   {raw: "HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n"},
		"negative cl":              {raw: "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n"},
		"comma cl":                 {raw: "HTTP/1.1 200 OK\r\nContent-Length: 4, 4\r\n\r\n"},
		"overflow cl":              {raw: "HTTP/1.1 200 OK\r\nContent-Length: 9999999999999999999\r\n\r\n"},
		"204 nonzero cl":           {raw: "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n"},
		"obs-fold":                 {raw: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-A: 1\r\n 2\r\n\r\n"},
		"space before colon":       {raw: "HTTP/1.1 200 OK\r\nContent-Length : 0\r\n\r\n"},
		"bare lf":                  {raw: "HTTP/1.1 200 OK\nContent-Length: 0\n\n"},
		"control char in val":      {raw: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Bad: a\x00b\r\n\r\n"},
		"del char in val":          {raw: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Bad: a\x7fb\r\n\r\n"},
		"incomplete header block":  {raw: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"},
		"missing space after code": {raw: "HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, ok := parseOriginResponseHeader([]byte(tc.raw), tc.isHEAD, nil)
			require.False(t, ok)
		})
	}

	t.Run("field count exceeds capacity", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n")
		for i := range 33 {
			sb.WriteString("X-H-")
			sb.WriteString(strconv.Itoa(i))
			sb.WriteString(": v\r\n")
		}
		sb.WriteString("\r\n")
		fields := make([]rawHeaderField, 0, 32)
		_, _, ok := parseOriginResponseHeader([]byte(sb.String()), false, fields)
		require.False(t, ok)
	})
}

func TestParseAndStageOriginReq(t *testing.T) {
	fwd := []byte("X-Forwarded-For: 192.0.2.9\r\nX-Original-Remote-Ip: 192.0.2.9\r\nX-Forwarded-Proto: https\r\n\r\n")
	wantFwd := "X-Forwarded-Host: edge.test\r\n" + string(fwd)

	t.Run("valid GET strips spoofed forwarding headers and trims OWS", func(t *testing.T) {
		h := &directH1Conn{originReqBuf: make([]byte, 0, 1024)}
		raw := []byte("GET /item%2F42?cursor=abc HTTP/1.1\r\n" +
			"host:  edge.test \t\r\n" +
			"User-Agent: proxybench\r\n" +
			"Accept-Encoding: identity\r\n" +
			"X-Forwarded-Proto: http\r\n" +
			"x-original-remote-ip: 10.0.0.1\r\n" +
			"X-Forwarded-For: 10.0.0.1\r\n" +
			"X_Real.IP: 10.0.0.1\r\n" +
			"X-Custom:   val  \r\n\r\n")
		method, isHEAD, ok := h.parseAndStageOriginReq(raw, fwd, false)
		require.True(t, ok)
		require.Equal(t, "GET", method)
		require.False(t, isHEAD)
		want := "GET /item%2F42?cursor=abc HTTP/1.1\r\n" +
			"Host: edge.test\r\n" +
			"User-Agent: proxybench\r\n" +
			"Accept-Encoding: identity\r\n" +
			"X-Custom: val\r\n" +
			wantFwd
		require.Equal(t, want, string(h.originReqBuf))
	})

	t.Run("valid HEAD without Accept-Encoding", func(t *testing.T) {
		h := &directH1Conn{originReqBuf: make([]byte, 0, 1024)}
		raw := []byte("HEAD /health HTTP/1.1\r\nHost: edge.test\r\n\r\n")
		method, isHEAD, ok := h.parseAndStageOriginReq(raw, fwd, false)
		require.True(t, ok)
		require.Equal(t, "HEAD", method)
		require.True(t, isHEAD)
	})

	t.Run("GET without Accept-Encoding asks for gzip", func(t *testing.T) {
		h := &directH1Conn{originReqBuf: make([]byte, 0, 1024)}
		_, _, ok := h.parseAndStageOriginReq([]byte("GET / HTTP/1.1\r\nHost: edge.test\r\n\r\n"), fwd, false)
		require.True(t, ok)
		require.True(t, h.addedGzip)
		require.Equal(t, "GET / HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: gzip\r\n"+wantFwd, string(h.originReqBuf))

		// Not for ranges, and the flag must not leak from the last request.
		_, _, ok = h.parseAndStageOriginReq([]byte("GET / HTTP/1.1\r\nHost: edge.test\r\nRange: bytes=0-1\r\n\r\n"), fwd, false)
		require.True(t, ok)
		require.False(t, h.addedGzip)
		require.NotContains(t, string(h.originReqBuf), "gzip")
	})

	t.Run("a trusted proxy's forwarding headers are left to net/http", func(t *testing.T) {
		for header, want := range map[string]bool{
			"X-Forwarded-For": false, "x-real-ip": false, "Forwarded": false, "X_Real_IP": true, "X-Other": true,
		} {
			h := &directH1Conn{originReqBuf: make([]byte, 0, 1024), trusted: true}
			_, _, ok := h.parseAndStageOriginReq([]byte("GET / HTTP/1.1\r\nHost: edge.test\r\n"+header+": 1.2.3.4\r\n\r\n"), fwd, false)
			require.Equal(t, want, ok, header)
		}
	})

	rejects := map[string]string{
		"POST":                "POST / HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: identity\r\n\r\n",
		"HTTP/1.0":            "GET / HTTP/1.0\r\nHost: edge.test\r\nAccept-Encoding: identity\r\n\r\n",
		"absolute URI":        "GET http://edge.test/ HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: identity\r\n\r\n",
		"fragment in URI":     "GET /a#b HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: identity\r\n\r\n",
		"bad percent escape":  "GET /a%ZZ HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: identity\r\n\r\n",
		"missing Host":        "GET / HTTP/1.1\r\nAccept-Encoding: identity\r\n\r\n",
		"duplicate Host":      "GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\nAccept-Encoding: identity\r\n\r\n",
		"invalid Host":        "GET / HTTP/1.1\r\nHost: bad host\r\nAccept-Encoding: identity\r\n\r\n",
		"ipv6 zone Host":      "GET / HTTP/1.1\r\nHost: [fe80::1%eth0]\r\nAccept-Encoding: identity\r\n\r\n",
		"Content-Length":      "GET / HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: identity\r\nContent-Length: 0\r\n\r\n",
		"Transfer-Encoding":   "GET / HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: identity\r\nTransfer-Encoding: chunked\r\n\r\n",
		"Connection close":    "GET / HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
		"Upgrade":             "GET / HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: identity\r\nUpgrade: websocket\r\n\r\n",
		"Expect":              "GET / HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: identity\r\nExpect: 100-continue\r\n\r\n",
		"501 fields":          "GET / HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: identity\r\n" + strings.Repeat("a:\r\n", 499) + "\r\n",
		"empty Accept-Enc":    "GET / HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: \r\n\r\n",
		"space before colon":  "GET / HTTP/1.1\r\nHost : edge.test\r\nAccept-Encoding: identity\r\n\r\n",
		"obs-fold":            "GET / HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: identity\r\n cont\r\n\r\n",
		"control char in val": "GET / HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: identity\r\nX-A: a\x00b\r\n\r\n",
		"bare LF":             "GET / HTTP/1.1\nHost: edge.test\nAccept-Encoding: identity\n\n",
	}

	for name, raw := range rejects {
		t.Run("reject "+name, func(t *testing.T) {
			h := &directH1Conn{originReqBuf: make([]byte, 0, 1024)}
			_, _, ok := h.parseAndStageOriginReq([]byte(raw), fwd, false)
			require.False(t, ok)
		})
	}
}

func BenchmarkDirectWireParsers(b *testing.B) {
	reqRaw := []byte("GET /item/a000010000000001?cursor=f17cc0b727220a94 HTTP/1.1\r\n" +
		"Host: edge.test\r\nUser-Agent: proxybench\r\nAccept-Encoding: identity\r\n\r\n")
	fwd := []byte("X-Forwarded-For: 127.0.0.1\r\nX-Original-Remote-Ip: 127.0.0.1\r\nX-Forwarded-Proto: https\r\n\r\n")
	respRaw := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1024\r\n" +
		"X-Request-Id: a000010000000001\r\nDate: Sun, 20 Dec 2026 20:00:00 GMT\r\n\r\n" +
		strings.Repeat("x", 1024))

	b.Run("request-stage", func(b *testing.B) {
		h := &directH1Conn{originReqBuf: make([]byte, 0, 1024)}
		b.ReportAllocs()
		for b.Loop() {
			_, _, ok := h.parseAndStageOriginReq(reqRaw, fwd, false)
			if !ok {
				b.Fatal("expected eligible")
			}
		}
	})

	b.Run("response-scan-only", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _, ok := parseOriginResponseHeader(respRaw, false, nil)
			if !ok {
				b.Fatal("expected parsed")
			}
		}
	})

	b.Run("response-with-fields", func(b *testing.B) {
		fields := make([]rawHeaderField, 0, 32)
		b.ReportAllocs()
		for b.Loop() {
			_, fields, ok := parseOriginResponseHeader(respRaw, false, fields)
			if !ok || len(fields) != 4 {
				b.Fatal("expected 4 fields")
			}
		}
	})
}
