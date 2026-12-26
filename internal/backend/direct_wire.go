package backend

import (
	"bytes"
	"net/http"
	"net/textproto"
	"sync/atomic"
	"time"
)

var wireCRLFCRLF = []byte("\r\n\r\n")

// RFC 9110 section 5.6.2 token characters (tchar).
var validTokenByte = [256]bool{
	'!': true, '#': true, '$': true, '%': true, '&': true, '\'': true, '*': true,
	'+': true, '-': true, '.': true, '^': true, '_': true, '`': true, '|': true, '~': true,
	'0': true, '1': true, '2': true, '3': true, '4': true,
	'5': true, '6': true, '7': true, '8': true, '9': true,
	'A': true, 'B': true, 'C': true, 'D': true, 'E': true, 'F': true, 'G': true,
	'H': true, 'I': true, 'J': true, 'K': true, 'L': true, 'M': true, 'N': true,
	'O': true, 'P': true, 'Q': true, 'R': true, 'S': true, 'T': true, 'U': true,
	'V': true, 'W': true, 'X': true, 'Y': true, 'Z': true,
	'a': true, 'b': true, 'c': true, 'd': true, 'e': true, 'f': true, 'g': true,
	'h': true, 'i': true, 'j': true, 'k': true, 'l': true, 'm': true, 'n': true,
	'o': true, 'p': true, 'q': true, 'r': true, 's': true, 't': true, 'u': true,
	'v': true, 'w': true, 'x': true, 'y': true, 'z': true,
}

// Strict subset of httpguts.ValidHostHeader excluding '%' so IPv6 zones and
// percent-encoded hosts always fall back to net/http.
var validFastHostByte = [256]bool{
	'0': true, '1': true, '2': true, '3': true, '4': true,
	'5': true, '6': true, '7': true, '8': true, '9': true,
	'a': true, 'b': true, 'c': true, 'd': true, 'e': true, 'f': true, 'g': true,
	'h': true, 'i': true, 'j': true, 'k': true, 'l': true, 'm': true, 'n': true,
	'o': true, 'p': true, 'q': true, 'r': true, 's': true, 't': true, 'u': true,
	'v': true, 'w': true, 'x': true, 'y': true, 'z': true,
	'A': true, 'B': true, 'C': true, 'D': true, 'E': true, 'F': true, 'G': true,
	'H': true, 'I': true, 'J': true, 'K': true, 'L': true, 'M': true, 'N': true,
	'O': true, 'P': true, 'Q': true, 'R': true, 'S': true, 'T': true, 'U': true,
	'V': true, 'W': true, 'X': true, 'Y': true, 'Z': true,
	'!': true, '$': true, '&': true, '(': true, ')': true, '*': true, '+': true,
	',': true, '-': true, '.': true, ':': true, ';': true, '=': true, '[': true,
	'\'': true, ']': true, '_': true, '~': true,
}

func validHeaderNameBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !validTokenByte[c] {
			return false
		}
	}
	return true
}

func validHeaderNameString(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := range len(s) {
		if !validTokenByte[s[i]] {
			return false
		}
	}
	return true
}

func validHeaderValueBytes(b []byte) bool {
	for _, c := range b {
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

func validFastHostBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !validFastHostByte[c] {
			return false
		}
	}
	return true
}

func validFastHostString(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := range len(s) {
		if !validFastHostByte[s[i]] {
			return false
		}
	}
	return true
}

// equalFoldLower compares an ASCII byte slice against a lowercase ASCII literal.
func equalFoldLower(b []byte, lower string) bool {
	if len(b) != len(lower) {
		return false
	}
	for i := range len(lower) {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

func trimOWSBytes(b []byte) []byte {
	start := 0
	for start < len(b) && (b[start] == ' ' || b[start] == '\t') {
		start++
	}
	end := len(b)
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t') {
		end--
	}
	return b[start:end]
}

func trimOWSString(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	return s[start:end]
}

// parseDecimalInt64 parses a strict non-negative ASCII decimal integer up to 18 digits.
func parseDecimalInt64(b []byte) (int64, bool) {
	if len(b) == 0 || len(b) > 18 {
		return 0, false
	}
	var n int64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	return n, true
}

type rawHeaderField struct {
	name []byte
	val  []byte
}

type parsedRespHeader struct {
	statusCode   int
	headerEnd    int   // index of "\r\n\r\n" in the input slice
	headersStart int   // byte offset of the first header line (right after status line CRLF)
	bodyLen      int64 // exact body bytes to read from origin (>= 0)
	hasDate      bool
	gzip         bool // Content-Encoding is gzip
	// skipStart:skipEnd is a line (with its CRLF) that must not be forwarded:
	// "Connection: keep-alive", or "Content-Length: 0" with status 204. Both
	// are 0 when there is none.
	skipStart, skipEnd int
}

func findCRLF(b []byte) int {
	nl := bytes.IndexByte(b, '\n')
	if nl <= 0 || b[nl-1] != '\r' {
		return -1
	}
	return nl - 1
}

// onlyKeepAliveTokens reports whether a Connection value is a non-empty
// comma-separated list whose every element is "keep-alive" (any case).
func onlyKeepAliveTokens(v []byte) bool {
	seen := false
	for len(v) > 0 {
		i := bytes.IndexByte(v, ',')
		tok := v
		if i >= 0 {
			tok, v = v[:i], v[i+1:]
		} else {
			v = nil
		}
		tok = trimOWSBytes(tok)
		if len(tok) == 0 {
			continue
		}
		if !equalFoldLower(tok, "keep-alive") {
			return false
		}
		seen = true
	}
	return seen
}

// parseOriginResponseHeader validates a complete buffered HTTP/1.1 response header block
// without allocating. Any unusual status, framing, hop-by-hop header, SSE stream or syntax
// deviation returns ok=false so the caller falls back to http.ReadResponse untouched.
func parseOriginResponseHeader(buf []byte, isHEAD bool, fields []rawHeaderField) (parsedRespHeader, []rawHeaderField, bool) {
	end := bytes.Index(buf, wireCRLFCRLF)
	if end < 0 {
		return parsedRespHeader{}, fields, false
	}
	lineEnd := findCRLF(buf[:end+2])
	// Require strict "HTTP/1.1 NNN ..." status line with space after status code.
	if lineEnd < 13 ||
		buf[0] != 'H' || buf[1] != 'T' || buf[2] != 'T' || buf[3] != 'P' ||
		buf[4] != '/' || buf[5] != '1' || buf[6] != '.' || buf[7] != '1' ||
		buf[8] != ' ' || buf[12] != ' ' {
		return parsedRespHeader{}, fields, false
	}
	d0, d1, d2 := buf[9], buf[10], buf[11]
	if d0 < '0' || d0 > '9' || d1 < '0' || d1 > '9' || d2 < '0' || d2 > '9' {
		return parsedRespHeader{}, fields, false
	}
	code := int(d0-'0')*100 + int(d1-'0')*10 + int(d2-'0')
	if code < 200 {
		return parsedRespHeader{}, fields, false
	}
	if !validHeaderValueBytes(buf[13:lineEnd]) {
		return parsedRespHeader{}, fields, false
	}

	headersStart := lineEnd + 2
	headersLimit := end + 2
	var hasContentLength bool
	var contentLength int64
	var hasDate, gzip bool
	var skipStart, skipEnd int
	collect := fields != nil
	if collect {
		fields = fields[:0]
	}

	for pos := headersStart; pos < headersLimit; {
		rel := findCRLF(buf[pos:headersLimit])
		if rel <= 0 {
			return parsedRespHeader{}, fields, false
		}
		lineStart := pos
		line := buf[pos : pos+rel]
		pos += rel + 2

		if line[0] == ' ' || line[0] == '\t' {
			return parsedRespHeader{}, fields, false
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			return parsedRespHeader{}, fields, false
		}
		name := line[:colon]
		if !validHeaderNameBytes(name) {
			return parsedRespHeader{}, fields, false
		}
		val := trimOWSBytes(line[colon+1:])
		if !validHeaderValueBytes(val) {
			return parsedRespHeader{}, fields, false
		}

		switch len(name) {
		case 2:
			if equalFoldLower(name, "te") {
				return parsedRespHeader{}, fields, false
			}
		case 4:
			if equalFoldLower(name, "date") {
				hasDate = true
			}
		case 7:
			if equalFoldLower(name, "trailer") || equalFoldLower(name, "upgrade") {
				return parsedRespHeader{}, fields, false
			}
		case 10:
			if equalFoldLower(name, "connection") {
				// Most HTTP/1.1 servers (nginx, Apache, ...) send
				// "Connection: keep-alive" on every persistent response.
				// It only restates the HTTP/1.1 default and nominates no
				// other header, so drop it the way ReverseProxy would.
				// Any other token (close, or a header to strip) needs the
				// full path.
				if skipEnd != 0 || !onlyKeepAliveTokens(val) {
					return parsedRespHeader{}, fields, false
				}
				skipStart, skipEnd = lineStart, pos
				continue
			}
			if equalFoldLower(name, "keep-alive") {
				return parsedRespHeader{}, fields, false
			}
		case 12:
			if equalFoldLower(name, "content-type") {
				ct := val
				if semi := bytes.IndexByte(ct, ';'); semi >= 0 {
					ct = ct[:semi]
				}
				if equalFoldLower(trimOWSBytes(ct), "text/event-stream") {
					return parsedRespHeader{}, fields, false
				}
			}
		case 14:
			if equalFoldLower(name, "content-length") {
				n, ok := parseDecimalInt64(val)
				if !ok {
					return parsedRespHeader{}, fields, false
				}
				if hasContentLength {
					// net/http merges equal repeats into one field and
					// rejects the rest. Strict HTTP/2 clients (nghttp2,
					// and so curl) refuse a repeated content-length.
					return parsedRespHeader{}, fields, false
				}
				hasContentLength = true
				contentLength = n
				if code == http.StatusNoContent {
					if skipEnd != 0 || n != 0 {
						return parsedRespHeader{}, fields, false
					}
					skipStart, skipEnd = lineStart, pos
					continue
				}
			}
		case 16:
			if equalFoldLower(name, "proxy-connection") {
				return parsedRespHeader{}, fields, false
			}
			if equalFoldLower(name, "content-encoding") && equalFoldLower(val, "gzip") {
				gzip = true
			}
		case 17:
			if equalFoldLower(name, "transfer-encoding") {
				return parsedRespHeader{}, fields, false
			}
		case 18:
			if equalFoldLower(name, "proxy-authenticate") {
				return parsedRespHeader{}, fields, false
			}
		case 19:
			if equalFoldLower(name, "proxy-authorization") {
				return parsedRespHeader{}, fields, false
			}
		}

		if collect {
			if len(fields) == cap(fields) {
				return parsedRespHeader{}, fields, false
			}
			fields = append(fields, rawHeaderField{name: name, val: val})
		}
	}

	var bodyLen int64
	switch {
	case isHEAD:
		bodyLen = 0
	case code == http.StatusNoContent || code == http.StatusNotModified:
		if hasContentLength && contentLength > 0 {
			return parsedRespHeader{}, fields, false
		}
		bodyLen = 0
	default:
		if !hasContentLength {
			return parsedRespHeader{}, fields, false
		}
		bodyLen = contentLength
	}

	return parsedRespHeader{
		statusCode:   code,
		headerEnd:    end,
		headersStart: headersStart,
		bodyLen:      bodyLen,
		hasDate:      hasDate,
		skipStart:    skipStart,
		skipEnd:      skipEnd,
		gzip:         gzip,
	}, fields, true
}

// canonicalHeaderKey maps common HTTP response header names to compile-time
// canonical strings with zero allocations.
func canonicalHeaderKey(name []byte) string {
	switch len(name) {
	case 3:
		if equalFoldLower(name, "age") {
			return "Age"
		}
		if equalFoldLower(name, "via") {
			return "Via"
		}
	case 4:
		if equalFoldLower(name, "date") {
			return "Date"
		}
		if equalFoldLower(name, "etag") {
			return "Etag"
		}
		if equalFoldLower(name, "vary") {
			return "Vary"
		}
	case 5:
		if equalFoldLower(name, "allow") {
			return "Allow"
		}
	case 6:
		if equalFoldLower(name, "server") {
			return "Server"
		}
		if equalFoldLower(name, "pragma") {
			return "Pragma"
		}
	case 7:
		if equalFoldLower(name, "expires") {
			return "Expires"
		}
		if equalFoldLower(name, "alt-svc") {
			return "Alt-Svc"
		}
	case 8:
		if equalFoldLower(name, "location") {
			return "Location"
		}
	case 10:
		if equalFoldLower(name, "set-cookie") {
			return "Set-Cookie"
		}
	case 12:
		if equalFoldLower(name, "content-type") {
			return "Content-Type"
		}
		if equalFoldLower(name, "x-request-id") {
			return "X-Request-Id"
		}
	case 13:
		if equalFoldLower(name, "cache-control") {
			return "Cache-Control"
		}
		if equalFoldLower(name, "last-modified") {
			return "Last-Modified"
		}
		if equalFoldLower(name, "accept-ranges") {
			return "Accept-Ranges"
		}
	case 14:
		if equalFoldLower(name, "content-length") {
			return "Content-Length"
		}
	case 15:
		if equalFoldLower(name, "x-frame-options") {
			return "X-Frame-Options"
		}
		if equalFoldLower(name, "referrer-policy") {
			return "Referrer-Policy"
		}
	case 16:
		if equalFoldLower(name, "content-encoding") {
			return "Content-Encoding"
		}
		if equalFoldLower(name, "content-language") {
			return "Content-Language"
		}
		if equalFoldLower(name, "content-location") {
			return "Content-Location"
		}
	case 22:
		if equalFoldLower(name, "x-content-type-options") {
			return "X-Content-Type-Options"
		}
	case 25:
		if equalFoldLower(name, "strict-transport-security") {
			return "Strict-Transport-Security"
		}
	case 27:
		if equalFoldLower(name, "access-control-allow-origin") {
			return "Access-Control-Allow-Origin"
		}
	}
	return textproto.CanonicalMIMEHeaderKey(string(name))
}

var lastOriginDate atomic.Pointer[string]

// internHeaderValue avoids string allocation for common immutable response values.
func internHeaderValue(key string, val []byte) string {
	switch key {
	case "Date":
		if len(val) == 29 {
			if p := lastOriginDate.Load(); p != nil && *p == string(val) {
				return *p
			}
			s := string(val)
			lastOriginDate.Store(&s)
			return s
		}
	case "Content-Type":
		switch string(val) {
		case "application/octet-stream":
			return "application/octet-stream"
		case "application/json":
			return "application/json"
		case "text/plain; charset=utf-8":
			return "text/plain; charset=utf-8"
		case "text/plain":
			return "text/plain"
		case "text/html; charset=utf-8":
			return "text/html; charset=utf-8"
		}
	case "Content-Length":
		switch string(val) {
		case "0":
			return "0"
		case "1024":
			return "1024"
		case "65536":
			return "65536"
		}
	case "Cache-Control":
		switch string(val) {
		case "no-cache":
			return "no-cache"
		case "no-store":
			return "no-store"
		}
	case "Accept-Ranges":
		if string(val) == "bytes" {
			return "bytes"
		}
	}
	return string(val)
}

type cachedDate struct {
	sec  int64
	line [37]byte // "Date: Mon, 02 Jan 2006 15:04:05 GMT\r\n"
}

var dateHeaderCache atomic.Pointer[cachedDate]

// cachedDateHeader returns a preformatted HTTP Date header line updated at most
// once per second without per-request allocations.
func cachedDateHeader() []byte {
	now := time.Now().Unix()
	if cur := dateHeaderCache.Load(); cur != nil && cur.sec == now {
		return cur.line[:]
	}
	next := &cachedDate{sec: now}
	b := next.line[:0]
	b = append(b, "Date: "...)
	b = time.Unix(now, 0).UTC().AppendFormat(b, http.TimeFormat)
	b = append(b, '\r', '\n')
	if len(b) != len(next.line) {
		return b
	}
	dateHeaderCache.Store(next)
	return next.line[:]
}
