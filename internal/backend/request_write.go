package backend

import (
	"bufio"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"sync"

	"golang.org/x/net/http/httpguts"
)

// Request.Write handles these fields separately from the ordinary headers.
// A bodyless GET or HEAD needs no transfer framing.
var originHeaderExclusions = map[string]bool{
	"Host": true, "User-Agent": true, "Content-Length": true,
	"Transfer-Encoding": true, "Trailer": true,
}

type headerKV struct {
	key    string
	values []string
}

var headerKVPool = sync.Pool{New: func() any {
	s := make([]headerKV, 0, 32)
	return &s
}}

// writeOriginRequest avoids formatting and a transfer writer for a simple
// request. Keep net/http's header ordering, validation and whitespace rules.
func writeOriginRequest(w *bufio.Writer, r *http.Request) error {
	p := headerKVPool.Get().(*[]headerKV)
	err := writeOriginRequestWithScratch(w, r, (*p)[:0])
	clear(*p)
	headerKVPool.Put(p)
	return err
}

func writeOriginRequestWithScratch(w *bufio.Writer, r *http.Request, kvs []headerKV) error {
	// Leave transfer framing, IDNA conversion, IPv6 zones, default user
	// agents and trace callbacks to the standard writer.
	agents, explicit := r.Header["User-Agent"]
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) ||
		r.Body != nil || r.ContentLength != 0 || r.Close || r.TransferEncoding != nil || r.Trailer != nil ||
		!explicit || r.URL == nil || r.URL.Opaque != "" || !validFastHostString(r.Host) ||
		httptrace.ContextClientTrace(r.Context()) != nil {
		return r.Write(w)
	}

	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	hasQuery := r.URL.ForceQuery || r.URL.RawQuery != ""
	if !validRequestURIPart(path) || (hasQuery && !validRequestURIPart(r.URL.RawQuery)) {
		return r.Write(w)
	}
	var agent string
	if len(agents) > 0 {
		agent = agents[0]
	}
	if !httpguts.ValidHeaderFieldValue(agent) {
		return r.Write(w)
	}
	const hostPrefix = " HTTP/1.1\r\nHost: "
	const agentPrefix = "\r\nUser-Agent: "
	uriLen := len(path)
	if hasQuery {
		uriLen += 1 + len(r.URL.RawQuery)
	}
	size := len(r.Method) + 1 + uriLen + len(hostPrefix) + len(r.Host) + len(agentPrefix) + len(agent) + 2
	if size > w.Available() {
		return r.Write(w)
	}

	// Only commit to the buffered writer after all fallback checks.
	buf := append(w.AvailableBuffer(), r.Method...)
	buf = append(buf, ' ')
	buf = append(buf, path...)
	if hasQuery {
		buf = append(buf, '?')
		buf = append(buf, r.URL.RawQuery...)
	}
	buf = append(buf, hostPrefix...)
	buf = append(buf, r.Host...)
	if agent != "" {
		buf = append(buf, agentPrefix...)
		buf = append(buf, textproto.TrimString(agent)...)
	}
	buf = append(buf, '\r', '\n')

	// Fast sorted header serialization directly into buf (avoids net/http's
	// Header.WriteSubset / sortedKeyValues stack growth on HTTP/2 goroutines).
	if len(r.Header) <= cap(kvs) {
		kvs = kvs[:0]
		for k, vv := range r.Header {
			if isOriginExcluded(k) || !validHeaderNameString(k) {
				continue
			}
			kvs = append(kvs, headerKV{key: k, values: vv})
		}
		sortHeaderKVs(kvs)
		if appended, ok := appendSortedHeaders(buf, kvs); ok {
			_, err := w.Write(appended)
			return err
		}
	}

	if _, err := w.Write(buf); err != nil {
		return err
	}
	if err := r.Header.WriteSubset(w, originHeaderExclusions); err != nil {
		return err
	}
	_, err := w.WriteString("\r\n")
	return err
}

// writeBodylessOriginRequest serializes an incoming client request directly to
// the origin buffered writer without mutating or copying r.Header.
func writeBodylessOriginRequest(w *bufio.Writer, r *http.Request, ip string, kvs []headerKV, fwdVals *[3]string) (bool, error) {
	if r.URL == nil || r.URL.Opaque != "" || !validFastHostString(r.Host) {
		return false, nil
	}
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	hasQuery := r.URL.ForceQuery || r.URL.RawQuery != ""
	if !validRequestURIPart(path) || (hasQuery && !validRequestURIPart(r.URL.RawQuery)) {
		return false, nil
	}
	var agent string
	if agents := r.Header["User-Agent"]; len(agents) > 0 {
		agent = agents[0]
		if !httpguts.ValidHeaderFieldValue(agent) {
			return false, nil
		}
	}

	// Need room for incoming headers plus the 5 synthesized forwarding headers.
	if len(r.Header)+5 > cap(kvs) {
		return false, nil
	}
	const hostPrefix = " HTTP/1.1\r\nHost: "
	const agentPrefix = "\r\nUser-Agent: "
	uriLen := len(path)
	if hasQuery {
		uriLen += 1 + len(r.URL.RawQuery)
	}
	baseSize := len(r.Method) + 1 + uriLen + len(hostPrefix) + len(r.Host) + len(agentPrefix) + len(agent) + 2
	if baseSize > w.Available() {
		return false, nil
	}

	kvs = kvs[:0]
	for k, vv := range r.Header {
		if found, _ := forwardingHeader(k); found || isOriginExcluded(k) || !validHeaderNameString(k) ||
			k == "Connection" || k == "Keep-Alive" {
			continue
		}
		kvs = append(kvs, headerKV{key: k, values: vv})
	}
	*fwdVals = [3]string{ip, r.Host, "https"}
	kvs = append(kvs,
		headerKV{key: "X-Forwarded-For", values: fwdVals[0:1:1]},
		headerKV{key: "X-Forwarded-Host", values: fwdVals[1:2:2]},
		headerKV{key: "X-Forwarded-Proto", values: fwdVals[2:3:3]},
		headerKV{key: "X-Original-Remote-Ip", values: fwdVals[0:1:1]},
		headerKV{key: "X-Real-Ip", values: fwdVals[0:1:1]},
	)
	sortHeaderKVs(kvs)

	buf := append(w.AvailableBuffer(), r.Method...)
	buf = append(buf, ' ')
	buf = append(buf, path...)
	if hasQuery {
		buf = append(buf, '?')
		buf = append(buf, r.URL.RawQuery...)
	}
	buf = append(buf, hostPrefix...)
	buf = append(buf, r.Host...)
	if agent != "" {
		buf = append(buf, agentPrefix...)
		buf = append(buf, trimOWSString(agent)...)
	}
	buf = append(buf, '\r', '\n')

	appended, ok := appendSortedHeaders(buf, kvs)
	if !ok {
		return false, nil
	}
	_, err := w.Write(appended)
	return true, err
}

func validRequestURIPart(s string) bool {
	for i := range len(s) {
		if s[i] <= ' ' || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func isOriginExcluded(k string) bool {
	switch k {
	case "Host", "User-Agent", "Content-Length", "Transfer-Encoding", "Trailer":
		return true
	}
	return false
}

func sortHeaderKVs(kvs []headerKV) {
	for i := 1; i < len(kvs); i++ {
		cur := kvs[i]
		j := i - 1
		for j >= 0 && cur.key < kvs[j].key {
			kvs[j+1] = kvs[j]
			j--
		}
		kvs[j+1] = cur
	}
}

func appendSortedHeaders(buf []byte, kvs []headerKV) ([]byte, bool) {
	limit := cap(buf)
	for _, kv := range kvs {
		for _, v := range kv.values {
			hasNewline := strings.IndexByte(v, '\r') >= 0 || strings.IndexByte(v, '\n') >= 0
			if !hasNewline {
				v = trimOWSString(v)
			}
			need := len(kv.key) + 2 + len(v) + 2
			if len(buf)+need+2 > limit {
				return nil, false
			}
			buf = append(buf, kv.key...)
			buf = append(buf, ':', ' ')
			if !hasNewline {
				buf = append(buf, v...)
			} else {
				// Replace CR/LF with space, then trim OWS (matching Header.writeSubset).
				start := len(buf)
				for i := range len(v) {
					c := v[i]
					if c == '\r' || c == '\n' {
						c = ' '
					}
					buf = append(buf, c)
				}
				trimmed := trimOWSBytes(buf[start:])
				n := copy(buf[start:], trimmed)
				buf = buf[:start+n]
			}
			buf = append(buf, '\r', '\n')
		}
	}
	if len(buf)+2 > limit {
		return nil, false
	}
	buf = append(buf, '\r', '\n')
	return buf, true
}
