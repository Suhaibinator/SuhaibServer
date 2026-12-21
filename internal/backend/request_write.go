package backend

import (
	"bufio"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// Request.Write handles these fields separately from the ordinary headers.
// A bodyless GET or HEAD needs no transfer framing.
var originHeaderExclusions = map[string]bool{
	"Host": true, "User-Agent": true, "Content-Length": true,
	"Transfer-Encoding": true, "Trailer": true,
}

// writeOriginRequest avoids formatting and a transfer writer for a simple
// request. Keep net/http's header ordering, validation and whitespace rules.
func writeOriginRequest(w *bufio.Writer, r *http.Request) error {
	// Leave transfer framing, IDNA conversion, IPv6 zones, default user
	// agents and trace callbacks to the standard writer.
	agents, explicit := r.Header["User-Agent"]
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) ||
		r.Body != nil || r.ContentLength != 0 || r.Close || r.TransferEncoding != nil || r.Trailer != nil ||
		!explicit || r.URL == nil || r.Host == "" || strings.Contains(r.Host, "%") ||
		!httpguts.ValidHostHeader(r.Host) || httptrace.ContextClientTrace(r.Context()) != nil {
		return r.Write(w)
	}

	uri := r.URL.RequestURI()
	for i := range len(uri) {
		if uri[i] <= ' ' || uri[i] == 0x7f {
			return r.Write(w)
		}
	}
	var agent string
	if len(agents) > 0 {
		agent = agents[0]
	}
	const hostPrefix = " HTTP/1.1\r\nHost: "
	const agentPrefix = "\r\nUser-Agent: "
	size := len(r.Method) + 1 + len(uri) + len(hostPrefix) + len(r.Host) + len(agentPrefix) + len(agent) + 2
	if size > w.Available() || !httpguts.ValidHeaderFieldValue(agent) {
		return r.Write(w)
	}

	// Only commit to the buffered writer after all fallback checks.
	buf := append(w.AvailableBuffer(), r.Method...)
	buf = append(buf, ' ')
	buf = append(buf, uri...)
	buf = append(buf, hostPrefix...)
	buf = append(buf, r.Host...)
	if agent != "" {
		buf = append(buf, agentPrefix...)
		buf = append(buf, textproto.TrimString(agent)...)
	}
	buf = append(buf, '\r', '\n')
	if _, err := w.Write(buf); err != nil {
		return err
	}
	if err := r.Header.WriteSubset(w, originHeaderExclusions); err != nil {
		return err
	}
	_, err := w.WriteString("\r\n")
	return err
}
