package backend

import "net/http"

// cleanOriginHeader prepares the header of an origin's response for the client.
//
// The servers of net/http and quic-go guess a missing Content-Type from the
// body unless it is set to nil. The origin may have left it out on purpose, and
// with "X-Content-Type-Options: nosniff" it tells browsers not to guess either.
//
// RFC 9110, section 8.6 forbids Content-Length with status 1xx and 204. Over
// HTTP/2 and HTTP/3, clients take one other than 0 for a broken response.
func cleanOriginHeader(h http.Header, status int) {
	if status < http.StatusOK || status == http.StatusNoContent {
		delete(h, "Content-Length")
	}
	if _, typed := h["Content-Type"]; !typed && status >= http.StatusOK {
		h["Content-Type"] = nil
	}
}

// originWriter applies cleanOriginHeader to what ReverseProxy writes. Setting
// Content-Type beforehand is not enough, because ReverseProxy clears the header
// after an informational response.
type originWriter struct {
	http.ResponseWriter
	head bool // whether it is the response to a HEAD request
}

func newOriginWriter(w http.ResponseWriter, r *http.Request) originWriter {
	return originWriter{w, r.Method == http.MethodHead}
}

func (w originWriter) WriteHeader(status int) {
	writeOriginHeader(w.ResponseWriter, status, w.head)
}

func writeOriginHeader(w http.ResponseWriter, status int, head bool) {
	h := w.Header()
	cleanOriginHeader(h, status)
	if _, known := h["Content-Length"]; head && !known && status >= http.StatusOK {
		// The origin does not say how long the body would be with GET. quic-go would
		// count the bytes of the missing body and send a length of 0.
		h["Content-Length"] = nil
	}
	if status < http.StatusOK && status != http.StatusSwitchingProtocols {
		// If the client resets its stream, WriteHeader of Go's HTTP/2 server returns
		// while the header is still in use. The next change would crash the process.
		// This key has no value to send, but makes the server use a copy.
		h["Transfer-Encoding"] = nil
		defer delete(h, "Transfer-Encoding")
	}
	w.WriteHeader(status)
}

// Unwrap lets http.ResponseController flush or hijack the original writer.
func (w originWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
