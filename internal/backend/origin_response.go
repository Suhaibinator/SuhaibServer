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
type originWriter struct{ http.ResponseWriter }

func (w originWriter) WriteHeader(status int) {
	cleanOriginHeader(w.Header(), status)
	w.ResponseWriter.WriteHeader(status)
}

// Unwrap lets http.ResponseController flush or hijack the original writer.
func (w originWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
