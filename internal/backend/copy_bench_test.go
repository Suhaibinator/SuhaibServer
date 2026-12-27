package backend

import (
	"bufio"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// Isolate the transfer of a parsed response to a client writer. The body is
// read through directBody as it is on a checked-out origin connection.
func BenchmarkDirectResponseCopy(b *testing.B) {
	for _, size := range []int{0, 128, 1024, 4096, 65536} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			payload := strings.Repeat("x", size)
			src := strings.NewReader(payload)
			body := &directBody{
				ReadCloser: io.NopCloser(src),
				c:          &directConn{bw: bufio.NewWriter(io.Discard)},
			}
			resp := &http.Response{
				StatusCode: http.StatusOK,
				Header: http.Header{
					"Content-Length": {strconv.Itoa(size)},
					"Content-Type":   {"text/plain; charset=utf-8"},
					"Date":           {"Sun, 06 Nov 1994 08:49:37 GMT"},
				},
				ContentLength: int64(size),
				Body:          body,
			}
			w := &streamDiscard{headers: make(http.Header)}
			s := &directRequest{w: w, r: &http.Request{}}
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for b.Loop() {
				src.Reset(payload)
				body.eof = false
				w.n = 0
				clear(w.headers)
				if err := s.writeResponse(resp); err != nil || w.n != size || !body.eof {
					b.Fatalf("copied %d/%d, eof=%v, err=%v", w.n, size, body.eof, err)
				}
			}
		})
	}
}
