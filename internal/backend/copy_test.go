package backend

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
)

func TestDirectResponseScratch(t *testing.T) {
	const capacity = 256
	for _, size := range []int{0, 1, capacity, capacity + 1, responseBufferSize + 1} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			bw := bufio.NewWriterSize(io.Discard, capacity)
			scratch := bw.AvailableBuffer()[:capacity]
			copy(scratch, bytes.Repeat([]byte{'!'}, capacity))
			payload := strings.Repeat("x", size)
			body := &directBody{
				ReadCloser: io.NopCloser(iotest.HalfReader(strings.NewReader(payload))),
				c:          &directConn{bw: bw},
			}
			resp := &http.Response{
				StatusCode:    http.StatusCreated,
				Header:        http.Header{"Set-Cookie": {"a=1", "b=2"}},
				ContentLength: int64(size),
				Body:          body,
			}
			w := httptest.NewRecorder()
			s := &directRequest{w: w, r: &http.Request{}}
			require.NoError(t, s.writeResponse(resp))
			require.Equal(t, http.StatusCreated, w.Code)
			require.Equal(t, []string{"a=1", "b=2"}, w.Header().Values("Set-Cookie"))
			require.Equal(t, payload, w.Body.String())
			require.True(t, body.eof)
			require.Zero(t, bw.Buffered())
			if size <= capacity {
				require.Equal(t, make([]byte, size), scratch[:size])
			} else {
				require.Equal(t, bytes.Repeat([]byte{'!'}, capacity), scratch)
			}
		})
	}
}

type cancelOnWrite struct {
	http.ResponseWriter
	cancel context.CancelFunc
}

// longHeader makes forwardBodyless leave a response to http.ReadResponse.
var longHeader = "HTTP/1.1 200 OK\r\nX-Pad: " + strings.Repeat("x", 4096) + "\r\n"

func TestDirectResponseHandoff(t *testing.T) {
	d := newDirectTest(t, backendOptions{})
	var origin *originConn
	for _, payload := range []string{"private", "", "ok"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		r.Header.Set("Accept-Encoding", "identity")
		w := httptest.NewRecorder()
		w.Header().Set("Set-Cookie", "edge")
		served := make(chan bool, 1)
		go func() { served <- d.b.serveBodyless(w, r, "192.0.2.1") }()
		if origin == nil {
			origin = d.accept()
		}
		origin.serve("/", longHeader+"Set-Cookie: origin\r\nContent-Length: "+strconv.Itoa(len(payload))+"\r\n\r\n"+payload)
		require.True(t, <-served)
		require.Equal(t, payload, w.Body.String())
		require.Equal(t, []string{"edge", "origin"}, w.Header().Values("Set-Cookie"))
		require.Equal(t, make([]byte, len(payload)), d.waitIdle().bw.AvailableBuffer()[:len(payload)])
	}
}

func (w cancelOnWrite) Write(p []byte) (int, error) {
	w.cancel()
	return w.ResponseWriter.Write(p)
}

func TestDirectResponseInterrupted(t *testing.T) {
	for _, mode := range []string{"truncated", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			d := newDirectTest(t, backendOptions{})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			w := httptest.NewRecorder()
			s := &directRequest{
				w: w, r: httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil), ip: "192.0.2.1",
				director: d.b.ReverseProxy.Director, header: make(http.Header),
			}
			if mode == "canceled" {
				s.w = cancelOnWrite{w, cancel}
			}
			received := make(chan *http.Response, 1)
			go func() {
				_, resp, _, _ := d.b.direct.forwardBodyless(s)
				received <- resp
			}()
			origin := d.accept()
			origin.serve("/", longHeader+"Content-Length: 8\r\n\r\nabc")
			if mode == "truncated" {
				require.NoError(t, origin.Close())
			}
			resp := <-received
			require.NotNil(t, resp)
			body := resp.Body.(*directBody)
			err := s.writeResponse(resp)
			require.Error(t, err)
			if mode == "truncated" {
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			}
			require.Equal(t, "abc", w.Body.String())
			require.Equal(t, make([]byte, 8), body.c.bw.AvailableBuffer()[:8])
			_ = resp.Body.Close()
			require.Empty(t, d.idle())
		})
	}
}
