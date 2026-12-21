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
			s := &directRequest{w: w}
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

func TestDirectResponseHandoff(t *testing.T) {
	p, origin := directTestPipe(t)
	defer p.shutdown()
	for _, payload := range []string{"private", "", "ok"} {
		resp := directTestResponse(t, p, origin, t.Context(),
			"HTTP/1.1 200 OK\r\nSet-Cookie: origin\r\nContent-Length: "+strconv.Itoa(len(payload))+"\r\n\r\n"+payload)
		w := httptest.NewRecorder()
		w.Header().Set("Set-Cookie", "edge")
		s := &directRequest{w: w}
		require.NoError(t, s.writeResponse(resp))
		require.NoError(t, resp.Body.Close())
		require.Equal(t, payload, w.Body.String())
		require.Equal(t, []string{"edge", "origin"}, w.Header().Values("Set-Cookie"))
		c := p.take()
		require.NotNil(t, c)
		require.Equal(t, make([]byte, len(payload)), c.bw.AvailableBuffer()[:len(payload)])
		p.put(c)
	}
}

func (w cancelOnWrite) Write(p []byte) (int, error) {
	w.cancel()
	return w.ResponseWriter.Write(p)
}

func TestDirectResponseInterrupted(t *testing.T) {
	for _, mode := range []string{"truncated", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			p, origin := directTestPipe(t)
			defer p.shutdown()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			resp := directTestResponse(t, p, origin, ctx, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nabc")
			w := httptest.NewRecorder()
			s := &directRequest{w: w}
			if mode == "canceled" {
				s.w = cancelOnWrite{w, cancel}
			} else {
				require.NoError(t, origin.Close())
			}
			body := resp.Body.(*directBody)
			err := s.writeResponse(resp)
			require.Error(t, err)
			if mode == "truncated" {
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			}
			require.Equal(t, "abc", w.Body.String())
			require.Equal(t, make([]byte, 8), body.c.bw.AvailableBuffer()[:8])
			_ = resp.Body.Close()
			require.Nil(t, p.take())
		})
	}
}
