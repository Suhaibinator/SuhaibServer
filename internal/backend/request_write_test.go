package backend

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func originRequest(t testing.TB) *http.Request {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://internal.test/items", nil)
	require.NoError(t, err)
	r.Host = "edge.test"
	r.Header.Set("User-Agent", "example/1.0")
	r.Header.Set("Accept-Encoding", "gzip")
	r.Header.Set("X-Forwarded-For", "192.0.2.1")
	r.Header.Set("X-Original-Remote-Ip", "192.0.2.1")
	r.Header.Set("X-Forwarded-Proto", "https")
	return r
}

func BenchmarkWriteOriginRequest(b *testing.B) {
	b.Run("plain", func(b *testing.B) { benchmarkWriteOriginRequest(b, originRequest(b)) })
	b.Run("query-and-headers", func(b *testing.B) {
		r := originRequest(b)
		r.URL.RawQuery = "page=2&count=40"
		r.Header.Set("Accept", "text/html,application/xhtml+xml")
		r.Header.Set("Cookie", "foo=bar; lang=en-US")
		r.Header.Set("Referer", "https://edge.test/")
		r.Header.Set("If-None-Match", `"etag"`)
		r.Header.Set("Accept-Language", "en-US")
		benchmarkWriteOriginRequest(b, r)
	})
}

func benchmarkWriteOriginRequest(b *testing.B, r *http.Request) {
	for _, mode := range []string{"standard", "direct"} {
		b.Run(mode, func(b *testing.B) {
			w := bufio.NewWriter(io.Discard)
			kvs := make([]headerKV, 0, 34)
			b.ReportAllocs()
			for b.Loop() {
				var err error
				if mode == "standard" {
					err = r.Write(w)
				} else {
					err = writeOriginRequest(w, r, kvs)
				}
				if err != nil {
					b.Fatal(err)
				}
				if err = w.Flush(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestWriteOriginRequest(t *testing.T) {
	for name, customize := range map[string]func(*http.Request){
		"get":     func(*http.Request) {},
		"head":    func(r *http.Request) { r.Method = http.MethodHead },
		"escaped": func(r *http.Request) { r.URL.Path = "/a/b"; r.URL.RawPath = "/a%2Fb"; r.URL.RawQuery = "x=a+b&x=%2F" },
		"repeated": func(r *http.Request) {
			r.Header["X-Sample"] = []string{"\tfirst ", "second"}
			r.Header.Add("User-Agent", "ignored")
		},
		"empty":         func(r *http.Request) { r.Header["User-Agent"] = []string{""}; r.URL.Path = ""; r.URL.ForceQuery = true },
		"nil-agent":     func(r *http.Request) { r.Header["User-Agent"] = nil },
		"missing-agent": func(r *http.Request) { r.Header.Del("User-Agent") },
		"spaces":        func(r *http.Request) { r.Header.Set("User-Agent", " \t ") },
		"trim":          func(r *http.Request) { r.Header.Set("User-Agent", " \texample \t") },
		"host":          func(r *http.Request) { r.Host = "[2001:db8::123]:8080" },
		"zoned":         func(r *http.Request) { r.Host = "[fe80::1%eth0]:8080" },
		"idna":          func(r *http.Request) { r.Host = "münchen.test:80" },
		"excluded": func(r *http.Request) {
			for _, k := range []string{"Content-Length", "Transfer-Encoding", "Trailer", "Host"} {
				r.Header.Set(k, "ignored")
			}
		},
		"large-value": func(r *http.Request) { r.Header.Set("X-Large", strings.Repeat("x", 8200)) },
		"chunked": func(r *http.Request) {
			r.TransferEncoding = []string{"chunked"}
			r.Trailer = http.Header{"X-End": {"yes"}}
		},
		"url-host": func(r *http.Request) { r.Host = "" },
		"long":     func(r *http.Request) { r.Header.Set("User-Agent", strings.Repeat("a", 8192)) },
		"close":    func(r *http.Request) { r.Close = true },
		"post": func(r *http.Request) {
			r.Method = http.MethodPost
			r.ContentLength = 3
			r.Body = io.NopCloser(strings.NewReader("abc"))
		},
		"ordinary-header": func(r *http.Request) { r.Header.Set("X-Value", "first\r\nsecond") },
		"invalid-agent":   func(r *http.Request) { r.Header.Set("User-Agent", "first\r\nsecond") },
		"invalid-host":    func(r *http.Request) { r.Host = "bad host" },
		"invalid-uri":     func(r *http.Request) { r.URL.RawQuery = "bad\x7f" },
		"invalid-query":   func(r *http.Request) { r.URL.RawQuery = "bad\r\n" },
	} {
		t.Run(name, func(t *testing.T) {
			write := func(standard bool, kvs []headerKV) (string, error) {
				r := originRequest(t)
				customize(r)
				var out bytes.Buffer
				w := bufio.NewWriter(&out)
				var err error
				if standard {
					err = r.Write(w)
				} else {
					err = writeOriginRequest(w, r, kvs)
				}
				require.NoError(t, w.Flush())
				return out.String(), err
			}
			want, wantErr := write(true, nil)
			// Without enough scratch space, net/http writes the headers.
			for _, kvs := range [][]headerKV{make([]headerKV, 0, 34), nil} {
				got, gotErr := write(false, kvs)
				require.Equal(t, want, got)
				if wantErr == nil {
					require.NoError(t, gotErr)
				} else {
					require.EqualError(t, gotErr, wantErr.Error())
				}
			}
		})
	}
}

func TestWriteOriginRequestTrace(t *testing.T) {
	r := originRequest(t)
	called := false
	trace := &httptrace.ClientTrace{WroteHeaders: func() { called = true }}
	r = r.WithContext(httptrace.WithClientTrace(r.Context(), trace))
	require.NoError(t, writeOriginRequest(bufio.NewWriter(io.Discard), r, nil))
	require.True(t, called)
}

type failedOriginWrite struct{}

func (failedOriginWrite) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestWriteOriginRequestFlushError(t *testing.T) {
	r := originRequest(t)
	r.Header.Set("X-Large", strings.Repeat("v", 512))
	w := bufio.NewWriterSize(failedOriginWrite{}, 128)
	require.ErrorIs(t, writeOriginRequest(w, r, make([]headerKV, 0, 34)), io.ErrClosedPipe)
}
