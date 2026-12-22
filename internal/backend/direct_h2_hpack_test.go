package backend

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2/hpack"
)

type hpackRecorder struct{ fields []hpack.HeaderField }

func (r *hpackRecorder) hpackField(name, value []byte) error {
	r.fields = append(r.fields, hpack.HeaderField{Name: string(name), Value: string(value)})
	return nil
}

type hpackCounter struct{ n int }

func (c *hpackCounter) hpackField(_, _ []byte) error {
	c.n++
	return nil
}

// The decoder must agree with x/net's encoder, which uses Huffman coding
// and the dynamic table, across many blocks that share one table, through
// evictions and table size updates.
func TestHpackDecoderMatchesXNetEncoder(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	var dec hpackDecoder
	dec.init(hpackDefaultTableSize)

	names := []string{":method", ":path", ":scheme", ":authority", "user-agent", "accept-encoding",
		"cookie", "x-request-id", "x-custom-header-with-a-long-name", "accept", "referer"}
	for block := range 2000 {
		buf.Reset()
		if block%97 == 0 {
			// Shrink then restore the table, as a peer's encoder may.
			enc.SetMaxDynamicTableSize(uint32(rng.IntN(int(hpackDefaultTableSize))))
		} else if block%97 == 1 {
			enc.SetMaxDynamicTableSize(hpackDefaultTableSize)
		}
		var want []hpack.HeaderField
		for range 1 + rng.IntN(12) {
			name := names[rng.IntN(len(names))]
			value := fmt.Sprintf("v%d-%s", rng.IntN(50), bytes.Repeat([]byte{'a' + byte(rng.IntN(26))}, rng.IntN(300)))
			f := hpack.HeaderField{Name: name, Value: value, Sensitive: rng.IntN(10) == 0}
			require.NoError(t, enc.WriteField(f))
			f.Sensitive = false
			want = append(want, f)
		}
		var got hpackRecorder
		require.NoError(t, dec.decode(buf.Bytes(), &got), "block %d", block)
		require.Equal(t, want, got.fields, "block %d", block)
	}
}

func TestHpackDecoderRejectsMalformed(t *testing.T) {
	cases := map[string][]byte{
		"index zero":             {0x80},
		"index past tables":      {0xff, 0x00},
		"truncated integer":      {0xff, 0x80},
		"truncated string":       {0x00, 0x05, 'a'},
		"size update after":      {0x82, 0x20},
		"size update over limit": {0x3f, 0xe2, 0x1f},
		"bad huffman padding":    {0x00, 0x81, 0xff, 0x81, 0x00},
		"integer overflow":       {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01},
	}
	for name, block := range cases {
		t.Run(name, func(t *testing.T) {
			var dec hpackDecoder
			dec.init(hpackDefaultTableSize)
			require.Error(t, dec.decode(block, &hpackCounter{}))
		})
	}
}

// The response encoder's output must decode with x/net's decoder to the
// same fields, statuses included.
func TestHpackEncoderRoundTrip(t *testing.T) {
	for _, code := range []int{200, 204, 206, 304, 400, 404, 500, 103, 201, 302, 418, 502, 599} {
		blk := appendHpackStatus(nil, code)
		blk = appendHpackField(blk, []byte("content-type"), []byte("text/html; charset=utf-8"))
		blk = appendHpackField(blk, []byte("x-unknown"), []byte(" spaced value "))
		blk = appendHpackFieldS(blk, "alt-svc", `h3=":443"; ma=2592000`)
		blk = appendHpackField(blk, []byte("set-cookie"), bytes.Repeat([]byte("v"), 200))
		got, err := hpack.NewDecoder(4096, nil).DecodeFull(blk)
		require.NoError(t, err)
		require.Equal(t, []hpack.HeaderField{
			{Name: ":status", Value: fmt.Sprint(code)},
			{Name: "content-type", Value: "text/html; charset=utf-8"},
			{Name: "x-unknown", Value: " spaced value "},
			{Name: "alt-svc", Value: `h3=":443"; ma=2592000`},
			{Name: "set-cookie", Value: string(bytes.Repeat([]byte("v"), 200))},
		}, got)
	}
}

// A browser-like request, after the first block on a connection, decodes
// without allocating.
func TestHpackDecoderSteadyStateAllocs(t *testing.T) {
	blocks := browserLikeBlocks(64)
	var dec hpackDecoder
	dec.init(hpackDefaultTableSize)
	var sink hpackCounter
	for _, b := range blocks {
		require.NoError(t, dec.decode(b, &sink))
	}
	i := 0
	allocs := testing.AllocsPerRun(1000, func() {
		_ = dec.decode(blocks[i%len(blocks)], &sink)
		i++
	})
	require.Zero(t, allocs)
}

func BenchmarkHpackDecodeBrowserRequest(b *testing.B) {
	blocks := browserLikeBlocks(64)
	var dec hpackDecoder
	dec.init(hpackDefaultTableSize)
	var sink hpackCounter
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; b.Loop(); i++ {
		if err := dec.decode(blocks[i%len(blocks)], &sink); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHpackEncodeResponse(b *testing.B) {
	dst := make([]byte, 0, 512)
	b.ReportAllocs()
	for b.Loop() {
		dst = appendHpackStatus(dst[:0], 200)
		dst = appendHpackFieldS(dst, "alt-svc", `h3=":443"; ma=2592000`)
		dst = appendHpackField(dst, []byte("content-type"), []byte("application/octet-stream"))
		dst = appendHpackField(dst, []byte("content-length"), []byte("1024"))
		dst = appendHpackField(dst, []byte("etag"), []byte(`"6767-400"`))
		dst = appendHpackField(dst, []byte("last-modified"), []byte("Mon, 21 Dec 2026 18:00:00 GMT"))
		dst = appendHpackField(dst, []byte("date"), []byte("Mon, 21 Dec 2026 19:00:00 GMT"))
		dst = appendHpackField(dst, []byte("server"), []byte("nginx"))
	}
}

// browserLikeBlocks encodes n requests the way a browser's HTTP/2 stack
// would on one connection: repeated headers become indexed references and
// each request has a fresh path.
func browserLikeBlocks(n int) [][]byte {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	out := make([][]byte, n)
	for i := range out {
		buf.Reset()
		for _, f := range []hpack.HeaderField{
			{Name: ":method", Value: "GET"},
			{Name: ":scheme", Value: "https"},
			{Name: ":authority", Value: "app.example.com"},
			{Name: ":path", Value: fmt.Sprintf("/v/item-%d/abc?id=%d", i, i)},
			{Name: "user-agent", Value: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"},
			{Name: "accept", Value: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
			{Name: "accept-encoding", Value: "gzip, deflate, br, zstd"},
			{Name: "accept-language", Value: "en-US,en;q=0.9"},
			{Name: "cookie", Value: "session=0123456789abcdef"},
		} {
			_ = enc.WriteField(f)
		}
		out[i] = bytes.Clone(buf.Bytes())
	}
	return out
}
