package backend

import (
	"compress/gzip"
	"io"
	"net/http"
	"strings"
)

// implicitGzipLine is what http.Transport adds to a GET without
// Accept-Encoding. It decompresses the reply itself, so the client still gets
// the plain body it asked for. The direct paths do the same.
const implicitGzipLine = "Accept-Encoding: gzip\r\n"

// decodeImplicitGzip undoes gzip that only the proxy asked for, with
// http.Transport's rules for when to do so and which headers to drop.
func decodeImplicitGzip(resp *http.Response) {
	if resp.ContentLength == 0 || !strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		return
	}
	resp.Body = &gunzipBody{ReadCloser: resp.Body}
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-Length")
	resp.ContentLength = -1
	resp.Uncompressed = true
}

// gunzipBody starts decompressing on the first Read, so response headers can
// be forwarded before the body arrives. Close closes the origin body.
type gunzipBody struct {
	io.ReadCloser
	zr  *gzip.Reader
	err error
}

func (b *gunzipBody) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if b.zr == nil {
		if b.zr, b.err = gzip.NewReader(b.ReadCloser); b.err != nil {
			return 0, b.err
		}
	}
	return b.zr.Read(p)
}
