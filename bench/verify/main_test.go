package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestVerify(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good":
			io.WriteString(w, "good")
		case "/missing":
			http.NotFound(w, r)
		case "/wrong":
			io.WriteString(w, "wrong")
		}
	}))
	defer srv.Close()
	for _, tc := range []struct{ path, proto, want string }{
		{"/good", "h1", ""},
		{"/good", "h2", "got HTTP/1.1"},
		{"/missing", "h1", "status 404"},
		{"/wrong", "h1", "body mismatch (5 bytes)"},
	} {
		done := make(chan error, 1)
		go func() {
			done <- verify(srv.Client(), srv.URL, tc.proto, 2000, []string{tc.path}, map[string][32]byte{tc.path: sha256.Sum256([]byte("good"))})
		}()
		select {
		case err := <-done:
			if got := fmt.Sprint(err); tc.want == "" && err != nil || !strings.Contains(got, tc.want) {
				t.Errorf("%s with %s: got %v, want %q", tc.path, tc.proto, err, tc.want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s with %s: no result", tc.path, tc.proto)
		}
	}
}
