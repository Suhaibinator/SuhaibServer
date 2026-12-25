// Command verify fetches every benchmark URL through a proxy over HTTP/2 and
// HTTP/1.1 and requires the body to match the origin byte for byte.
package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
)

func main() {
	origin := flag.String("origin", "http://origin:8080", "origin base URL")
	targets := flag.String("targets", "", "comma-separated proxy base URLs")
	ca := flag.String("ca", "/certs/bench.crt", "certificate the proxies use")
	n := flag.Int("n", 2000, "requests per URL and protocol")
	flag.Parse()

	paths := []string{"/1k.bin", "/64k.bin", "/v/a1", "/v/zz/9?q=1"}
	want := map[string][32]byte{}
	for _, p := range paths {
		resp, err := http.Get(*origin + p)
		if err != nil {
			fail("origin %s: %v", p, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		want[p] = sha256.Sum256(b)
	}

	pem, err := os.ReadFile(*ca)
	if err != nil {
		fail("%v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		fail("no certificate in %s", *ca)
	}
	tlsCfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	h2 := &http.Transport{TLSClientConfig: tlsCfg, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 64}
	h2.Protocols = new(http.Protocols)
	h2.Protocols.SetHTTP2(true)
	h1 := &http.Transport{TLSClientConfig: tlsCfg.Clone(), MaxIdleConnsPerHost: 64}
	h1.Protocols = new(http.Protocols)
	h1.Protocols.SetHTTP1(true)

	total := 0
	for _, base := range strings.Split(*targets, ",") {
		for name, tr := range map[string]*http.Transport{"h2": h2, "h1": h1} {
			if err := verify(&http.Client{Transport: tr}, base, name, *n, paths, want); err != nil {
				fail("%v", err)
			}
			total += *n
			fmt.Printf("verified %d %s responses from %s\n", *n, name, base)
		}
	}
	fmt.Printf("all %d responses matched the origin byte for byte\n", total)
}

// verify sends n requests, or fewer if one fails, and returns the first error.
func verify(client *http.Client, base, proto string, n int, paths []string, want map[string][32]byte) error {
	var wg sync.WaitGroup
	first := make(chan error, 1)
	report := func(err error) {
		select {
		case first <- err:
		default: // Everything can fail, but one error is enough.
		}
	}
	sem := make(chan struct{}, 32)
	for i := 0; i < n && len(first) == 0; i++ {
		p := paths[i%len(paths)]
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			req, _ := http.NewRequest(http.MethodGet, base+p, nil)
			req.Header.Set("Accept-Encoding", "gzip, deflate, br")
			resp, err := client.Do(req)
			if err != nil {
				report(err)
				return
			}
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			switch {
			case err != nil:
				report(err)
			case resp.StatusCode != 200:
				report(fmt.Errorf("%s%s: status %d", base, p, resp.StatusCode))
			case proto == "h2" && resp.ProtoMajor != 2, proto == "h1" && resp.ProtoMajor != 1:
				report(fmt.Errorf("%s%s: got %s", base, p, resp.Proto))
			case sha256.Sum256(b) != want[p]:
				report(fmt.Errorf("%s%s: body mismatch (%d bytes)", base, p, len(b)))
			}
		}()
	}
	wg.Wait()
	close(first)
	return <-first
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "verify: "+format+"\n", args...)
	os.Exit(1)
}
