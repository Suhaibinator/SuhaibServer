package proxy_router

import (
	"bytes"
	"crypto/tls"
	"io"
	"testing"
)

func TestFragmentedHelloReplay(t *testing.T) {
	const host = "test.example.org"
	hello := buildClientHelloPayload(host)
	// Exercise splits inside the four-byte handshake header and check that
	// joining the payloads never overwrites the record headers in the replay.
	for split := 1; split < len(hello)-1; split++ {
		var wire []byte
		for _, fragment := range [][]byte{hello[:split], hello[split : split+1], hello[split+1:]} {
			wire = append(wire, buildTLSRecord(0x16, 3, 3, fragment)...)
		}
		conn := newMockConn(append(bytes.Clone(wire), 0xaa, 0xbb))
		s := SniSniffer{MaxReadSize: len(wire)}
		name, replay, err := s.SniffSNI(conn)
		if err != nil || name != host || !bytes.Equal(replay, wire) || conn.readBuf.Len() != 2 {
			t.Fatalf("split at %d: %q, %x, %v, trailing %d bytes", split, name, replay, err, conn.readBuf.Len())
		}
	}
}

type helloConn struct {
	*mockConn
	input bytes.Reader
}

func (c *helloConn) Read(p []byte) (int, error) { return c.input.Read(p) }

func BenchmarkSniffSNI(b *testing.B) {
	// Capture the toolchain's real first flight. The mock has no server reply.
	const host = "test.example.org"
	c := &helloConn{mockConn: newMockConn(nil)}
	if err := tls.Client(c, &tls.Config{ServerName: host, NextProtos: []string{"h2", "http/1.1"}}).Handshake(); err != io.EOF {
		b.Fatalf("capturing hello: %v", err)
	}
	wire := c.writeBuf.Bytes()
	s := SniSniffer{MaxReadSize: len(wire)}
	b.ReportAllocs()
	for b.Loop() {
		c.input.Reset(wire)
		name, replay, err := s.SniffSNI(c)
		if err != nil || name != host || len(replay) != len(wire) {
			b.Fatal(name, len(replay), err)
		}
	}
}
