package proxy_router

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/require"
)

// A simple mockedConn2 that implements net.Conn by wrapping a *bytes.Buffer.
type mockedConn2 struct {
	*bytes.Buffer
}

func (m *mockedConn2) Close() error                       { return nil }
func (m *mockedConn2) LocalAddr() net.Addr                { return nil }
func (m *mockedConn2) RemoteAddr() net.Addr               { return nil }
func (m *mockedConn2) SetDeadline(t time.Time) error      { return nil }
func (m *mockedConn2) SetReadDeadline(t time.Time) error  { return nil }
func (m *mockedConn2) SetWriteDeadline(t time.Time) error { return nil }

func TestPeekedConn(t *testing.T) {

	t.Run("no peeked data, reads from underlying conn", func(t *testing.T) {
		underlying := &mockedConn2{bytes.NewBufferString("underlying")}
		pc := NewPeekedConn(underlying, nil)

		buf := make([]byte, 20)
		n, err := pc.Read(buf)
		require.NoError(t, err)
		require.Equal(t, "underlying", string(buf[:n]))
	})

	t.Run("partial read of peeked data", func(t *testing.T) {
		underlying := &mockedConn2{bytes.NewBufferString("underlying")}
		peeked := []byte("peeked data")
		pc := NewPeekedConn(underlying, peeked)

		// Request fewer bytes than are in 'peeked'.
		buf := make([]byte, 6)
		n, err := pc.Read(buf)
		require.NoError(t, err)
		require.Equal(t, "peeked", string(buf[:n]))

		// Next read pulls the remainder of peeked data.
		buf2 := make([]byte, 10)
		n2, err := pc.Read(buf2)
		require.NoError(t, err)
		// We only had " data" left in the peeked buffer
		require.Equal(t, " data", string(buf2[:n2]))
		require.Nil(t, pc.peeked)
	})

	t.Run("read more than peeked, then read underlying", func(t *testing.T) {
		underlying := &mockedConn2{bytes.NewBufferString("under")}
		peeked := []byte("peek")
		pc := NewPeekedConn(underlying, peeked)

		// Buffer larger than total peeked data, so it should read from peeked
		// first, then continue reading from underlying.
		buf := make([]byte, 10)
		n, err := pc.Read(buf)
		require.NoError(t, err)
		// "peek" + "under" = "peekunder"
		require.Equal(t, "peek", string(buf[:n]))
	})

	t.Run("multiple reads eventually consume all peeked data", func(t *testing.T) {
		underlying := &mockedConn2{bytes.NewBufferString("conn data")}
		peeked := []byte("abc")
		pc := NewPeekedConn(underlying, peeked)

		// 1st read: 2 bytes from "abc" => "ab"
		buf1 := make([]byte, 2)
		n1, err := pc.Read(buf1)
		require.NoError(t, err)
		require.Equal(t, "ab", string(buf1[:n1]))

		// 2nd read: 1 byte left from "abc" => "c"
		buf2 := make([]byte, 5)
		n2, err := pc.Read(buf2)
		require.NoError(t, err)
		require.Equal(t, "c", string(buf2[:n2]))

		// 3rd read: from underlying => "conn data"
		buf3 := make([]byte, 20)
		n3, err := pc.Read(buf3)
		require.NoError(t, err)
		require.Equal(t, "conn data", string(buf3[:n3]))
	})

	t.Run("empty reads do not skip peeked data", func(t *testing.T) {
		underlying := &mockedConn2{bytes.NewBufferString("after peeked")}
		peeked := []byte("initial data")
		pc := NewPeekedConn(underlying, peeked)

		// Simulate a read of 0 bytes (sometimes used by libraries for checks).
		buf0 := make([]byte, 0)
		n0, err := pc.Read(buf0)
		require.NoError(t, err)
		require.Equal(t, 0, n0)

		// Next read should still return the peeked data first.
		buf := make([]byte, 50)
		n, err := pc.Read(buf)
		require.NoError(t, err)
		// Expect "initial dataafter peeked"
		require.Equal(t, "initial data", string(buf[:n]))
	})
}

func TestPeekedConnReadsUntilEOF(t *testing.T) {
	for _, peeked := range []string{"", "HELLO_"} {
		server, client := net.Pipe()
		go func() {
			for _, part := range []string{"PART_1_", "PART_2_", "PART_3"} {
				_, _ = server.Write([]byte(part))
			}
			_ = server.Close()
		}()
		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		// Reads in various sizes and expects io.EOF, more than once, at the end.
		require.NoError(t, iotest.TestReader(NewPeekedConn(client, []byte(peeked)), []byte(peeked+"PART_1_PART_2_PART_3")))
		require.NoError(t, client.Close())
	}
}

// Everything but Read goes straight to the underlying connection.
func TestPeekedConnDelegates(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	pc := NewPeekedConn(client, []byte("PEEK"))
	require.Equal(t, client.LocalAddr(), pc.LocalAddr())
	require.Equal(t, client.RemoteAddr(), pc.RemoteAddr())
	require.NoError(t, pc.SetDeadline(time.Now().Add(5*time.Second)))
	received := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(server)
		received <- data
	}()
	_, err := pc.Write([]byte("written"))
	require.NoError(t, err)
	require.NoError(t, pc.Close())
	require.Equal(t, "written", string(<-received))
	_, err = client.Write([]byte("x"))
	require.ErrorIs(t, err, io.ErrClosedPipe)
}

// Record use of the optional io.Copy methods that net.TCPConn implements.
type copyConn struct {
	*mockedConn2
	readFrom, wroteTo bool
}

func (c *copyConn) ReadFrom(r io.Reader) (int64, error) {
	c.readFrom = true
	return c.Buffer.ReadFrom(r)
}

func (c *copyConn) WriteTo(w io.Writer) (int64, error) {
	c.wroteTo = true
	return c.Buffer.WriteTo(w)
}

func TestPeekedConnDelegatesCopy(t *testing.T) {
	underlying := &copyConn{mockedConn2: &mockedConn2{new(bytes.Buffer)}}
	replay := NewPeekedConn(underlying, []byte("hello"))
	pc := replay.WithSplice()
	prefix := make([]byte, 2)
	_, err := io.ReadFull(pc, prefix)
	require.NoError(t, err)
	require.Equal(t, "he", string(prefix))

	// A response must not consume any of the request prefix. Hide the
	// source's WriteTo so io.Copy exercises the destination's ReadFrom.
	n, err := io.Copy(pc, io.LimitReader(bytes.NewBufferString("reply"), 5))
	require.NoError(t, err)
	require.Equal(t, int64(5), n)
	require.True(t, underlying.readFrom)
	require.Equal(t, "reply", underlying.String())

	underlying.Reset()
	underlying.WriteString(" world")
	var dst bytes.Buffer
	n, err = io.Copy(&dst, pc)
	require.NoError(t, err)
	require.Equal(t, int64(9), n)
	require.True(t, underlying.wroteTo)
	require.Equal(t, "llo world", dst.String())
	require.Nil(t, replay.peeked)
}

type partialPrefixWriter struct{ err error }

func (w partialPrefixWriter) Write(p []byte) (int, error) { return 2, w.err }

func TestPeekedConnCopyResumesAfterPartialWrite(t *testing.T) {
	for _, writeErr := range []error{nil, io.ErrClosedPipe} {
		pc := NewPeekedConn(&mockedConn2{bytes.NewBufferString(" world")}, []byte("hello")).WithSplice()
		n, err := io.Copy(partialPrefixWriter{writeErr}, pc)
		wantErr := writeErr
		if wantErr == nil {
			wantErr = io.ErrShortWrite
		}
		require.ErrorIs(t, err, wantErr)
		require.Equal(t, int64(2), n)

		var dst bytes.Buffer
		n, err = io.Copy(&dst, pc)
		require.NoError(t, err)
		require.Equal(t, int64(9), n)
		require.Equal(t, "llo world", dst.String())
	}
}
