package backend

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	client, err = net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	server, err = ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
	require.NoError(t, client.(*net.TCPConn).SetReadBuffer(32<<10))
	return client, server
}

// The kernel must not go on to keep megabytes for a client that has stalled.
func TestStalledConnDropsSendBuffer(t *testing.T) {
	client, server := tcpPair(t)
	c := &stallConn{Conn: server, limit: 100 * time.Millisecond}
	_, err := c.Write(make([]byte, 16<<20))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	_, err = io.Copy(io.Discard, client)
	require.ErrorIs(t, err, syscall.ECONNRESET)
}

// The kernel accepts more data when it enlarges the send buffer. That does not
// make a client that takes nothing any less stalled.
func TestStalledConnWithGrowingSendBuffer(t *testing.T) {
	const limit = 200 * time.Millisecond // with the time for unread data at most 1.4 s
	_, server := tcpPair(t)
	tcp := server.(*net.TCPConn)
	require.NoError(t, tcp.SetWriteBuffer(8<<10))
	c := &stallConn{Conn: server, limit: limit}
	var writes atomic.Int64
	written := make(chan error, 1)
	go func() {
		for {
			if _, err := c.Write(make([]byte, 1<<10)); err != nil {
				written <- err
				return
			}
			writes.Add(1)
		}
	}()
	grown, last := 0, int64(0)
	for size := 8 << 10; size < 200<<10; size += 4 << 10 { // 4.8 s
		select {
		case err := <-written:
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			require.Greater(t, grown, 3, "the buffer must have taken more now and then")
			return
		case <-time.After(limit / 2):
		}
		if n := writes.Load(); n > last {
			grown, last = grown+1, n
		}
		_ = tcp.SetWriteBuffer(size) // An error means that the connection has just ended.
	}
	t.Fatal("the connection is still open")
}

// The time in which the client had nothing to take does not count.
func TestSlowClientAfterQuietTime(t *testing.T) {
	const limit, size = 200 * time.Millisecond, 1 << 20 // with the time for unread data 1.4 s
	client, server := tcpPair(t)
	require.NoError(t, server.(*net.TCPConn).SetWriteBuffer(64<<10))
	c := &stallConn{Conn: server, limit: limit}
	for range 2 {
		written := make(chan error, 1)
		go func() {
			_, err := c.Write(make([]byte, size))
			written <- err
		}()
		time.Sleep(limit / 2) // so that the write has to wait
		_, err := io.CopyN(io.Discard, client, size)
		require.NoError(t, err)
		require.NoError(t, <-written)
		require.NotZero(t, c.movedAt)
		time.Sleep(8 * limit)
	}
}

// The kernel reports space for more data only once a good part of the send
// buffer is free. A slow client takes longer than the limit for that. If memory
// for TCP is short, the kernel does not even accept more until then.
func TestSlowClientWithLargeSendBuffer(t *testing.T) {
	const (
		limit = 600 * time.Millisecond // with the time for unread data 4.2 s
		size  = 4 << 20
	)
	for name, short := range map[string]bool{"space": false, "no space": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client, server := tcpPair(t)
			// Linux doubles this. It does not shrink a buffer whose size is set.
			require.NoError(t, server.(*net.TCPConn).SetWriteBuffer(200<<10))
			c := &stallConn{Conn: server, limit: limit}
			written := make(chan error, 1)
			go func() {
				_, err := c.Write(make([]byte, size))
				written <- err
			}()
			// If memory for TCP is very short, go on with what the kernel accepts.
			for i := 0; i < 30 && unsentBytes(server) < 300<<10; i++ {
				time.Sleep(10 * time.Millisecond)
			}
			if short {
				require.NoError(t, server.(*net.TCPConn).SetWriteBuffer(1)) // as the kernel does
			}
			buf := make([]byte, 8<<10) // so that a third of the buffer takes 5 s
			stop := time.Now().Add(10 * limit)
			n := 0
			for time.Now().Before(stop) {
				m, err := io.ReadFull(client, buf)
				n += m
				require.NoError(t, err)
				time.Sleep(limit / 2)
			}
			select {
			case err := <-written:
				t.Fatalf("write ended early: %v", err)
			default:
			}
			if short {
				require.NotZero(t, unsentBytes(server), "the kernel can have accepted more")
				require.NoError(t, server.(*net.TCPConn).SetWriteBuffer(1<<20))
			}
			_, err := io.CopyN(io.Discard, client, int64(size-n))
			require.NoError(t, err)
			require.NoError(t, <-written)
		})
	}
}

// The server has written a response long before a slow client has received it.
// The idle timeout must not take away the rest, even though a client that reads
// on also sends WINDOW_UPDATE, which a closed socket answers with a reset.
func TestIdleTimeoutLosesNoResponse(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789abcdef"), 1<<14) // 256 KiB
	for name, directIdle := range map[string]int{"standard": 0, "direct": 8} {
		t.Run(name, func(t *testing.T) {
			t.Parallel() // to wait at the same time
			p := startBubbleProxy(t, directIdle, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				_, _ = w.Write(body)
			})
			p.b.ClientIdleTimeout, p.b.ClientStallTimeout = 50*time.Millisecond, time.Hour
			ctx, forceClose := context.WithCancel(p.ctx)
			get := func() (c *rawH2Client, id uint32, ended chan struct{}) {
				client, server := tcpPair(t)
				require.NoError(t, server.(*net.TCPConn).SetWriteBuffer(2*len(body)))
				ended = make(chan struct{})
				go func() {
					defer close(ended)
					p.HandleConnectionContext(ctx, server)
				}()
				conn := tls.Client(client, &tls.Config{RootCAs: p.roots, ServerName: "one.test", NextProtos: []string{"h2"}})
				require.NoError(t, conn.SetDeadline(time.Now().Add(30*time.Second)))
				require.NoError(t, conn.Handshake())
				c = newRawH2ClientOn(t, conn, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30})
				require.NoError(t, c.fr.WriteWindowUpdate(0, 1<<30))
				return c, c.get("/"), ended
			}
			slow, id, slowEnded := get()
			_, _, stalledEnded := get()
			time.Sleep(2 * time.Second) // The servers wait a second after GOAWAY.
			require.True(t, bytes.Equal(body, slow.wait(id).body))
			for slow.readFrame() {
			}
			require.NotNil(t, slow.goAway)
			_ = slow.conn.Close()
			<-slowEnded

			// The other client has taken nothing. A forced shutdown does not wait.
			select {
			case <-stalledEnded:
				t.Fatal("gave up a client within its time limit")
			default:
			}
			forceClose()
			<-stalledEnded
		})
	}
}

// closeUnsent closes a connection with n bytes, which the client has not read.
func closeUnsent(t *testing.T, limit time.Duration, n int) (client net.Conn, c *stallConn) {
	t.Helper()
	client, server := tcpPair(t)
	require.NoError(t, server.(*net.TCPConn).SetWriteBuffer(2*n))
	require.NoError(t, server.(*net.TCPConn).SetReadBuffer(32<<10))
	c = &stallConn{Conn: server, limit: limit}
	_, err := c.Write(make([]byte, n))
	require.NoError(t, err)
	require.Greater(t, unsentBytes(server), closingBytes)
	read := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		read <- err
	}()
	time.Sleep(10 * time.Millisecond) // Close also has to end a read in progress.
	require.NoError(t, c.Close())
	require.ErrorIs(t, <-read, net.ErrClosed)
	require.ErrorIs(t, c.SetReadDeadline(time.Now().Add(time.Hour)), net.ErrClosed)
	require.ErrorIs(t, c.SetWriteDeadline(time.Now().Add(time.Hour)), net.ErrClosed)
	_, err = c.Read(make([]byte, 1))
	require.ErrorIs(t, err, net.ErrClosed)
	_, err = c.Write(make([]byte, 1))
	require.Error(t, err)
	require.ErrorIs(t, c.Close(), net.ErrClosed)
	return client, c
}

func TestFinishWaitsWhileClientReceives(t *testing.T) {
	t.Parallel()
	const size, limit = 320 << 10, 600 * time.Millisecond // with the time for unread data 4.2 s
	client, c := closeUnsent(t, limit, size)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		c.finish(t.Context())
	}()
	require.NoError(t, client.SetDeadline(time.Now().Add(time.Minute)))
	require.NoError(t, client.(*net.TCPConn).SetWriteBuffer(32<<10))
	buf := make([]byte, size/20)
	for range 20 { // in all 7 s
		// A closed socket would answer with a reset, and one that nobody reads
		// from would block the client.
		_, _ = client.Write(make([]byte, 64<<10))
		_, err := io.ReadFull(client, buf)
		require.NoError(t, err)
		time.Sleep(350 * time.Millisecond)
	}
	<-finished // although the client has not closed its side
}

// What a client has yet to receive is of no use to it if the handshake has failed.
func TestFailedHandshakeClosesAtOnce(t *testing.T) {
	for name, directIdle := range map[string]int{"standard": 0, "direct": 8} {
		t.Run(name, func(t *testing.T) {
			p := startBubbleProxy(t, directIdle, nil)
			p.b.ClientStallTimeout = time.Hour
			cert := &p.b.InboundTLSConfig.Certificates[0]
			for range 200 { // more than the client's small buffer can take
				cert.Certificate = append(cert.Certificate, cert.Certificate[0])
			}
			client, server := tcpPair(t)
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				p.HandleConnectionContext(p.ctx, server)
			}()
			hello := tls.Client(writeOnlyConn{client}, &tls.Config{ServerName: "one.test", InsecureSkipVerify: true})
			require.ErrorIs(t, hello.Handshake(), io.ErrNoProgress)
			eventually(t, "the server's part of the handshake to fill the client's buffer", func() bool { return unsentBytes(server) > closingBytes })
			_, err := client.Write([]byte("no TLS record"))
			require.NoError(t, err)
			select {
			case <-ended:
			case <-time.After(10 * time.Second):
				t.Fatal("the server waits for a client without a handshake")
			}
			require.ErrorIs(t, server.SetDeadline(time.Time{}), net.ErrClosed)
		})
	}
}

// writeOnlyConn lets a TLS client send its first message and nothing else.
type writeOnlyConn struct{ net.Conn }

func (writeOnlyConn) Read([]byte) (int, error) { return 0, io.ErrNoProgress }

func TestFinishGivesUp(t *testing.T) {
	const size, limit = 256 << 10, 300 * time.Millisecond
	client, c := closeUnsent(t, limit, size)
	start := time.Now()
	c.finish(t.Context())
	within(t, limit, 10*time.Second, start)
	_, err := io.Copy(io.Discard, client)
	require.ErrorIs(t, err, syscall.ECONNRESET)

	_, c = closeUnsent(t, time.Hour, size)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	c.finish(ctx)
}

// A client can have data in memory that it reads before the rest.
func TestFinishAllowsForUnreadData(t *testing.T) {
	t.Parallel()
	const size, limit = 256 << 10, 300 * time.Millisecond
	client, c := closeUnsent(t, limit, size)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		c.finish(t.Context())
	}()
	time.Sleep(3 * limit)
	require.NoError(t, client.SetDeadline(time.Now().Add(10*time.Second)))
	_, err := io.CopyN(io.Discard, client, size)
	require.NoError(t, err)
	<-finished
}

// A client gets no time for what it has not received.
func TestPatienceIgnoresSendBuffer(t *testing.T) {
	const size = 1 << 20
	_, server := tcpPair(t)
	require.NoError(t, server.(*net.TCPConn).SetWriteBuffer(2*size))
	c := &stallConn{Conn: server, limit: time.Hour}
	_, err := c.Write(make([]byte, size))
	require.NoError(t, err)
	require.Less(t, c.taken(), int64(size/2))
}

// A shutdown can close the connection when the one that serves it is done.
func TestCloseAfterFinishClosesSocket(t *testing.T) {
	client, server := tcpPair(t)
	require.NoError(t, server.(*net.TCPConn).SetWriteBuffer(512<<10))
	c := &stallConn{Conn: server, limit: time.Hour}
	_, err := c.Write(make([]byte, 256<<10))
	require.NoError(t, err)
	require.Greater(t, unsentBytes(server), closingBytes)
	c.finish(t.Context())
	require.NoError(t, c.Close())
	require.ErrorIs(t, server.SetDeadline(time.Time{}), net.ErrClosed)
	_, err = io.CopyN(io.Discard, client, 256<<10) // The system still sends it.
	require.NoError(t, err)
}

// A client that is gone never acknowledges the end of an idle connection, which
// should not keep the socket open for the whole time limit.
func TestCloseDoesNotWaitForItself(t *testing.T) {
	_, server := tcpPair(t)
	c := &stallConn{Conn: server, limit: time.Hour}
	for unsentBytes(server) == 0 { // The system delays some acknowledgements.
		_, err := c.Write(make([]byte, 64)) // like GOAWAY and close_notify
		require.NoError(t, err)
	}
	require.NoError(t, c.Close())
	require.False(t, c.unsent)
}
