package backend

import (
	"context"
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// A reused connection shares the close callback across requests. Only the
// current exchange must be able to interrupt an in-progress response.
func TestDirectCancellationAfterCheckout(t *testing.T) {
	p, origin := directTestPipe(t)
	defer p.shutdown()
	old, cancelOld := context.WithCancel(t.Context())
	defer cancelOld()
	first := directTestResponse(t, p, origin, old, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	_, err := io.ReadAll(first.Body)
	require.NoError(t, err)
	require.NoError(t, first.Body.Close())

	current, cancelCurrent := context.WithCancel(t.Context())
	defer cancelCurrent()
	second := directTestResponse(t, p, origin, current, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n")
	cancelOld()
	require.NoError(t, first.Body.Close())

	// Check that the socket is still live by writing after cancellation.
	sent := make(chan error, 1)
	go func() {
		_, err := io.WriteString(origin, "x")
		sent <- err
	}()
	var prefix [1]byte
	_, err = io.ReadFull(second.Body, prefix[:])
	require.NoError(t, err)
	require.NoError(t, <-sent)
	require.Equal(t, byte('x'), prefix[0])

	cancelCurrent()
	_, err = io.ReadAll(second.Body)
	require.Error(t, err)
	require.NotErrorIs(t, err, os.ErrDeadlineExceeded)
	_ = second.Body.Close()
	require.Nil(t, p.take())
}
