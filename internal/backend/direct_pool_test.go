package backend

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

type poolTestConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *poolTestConn) Close() error {
	c.closes.Add(1)
	return nil
}

func poolTimer(p *directTransport) *time.Timer {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.timer
}

func TestDirectPoolExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &directTransport{maxIdle: 2, idleTimeout: 5 * time.Second}
		defer p.shutdown()
		var first, second, overflow poolTestConn
		require.Nil(t, poolTimer(p))
		p.put(&directConn{Conn: &first})
		timer := poolTimer(p)
		require.NotNil(t, timer)
		time.Sleep(time.Second)
		recent := &directConn{Conn: &second}
		p.put(recent)
		p.put(&directConn{Conn: &overflow})
		require.Equal(t, int32(1), overflow.closes.Load())
		require.Same(t, recent, p.take())

		// The oldest expires at t=5. A checked-out connection stays open.
		time.Sleep(5 * time.Second)
		synctest.Wait()
		require.Equal(t, int32(1), first.closes.Load())
		require.Zero(t, second.closes.Load())
		require.Nil(t, poolTimer(p))
		p.put(recent)
		timer = poolTimer(p)
		time.Sleep(3 * time.Second)
		require.Same(t, recent, p.take())
		p.put(recent)
		require.Same(t, timer, poolTimer(p))

		// The previous timer fires at t=11, but the latest put extended
		// the remaining connection's deadline to t=14.
		time.Sleep(3 * time.Second)
		synctest.Wait()
		require.Zero(t, second.closes.Load())
		require.Same(t, timer, poolTimer(p))
		time.Sleep(2 * time.Second)
		synctest.Wait()
		require.Equal(t, int32(1), second.closes.Load())
		require.Nil(t, poolTimer(p))
		require.Nil(t, p.take())
	})
}

func TestDirectPoolDelayedTimer(t *testing.T) {
	// Model a timer that has become due but has not yet acquired the lock.
	var c poolTestConn
	p := &directTransport{idleTimeout: time.Second, idle: []*directConn{{Conn: &c, used: time.Now().Add(-time.Second)}}}
	require.Nil(t, p.take())
	require.Equal(t, int32(1), c.closes.Load())
}

func TestDirectPoolShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &directTransport{maxIdle: 2, idleTimeout: time.Minute}
		var idle, busy poolTestConn
		p.put(&directConn{Conn: &idle})
		p.put(&directConn{Conn: &busy})
		active := p.take()
		p.shutdown()
		require.Zero(t, busy.closes.Load())
		require.Equal(t, int32(1), idle.closes.Load())
		require.Nil(t, poolTimer(p))
		p.put(active)
		require.Nil(t, p.take())
		p.shutdown()
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		require.Equal(t, int32(1), busy.closes.Load())
		require.Equal(t, int32(1), idle.closes.Load())
	})
}

func TestDirectPoolConcurrentShutdown(t *testing.T) {
	p := &directTransport{maxIdle: 8, idleTimeout: time.Minute}
	var conns [32]poolTestConn
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range conns {
		wg.Go(func() {
			<-start
			p.put(&directConn{Conn: &conns[i]})
			if c := p.take(); c != nil {
				p.put(c)
			}
		})
	}
	close(start)
	p.shutdown()
	wg.Wait()
	require.Nil(t, p.take())
	for i := range conns {
		require.Equal(t, int32(1), conns[i].closes.Load())
	}
}
