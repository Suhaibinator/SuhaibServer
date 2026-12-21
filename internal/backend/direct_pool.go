package backend

import (
	"net/http"
	"sync"
	"time"
)

// directTransport owns the idle connections to one origin. An active
// connection belongs exclusively to its request until put returns it.
type directTransport struct {
	base        *http.Transport
	originAddr  string
	maxIdle     int
	idleTimeout time.Duration

	mu     sync.Mutex
	idle   []*directConn // oldest first
	timer  *time.Timer
	closed bool
}

func (p *directTransport) take() *directConn {
	p.mu.Lock()
	n := len(p.idle) - 1
	if n < 0 {
		p.mu.Unlock()
		return nil
	}
	c := p.idle[n]
	if p.idleTimeout > 0 && time.Since(c.used) >= p.idleTimeout {
		// Even the newest connection expired before the timer ran.
		expired := p.idle
		p.idle = nil
		p.mu.Unlock()
		closeDirectConns(expired)
		return nil
	}
	p.idle[n] = nil
	p.idle = p.idle[:n]
	p.mu.Unlock()
	return c
}

func (p *directTransport) put(c *directConn) {
	p.mu.Lock()
	if p.closed || len(p.idle) >= p.maxIdle {
		p.mu.Unlock()
		_ = c.Close()
		return
	}
	if p.idleTimeout > 0 {
		c.used = time.Now()
	}
	p.idle = append(p.idle, c)
	if p.timer == nil && p.idleTimeout > 0 {
		p.timer = time.AfterFunc(p.idleTimeout, p.expire)
	}
	p.mu.Unlock()
}

// Leave the timer alone during reuse. When it fires, expire the oldest
// prefix and schedule the next check only if idle connections remain.
func (p *directTransport) expire() {
	p.mu.Lock()
	now := time.Now()
	n := 0
	for n < len(p.idle) && now.Sub(p.idle[n].used) >= p.idleTimeout {
		n++
	}
	expired := p.idle[:n]
	p.idle = p.idle[n:]
	if len(p.idle) == 0 {
		p.idle = nil
		p.timer = nil
	} else {
		p.timer.Reset(p.idleTimeout - now.Sub(p.idle[0].used))
	}
	p.mu.Unlock()
	closeDirectConns(expired)
}

func (p *directTransport) shutdown() {
	p.mu.Lock()
	p.closed = true
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	idle := p.idle
	p.idle = nil
	p.mu.Unlock()
	closeDirectConns(idle)
}

func closeDirectConns(idle []*directConn) {
	for i, c := range idle {
		idle[i] = nil
		_ = c.Close()
	}
}
