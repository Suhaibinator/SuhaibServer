package backend

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
)

const (
	directH1ReadHeaderTimeout = 10 * time.Second
	directH1MaxFastHeader     = 4096
	directH1MonitorInterval   = 50 * time.Millisecond
	directH1MonitorQuiet      = time.Second // interval while nothing changes
)

var aLongTimeAgo = time.Unix(1, 0)

type directH1Scratch struct {
	originReqBuf []byte
	outBuf       []byte
}

var directH1ScratchPool = sync.Pool{New: func() any {
	return &directH1Scratch{
		originReqBuf: make([]byte, 0, directH1MaxFastHeader+640), // with room for the proxy's own headers
		outBuf:       make([]byte, 0, directH1MaxFastHeader),
	}
}}

func (s *directH1Scratch) release() {
	clear(s.originReqBuf[:cap(s.originReqBuf)])
	clear(s.outBuf[:cap(s.outBuf)])
	s.originReqBuf = s.originReqBuf[:0]
	// Avoid retaining oversized write buffers beyond 16 KiB.
	if cap(s.outBuf) > responseBufferSize {
		s.outBuf = make([]byte, 0, directH1MaxFastHeader)
	} else {
		s.outBuf = s.outBuf[:0]
	}
	directH1ScratchPool.Put(s)
}

// directH1Conn owns one persistent TLS HTTP/1.1 client connection on the
// direct-forwarding fast path. Per-request scratch buffers are held while the
// connection is active (zero allocations per request) and automatically
// returned to directH1ScratchPool if the connection sits idle.
type directH1Conn struct {
	b            *Backend
	cancelDial   context.CancelFunc
	tlsConn      *tls.Conn
	rbuf         []byte
	originReqBuf []byte
	outBuf       []byte
	addedGzip    bool   // the current request asked for gzip on the client's behalf
	host, uri    []byte // of the current request, in rbuf
	trusted      bool   // the client is one of the backend's TrustedProxies

	scratch      atomic.Pointer[directH1Scratch]
	idle         atomic.Bool
	canceled     atomic.Bool
	activeOrigin atomic.Pointer[directConn]

	// originWaitSeq is odd while waiting on an origin exchange and even otherwise.
	// The backend monitor uses it to attach a client-disconnect probe only for
	// slow origin requests (>50-100 ms), keeping fast requests zero-overhead.
	originWaitSeq atomic.Uint64
	lastWaitSeq   uint64    // owned exclusively by the backend monitor goroutine
	idleTicks     uint8     // owned exclusively by the backend monitor goroutine
	idleSince     time.Time // likewise, as is idleSeq: originWaitSeq at that time
	idleSeq       uint64

	probeActive   atomic.Bool
	probeStopping atomic.Bool
	probeMu       sync.Mutex
	probeRunning  bool
	probeDone     chan struct{}
	probeBuf      [1]byte
	probeByte     byte
	hasProbeByte  bool
}

func (h *directH1Conn) forceClose() {
	h.canceled.Store(true)
	h.cancelDial()
	_ = h.tlsConn.Close()
	if oc := h.activeOrigin.Swap(nil); oc != nil {
		_ = oc.Close()
	}
}

func (h *directH1Conn) attachOrigin(c *directConn) bool {
	h.activeOrigin.Store(c)
	if h.canceled.Load() {
		if h.activeOrigin.Swap(nil) != nil {
			_ = c.Close()
		}
		return false
	}
	return true
}

func (h *directH1Conn) discardOrigin(c *directConn) {
	h.activeOrigin.Swap(nil)
	_ = c.Close()
}

func (h *directH1Conn) releaseOrigin(c *directConn, dt *directTransport) {
	if h.activeOrigin.Swap(nil) != c || h.canceled.Load() || c.br.Buffered() != 0 {
		_ = c.Close()
		return
	}
	dt.put(c)
}

func (h *directH1Conn) beginOriginWait() {
	h.originWaitSeq.Add(1)
	h.b.wakeDirectMonitor()
}

func (h *directH1Conn) endOriginWait() {
	h.originWaitSeq.Add(1)
}

// startClientProbe is called by the backend monitor when a single request has
// stayed in an origin exchange across two monitor ticks (50-100 ms).
func (h *directH1Conn) startClientProbe(seq uint64) {
	h.probeMu.Lock()
	if h.probeRunning || h.canceled.Load() {
		h.probeMu.Unlock()
		return
	}
	// Dekker barrier paired with endOriginWait() + probeActive.Load() in serveLoop:
	// store probeActive=true before re-checking originWaitSeq.
	h.probeActive.Store(true)
	if h.originWaitSeq.Load() != seq {
		h.probeActive.Store(false)
		h.probeMu.Unlock()
		return
	}
	h.probeRunning = true
	h.probeStopping.Store(false)
	h.hasProbeByte = false
	done := make(chan struct{})
	h.probeDone = done
	h.probeMu.Unlock()

	go func() {
		defer close(done)
		n, err := h.tlsConn.Read(h.probeBuf[:])
		if n > 0 {
			h.probeByte = h.probeBuf[0]
			h.hasProbeByte = true
			return
		}
		if err != nil && !h.probeStopping.Load() {
			// The client disconnected (TLS close_notify / EOF / RST) while
			// waiting for the origin. Abort the in-flight origin request.
			h.forceClose()
		}
	}()
}

// stopClientProbe aborts any active disconnect probe before serveLoop reads the
// next request from h.tlsConn, returning any single pipelined byte read.
func (h *directH1Conn) stopClientProbe() (byte, bool) {
	h.probeMu.Lock()
	if !h.probeRunning {
		h.probeActive.Store(false)
		h.probeMu.Unlock()
		return 0, false
	}
	h.probeStopping.Store(true)
	done := h.probeDone
	_ = h.tlsConn.SetReadDeadline(aLongTimeAgo)
	h.probeMu.Unlock()

	<-done

	h.probeMu.Lock()
	b, has := h.probeByte, h.hasProbeByte
	h.hasProbeByte = false
	h.probeRunning = false
	h.probeDone = nil
	h.probeStopping.Store(false)
	h.probeActive.Store(false)
	h.probeMu.Unlock()

	if !h.canceled.Load() {
		_ = h.tlsConn.SetReadDeadline(time.Time{})
	}
	return b, has
}

// ensureDirectMonitorLocked starts a single lightweight monitor goroutine while
// at least one direct HTTP/1.1 connection is active. Caller holds b.directMu.
func (b *Backend) ensureDirectMonitorLocked() {
	if b.directMonStop != nil {
		return
	}
	stop := make(chan struct{})
	b.directMonStop = stop
	if b.directMonWake == nil {
		b.directMonWake = make(chan struct{}, 1)
	}
	b.directMonQuiet.Store(false)
	go b.runDirectMonitor(stop)
}

// wakeDirectMonitor ends the monitor's long interval. Only a request that waits
// for its origin needs that, to notice soon when the client leaves. For all
// else that the monitor does, a second more or less makes no difference.
func (b *Backend) wakeDirectMonitor() {
	if b.directMonQuiet.Load() && b.directMonQuiet.CompareAndSwap(true, false) {
		select {
		case b.directMonWake <- struct{}{}:
		default:
		}
	}
}

// runDirectMonitor scans all connections every directH1MonitorInterval. Once
// two scans in a row have found nothing to do, it slows down. The first one sets
// directMonQuiet, so a request that begins later wakes the monitor. The second
// one sees requests that began before.
func (b *Backend) runDirectMonitor(stop <-chan struct{}) {
	ticker := time.NewTicker(directH1MonitorInterval)
	defer ticker.Stop()
	var conns []*directH1Conn
	var h2conns []*directH2Conn
	for {
		select {
		case <-stop:
			return
		case <-b.directMonWake:
			ticker.Reset(directH1MonitorInterval)
		case now := <-ticker.C:
			quiet := true
			b.directMu.Lock()
			if len(b.directConns) == 0 && len(b.directH2Conns) == 0 {
				if b.directMonStop == stop {
					b.directMonStop = nil
				}
				b.directMu.Unlock()
				return
			}
			conns = conns[:0]
			for h := range b.directConns {
				conns = append(conns, h)
			}
			h2conns = h2conns[:0]
			for c := range b.directH2Conns {
				h2conns = append(h2conns, c)
			}
			b.directMu.Unlock()

			// Let HTTP/2 connections that have been idle for two ticks keep
			// a single parked worker goroutine.
			for _, c := range h2conns {
				c.mu.Lock()
				busy := c.handlers > 0
				if n := c.resetStalledLocked(now); n > 0 {
					c.unlockQueued()
					zap.L().Info("Ending stalled responses that take no data", zap.Int("count", n),
						zap.String("remoteAddr", c.remoteAddr), zap.Duration("limit", b.ClientStallTimeout))
				} else {
					c.mu.Unlock()
				}
				// Steady traffic also leaves nothing in flight most of the
				// time, so look for streams served since the last tick.
				if served := c.fastStreams.Load() + c.slowStreams.Load(); busy || served != c.lastServed {
					quiet = quiet && served == c.lastServed
					c.lastServed = served
					c.idleTicks = 0
					continue
				}
				if c.idleTicks == 0 {
					c.idleSince = now
				}
				if b.ClientIdleTimeout > 0 && now.Sub(c.idleSince) >= b.ClientIdleTimeout {
					c.idleSince = now
					go c.startGracefulShutdown() // can wait for the client to read
				}
				if c.idleTicks < 2 {
					c.idleTicks++
					quiet = false
					continue
				}
				c.trimIdleWorkers()
				c.reclaimIdleBuffers()
			}
			clear(h2conns)

			for _, h := range conns {
				// Reclaim per-connection scratch buffers after sitting idle for
				// two ticks so thousands of idle connections hold only their
				// 4 KiB read buffer.
				if h.idle.Load() {
					if h.idleTicks < 2 {
						h.idleTicks++
						quiet = false
					}
					if h.idleTicks >= 2 {
						if sc := h.scratch.Swap(nil); sc != nil {
							sc.release()
						}
					}
					h.lastWaitSeq = 0
					// Each request changes the sequence.
					if seq := h.originWaitSeq.Load(); seq != h.idleSeq {
						h.idleSeq, h.idleSince = seq, now
						quiet = false
					} else if b.ClientIdleTimeout > 0 && now.Sub(h.idleSince) >= b.ClientIdleTimeout &&
						h.idle.CompareAndSwap(true, false) {
						// serveLoop now ends the connection, whatever arrives.
						_ = h.tlsConn.SetReadDeadline(aLongTimeAgo)
					}
					continue
				}
				h.idleTicks = 0

				seq := h.originWaitSeq.Load()
				if seq&1 == 1 {
					probing := h.probeActive.Load()
					quiet = quiet && probing && seq == h.lastWaitSeq
					if seq == h.lastWaitSeq && !probing {
						h.startClientProbe(seq)
					} else {
						h.lastWaitSeq = seq
					}
				} else {
					h.lastWaitSeq = 0
				}
			}
			clear(conns)

			switch {
			case !quiet:
				b.directMonQuiet.Store(false)
				ticker.Reset(directH1MonitorInterval)
			case !b.directMonQuiet.Load():
				b.directMonQuiet.Store(true)
			default:
				ticker.Reset(directH1MonitorQuiet)
			}
		}
	}
}

func (b *Backend) canServeDirectH1() bool {
	p := b.ReverseProxy
	dt := b.direct
	return dt != nil && p != nil &&
		p.Transport == dt.base &&
		p.Director != nil && b.defaultDirectorPtr != 0 &&
		reflect.ValueOf(p.Director).Pointer() == b.defaultDirectorPtr &&
		p.Rewrite == nil && p.ModifyResponse == nil &&
		p.ErrorHandler != nil && b.defaultErrorHandlerPtr != 0 &&
		reflect.ValueOf(p.ErrorHandler).Pointer() == b.defaultErrorHandlerPtr &&
		p.ErrorLog == b.defaultErrorLog &&
		p.BufferPool == &responseBuffers &&
		p.FlushInterval == 0 &&
		b.hasNoMTLS() &&
		b.metrics == nil &&
		len(b.hookPlan.Request) == 0 &&
		len(b.hookPlan.Completion) == 0
}

func (b *Backend) directTLSConfig() (*tls.Config, error) {
	b.directTLSOnce.Do(func() {
		cfg := b.InboundTLSConfig.Clone()
		if len(cfg.Certificates) == 0 && cfg.GetCertificate == nil && cfg.GetConfigForClient == nil {
			b.directTLSErr = errors.New("tls: neither Certificates, GetCertificate, nor GetConfigForClient set in Config")
			return
		}
		// Match net/http Server.ServeTLS ALPN defaults: advertise h2 then http/1.1.
		protos := slices.Clone(cfg.NextProtos)
		if !slices.Contains(protos, "h2") {
			protos = append(protos, "h2")
		}
		if !slices.Contains(protos, "http/1.1") {
			protos = append(protos, "http/1.1")
		}
		cfg.NextProtos = protos
		b.directTLS = cfg
	})
	return b.directTLS, b.directTLSErr
}

func (b *Backend) serveDirectConnection(ctx context.Context, conn net.Conn) error {
	tlsCfg, err := b.directTLSConfig()
	if err != nil {
		return err
	}

	cork := &corkConn{Conn: conn}
	tlsConn := tls.Server(cork, tlsCfg)
	dialCtx, cancelDial := context.WithCancel(ctx)
	defer cancelDial()
	h := &directH1Conn{b: b, tlsConn: tlsConn, cancelDial: cancelDial}

	b.directMu.Lock()
	if b.draining.Load() {
		b.directMu.Unlock()
		return http.ErrServerClosed
	}
	if b.directConns == nil {
		b.directConns = make(map[*directH1Conn]struct{})
	}
	b.directConns[h] = struct{}{}
	b.ensureDirectMonitorLocked()
	b.directWG.Add(1)
	b.directMu.Unlock()

	unregistered := false
	unregister := func() {
		if unregistered {
			return
		}
		unregistered = true
		b.directMu.Lock()
		delete(b.directConns, h)
		b.directMu.Unlock()
	}
	defer func() {
		unregister()
		b.directWG.Done()
	}()

	_ = tlsConn.SetDeadline(time.Now().Add(directH1ReadHeaderTimeout))
	err = tlsConn.HandshakeContext(ctx)
	if err != nil {
		var re tls.RecordHeaderError
		if errors.As(err, &re) && re.Conn != nil && looksLikePlainHTTP(re.RecordHeader) {
			_, _ = io.WriteString(re.Conn, "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
		}
		logHandshakeError(conn.RemoteAddr().String(), err)
		_ = tlsConn.Close()
		return nil
	}
	_ = tlsConn.SetDeadline(time.Time{})
	if ctx.Err() != nil || b.draining.Load() {
		_ = tlsConn.Close()
		return nil
	}

	state := tlsConn.ConnectionState()
	var remoteIP string
	if ra := tlsConn.RemoteAddr(); ra != nil {
		remoteIP, _, _ = net.SplitHostPort(ra.String())
	}
	if remoteIP == "" {
		unregister()
		cancelDial()
		return b.handoffToPlainHTTP(ctx, tlsConn, state, nil)
	}
	if state.NegotiatedProtocol == "h2" {
		unregister()
		if c := stallConnOf(conn); c != nil {
			c.activity.http2.Store(true)
		}
		b.serveDirectH2(ctx, dialCtx, cancelDial, tlsConn, cork, state, remoteIP)
		_ = tlsConn.Close()
		return nil
	}

	h.trusted = b.trusts(remoteIP)
	h.rbuf = make([]byte, directH1MaxFastHeader)
	sc := directH1ScratchPool.Get().(*directH1Scratch)
	h.scratch.Store(sc)

	stop := context.AfterFunc(ctx, h.forceClose)
	handoff := h.serveLoop(b, dialCtx, remoteIP)
	stop()
	if h.probeActive.Load() {
		_, _ = h.stopClientProbe()
	}
	unregister()

	if sc := h.scratch.Swap(nil); sc != nil {
		sc.release()
	}
	clear(h.rbuf)

	if handoff != nil && !b.draining.Load() && ctx.Err() == nil {
		cancelDial()
		return b.handoffToPlainHTTP(ctx, tlsConn, state, handoff)
	}
	_ = tlsConn.Close()
	return nil
}

func looksLikePlainHTTP(hdr [5]byte) bool {
	switch string(hdr[:]) {
	case "GET /", "HEAD ", "POST ", "PUT /", "OPTIO":
		return true
	}
	return false
}

func (h *directH1Conn) serveLoop(b *Backend, ctx context.Context, remoteIP string) (handoff []byte) {
	dt := b.direct
	fwdSuffix := []byte("X-Forwarded-For: " + remoteIP + "\r\nX-Original-Remote-Ip: " + remoteIP +
		"\r\nX-Real-Ip: " + remoteIP + "\r\nX-Forwarded-Proto: https\r\n\r\n")
	var altSvcLine []byte
	if b.AdvertiseHTTP3 {
		if la := h.tlsConn.LocalAddr(); la != nil {
			if _, port, err := net.SplitHostPort(la.String()); err == nil && port != "" {
				altSvcLine = []byte(`Alt-Svc: h3=":` + port + `"; ma=86400` + "\r\n")
			}
		}
	}

	rstart, rend := 0, 0
	firstReq := true
	for {
		if b.draining.Load() || h.canceled.Load() {
			return nil
		}
		if rstart == rend {
			rstart, rend = 0, 0
		} else if rstart > 0 {
			copy(h.rbuf, h.rbuf[rstart:rend])
			rend -= rstart
			rstart = 0
		}

		hdrEnd := bytes.Index(h.rbuf[:rend], wireCRLFCRLF)
		if hdrEnd < 0 {
			// The start of a header can arrive together with the previous
			// request. Without one, the connection is idle.
			idle := !firstReq && rend == 0
			deadlineSet := false
			if !idle {
				_ = h.tlsConn.SetReadDeadline(time.Now().Add(directH1ReadHeaderTimeout))
				deadlineSet = true
			} else {
				h.idle.Store(true)
				if b.draining.Load() || h.canceled.Load() {
					h.idle.Store(false)
					return nil
				}
			}
			checked := 0
			for hdrEnd < 0 {
				// Do not wait for the end of a header that net/http has to
				// handle anyway. With bare LF line endings, for example, it
				// ends without the CRLFs expected here.
				checked = checkUnfinishedHeader(h.rbuf[:rend], checked)
				if checked < 0 || rend == len(h.rbuf) {
					if deadlineSet {
						_ = h.tlsConn.SetReadDeadline(time.Time{})
					}
					return append([]byte(nil), h.rbuf[:rend]...)
				}
				n, err := h.tlsConn.Read(h.rbuf[rend:])
				if idle && !h.idle.CompareAndSwap(true, false) {
					return nil // The monitor has ended it after ClientIdleTimeout.
				}
				idle = false
				if n > 0 {
					rend += n
					hdrEnd = bytes.Index(h.rbuf[:rend], wireCRLFCRLF)
					if hdrEnd < 0 && !deadlineSet {
						_ = h.tlsConn.SetReadDeadline(time.Now().Add(directH1ReadHeaderTimeout))
						deadlineSet = true
					}
				} else if err != nil { // Otherwise, the next Read returns it again.
					if deadlineSet {
						_ = h.tlsConn.SetReadDeadline(time.Time{})
					}
					return nil
				}
			}
			if deadlineSet {
				_ = h.tlsConn.SetReadDeadline(time.Time{})
			}
		}
		firstReq = false
		if b.draining.Load() || h.canceled.Load() {
			return nil
		}

		// Acquire exclusive ownership of per-connection scratch buffers (re-fetching
		// from the pool only if the monitor reclaimed them while idle).
		sc := h.scratch.Swap(nil)
		if sc == nil {
			sc = directH1ScratchPool.Get().(*directH1Scratch)
		}
		h.originReqBuf = sc.originReqBuf[:0]
		h.outBuf = sc.outBuf[:0]

		method, isHEAD, eligible := h.parseAndStageOriginReq(h.rbuf[:hdrEnd+4], fwdSuffix, dt.base.DisableCompression)
		if !eligible || !b.servesHost(h.host) {
			sc.originReqBuf = h.originReqBuf[:0]
			sc.outBuf = h.outBuf[:0]
			sc.release()
			// Hand off every buffered byte untouched to standard net/http before
			// touching any origin connection.
			return append([]byte(nil), h.rbuf[:rend]...)
		}
		rstart = hdrEnd + 4

		h.beginOriginWait()
		keep := h.exchangeAndWrite(ctx, dt, method, isHEAD, altSvcLine)
		h.endOriginWait()

		sc.originReqBuf = h.originReqBuf[:0]
		sc.outBuf = h.outBuf[:0]
		h.originReqBuf = nil
		h.outBuf = nil
		h.scratch.Store(sc)

		if h.probeActive.Load() {
			if pb, ok := h.stopClientProbe(); ok {
				if rstart == rend {
					rstart, rend = 0, 0
				} else if rend == len(h.rbuf) {
					copy(h.rbuf, h.rbuf[rstart:rend])
					rend -= rstart
					rstart = 0
				}
				h.rbuf[rend] = pb
				rend++
			}
		}

		if !keep {
			return nil
		}
	}
}

// parseAndStageOriginReq strictly validates a bodyless HTTP/1.1 GET or HEAD
// request and serializes the outbound origin request into h.originReqBuf in one
// pass with zero allocations. Any non-standard syntax, smuggling risk,
// hop-by-hop header other than keep-alive, body framing or forwarding header from
// a trusted proxy returns eligible=false so the raw bytes are handed off to
// net/http.
func (h *directH1Conn) parseAndStageOriginReq(raw []byte, fwdSuffix []byte, disableCompression bool) (method string, isHEAD bool, eligible bool) {
	end := len(raw) - 4
	lineEnd := findCRLF(raw[:end+2])
	if lineEnd < 0 {
		return "", false, false
	}
	method, uri, ok := parseRequestLine(raw[:lineEnd])
	if !ok {
		return "", false, false
	}
	isHEAD = method == http.MethodHead
	h.uri = uri

	dst := append(h.originReqBuf[:0], raw[:lineEnd+2]...)
	hostCount := 0
	hasAcceptEncoding := false
	sawAcceptEncoding, sawRange := false, false
	headersLimit := end + 2
	numFields := 0

	for pos := lineEnd + 2; pos < headersLimit; {
		if numFields++; numFields > h2MaxHeaderFields {
			return "", false, false // net/http applies its own limit
		}
		rel := findCRLF(raw[pos:headersLimit])
		if rel <= 0 {
			return "", false, false
		}
		name, val, ok := parseHeaderLine(raw[pos : pos+rel])
		if !ok {
			return "", false, false
		}
		pos += rel + 2
		if found, exact := forwardingHeader(name); found {
			if exact && h.trusted {
				return "", false, false
			}
			continue
		}

		switch len(name) {
		case 2:
			if equalFoldLower(name, "te") {
				return "", false, false
			}
		case 4:
			if equalFoldLower(name, "host") {
				hostCount++
				if hostCount > 1 || !validFastHostBytes(val) {
					return "", false, false
				}
				h.host = val
				dst = append(dst, "Host: "...)
				dst = append(dst, val...)
				dst = append(dst, '\r', '\n')
				continue
			}
		case 5:
			if equalFoldLower(name, "range") {
				sawRange = true
			}
		case 6:
			if equalFoldLower(name, "expect") {
				return "", false, false
			}
		case 7:
			if equalFoldLower(name, "trailer") || equalFoldLower(name, "upgrade") {
				return "", false, false
			}
		case 10:
			if equalFoldLower(name, "connection") {
				// Many clients send "Connection: keep-alive", which only
				// restates the HTTP/1.1 default. Drop it, and the Keep-Alive
				// header, as ReverseProxy would.
				if !onlyKeepAliveTokens(val) {
					return "", false, false
				}
				continue
			}
			if equalFoldLower(name, "keep-alive") {
				continue
			}
		case 14:
			if equalFoldLower(name, "content-length") {
				return "", false, false
			}
		case 15:
			if equalFoldLower(name, "accept-encoding") {
				sawAcceptEncoding = true
				if len(val) > 0 {
					hasAcceptEncoding = true
				}
			}
		case 16:
			if equalFoldLower(name, "proxy-connection") {
				return "", false, false
			}
		case 17:
			if equalFoldLower(name, "transfer-encoding") {
				return "", false, false
			}
		case 18:
			if equalFoldLower(name, "proxy-authenticate") {
				return "", false, false
			}
		case 19:
			if equalFoldLower(name, "proxy-authorization") {
				return "", false, false
			}
		}

		dst = append(dst, name...)
		dst = append(dst, ':', ' ')
		dst = append(dst, val...)
		dst = append(dst, '\r', '\n')
	}

	if hostCount != 1 {
		return "", false, false
	}
	h.addedGzip = false
	if !isHEAD && !hasAcceptEncoding && !disableCompression {
		if sawAcceptEncoding {
			return "", false, false // empty value: leave it to http.Transport
		}
		// Like http.Transport, ask for gzip on the client's behalf and
		// decompress the reply, except for range requests.
		if !sawRange {
			h.addedGzip = true
			dst = append(dst, implicitGzipLine...)
		}
	}

	dst = append(dst, "X-Forwarded-Host: "...)
	dst = append(dst, h.host...)
	dst = append(dst, '\r', '\n')
	dst = append(dst, fwdSuffix...)
	h.originReqBuf = dst
	return method, isHEAD, true
}

// parseRequestLine accepts a GET or HEAD request for HTTP/1.1 and a plain path.
func parseRequestLine(line []byte) (method string, uri []byte, ok bool) {
	end := len(line)
	if end < 14 { // minimum "GET / HTTP/1.1"
		return "", nil, false
	}

	var uriStart int
	if line[0] == 'G' && line[1] == 'E' && line[2] == 'T' && line[3] == ' ' {
		method = http.MethodGet
		uriStart = 4
	} else if line[0] == 'H' && line[1] == 'E' && line[2] == 'A' && line[3] == 'D' && line[4] == ' ' {
		method = http.MethodHead
		uriStart = 5
	} else {
		return "", nil, false
	}

	// Strict " HTTP/1.1" suffix on the request line.
	if end < uriStart+1+9 ||
		line[end-9] != ' ' || line[end-8] != 'H' || line[end-7] != 'T' || line[end-6] != 'T' ||
		line[end-5] != 'P' || line[end-4] != '/' || line[end-3] != '1' || line[end-2] != '.' || line[end-1] != '1' {
		return "", nil, false
	}
	uri = line[uriStart : end-9]
	return method, uri, validFastRequestURI(uri)
}

func parseHeaderLine(line []byte) (name, val []byte, ok bool) {
	colon := bytes.IndexByte(line, ':')
	if colon <= 0 || !validHeaderNameBytes(line[:colon]) {
		return nil, nil, false
	}
	val = trimOWSBytes(line[colon+1:])
	return line[:colon], val, validHeaderValueBytes(val)
}

// checkUnfinishedHeader looks at the complete lines of buf from pos on, where
// pos is 0 or its last result. It returns the position of the unfinished line,
// or -1 if there is a line that the direct path does not take.
func checkUnfinishedHeader(buf []byte, pos int) int {
	for {
		lf := bytes.IndexByte(buf[pos:], '\n')
		if lf < 0 {
			return pos
		}
		line, ok := bytes.CutSuffix(buf[pos:pos+lf], []byte("\r"))
		if ok && pos == 0 {
			_, _, ok = parseRequestLine(line)
		} else if ok {
			_, _, ok = parseHeaderLine(line)
		}
		if !ok {
			return -1
		}
		pos += lf + 1
	}
}

var validFastPathByte = func() [256]bool {
	var t [256]bool
	for c := 'a'; c <= 'z'; c++ {
		t[c] = true
	}
	for c := 'A'; c <= 'Z'; c++ {
		t[c] = true
	}
	for c := '0'; c <= '9'; c++ {
		t[c] = true
	}
	for _, c := range []byte("-_.~!$&'()*+,;=:@/%") {
		t[c] = true
	}
	return t
}()

func validFastRequestURI(uri []byte) bool {
	if len(uri) == 0 || uri[0] != '/' {
		return false
	}
	// Protocol-relative paths (//host/path) are parsed by url.ParseRequestURI
	// with a non-empty Host; fall back to net/http for exact parity.
	if len(uri) >= 2 && uri[1] == '/' {
		return false
	}
	inQuery := false
	for i := 0; i < len(uri); i++ {
		c := uri[i]
		if !inQuery {
			if c == '?' {
				inQuery = true
				continue
			}
			if !validFastPathByte[c] {
				return false
			}
			if c == '%' && (i+2 >= len(uri) || !isHexDigit(uri[i+1]) || !isHexDigit(uri[i+2])) {
				return false
			}
		} else if c <= ' ' || c >= 0x7f || c == '#' {
			return false
		}
	}
	return true
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func (h *directH1Conn) exchangeAndWrite(ctx context.Context, dt *directTransport, method string, isHEAD bool, altSvcLine []byte) bool {
	limit := dt.base.MaxResponseHeaderBytes
	if limit <= 0 {
		limit = 10 << 20
	}

	var c *directConn
	var lastErr error
	for attempt := range 2 {
		reused := false
		if attempt == 0 {
			c = dt.takeLive()
			reused = c != nil
		} else {
			c = nil
		}
		if c == nil {
			var err error
			c, err = dt.dialDirect(ctx, dt.originAddr)
			if err != nil {
				lastErr = err
				break
			}
		}
		if !h.attachOrigin(c) {
			return false
		}
		c.in.N = limit

		_, err := c.Conn.Write(h.originReqBuf)
		if err == nil {
			err = c.awaitResponse()
		}
		if err == nil {
			lastErr = nil
			break
		}
		h.discardOrigin(c)
		c = nil
		lastErr = err
		if h.canceled.Load() {
			return false
		}
		if reused && attempt == 0 && canRetry(err) {
			continue
		}
		break
	}

	if lastErr != nil {
		// A forced shutdown can end the dial before it calls forceClose.
		if h.canceled.Load() || ctx.Err() != nil {
			return false
		}
		return h.writeOriginError(lastErr, isHEAD, altSvcLine)
	}

	buffered, _ := c.br.Peek(c.br.Buffered())
	parsed, _, ok := parseOriginResponseHeader(buffered, isHEAD, nil)
	if !ok || int64(parsed.headerEnd+4) > limit || (h.addedGzip && parsed.gzip) {
		return h.forwardSlowOriginResponse(dt, c, method, isHEAD, limit, altSvcLine)
	}

	hdrBytes := buffered[:parsed.headerEnd+2]
	out := h.outBuf[:0]
	if len(altSvcLine) == 0 && parsed.hasDate && parsed.skipEnd == 0 {
		out = append(out, hdrBytes...)
		out = append(out, '\r', '\n')
	} else {
		out = append(out, hdrBytes[:parsed.headersStart]...)
		if len(altSvcLine) > 0 {
			out = append(out, altSvcLine...)
		}
		if !parsed.hasDate {
			out = append(out, cachedDateHeader()...)
		}
		if parsed.skipEnd != 0 {
			out = append(out, hdrBytes[parsed.headersStart:parsed.skipStart]...)
			out = append(out, hdrBytes[parsed.skipEnd:]...)
		} else {
			out = append(out, hdrBytes[parsed.headersStart:]...)
		}
		out = append(out, '\r', '\n')
	}

	_, _ = c.br.Discard(parsed.headerEnd + 4)
	c.headerDone()
	rem := parsed.bodyLen

	// Fast path 1: empty body (HEAD, 204, 304, Content-Length: 0).
	if rem == 0 {
		h.releaseOrigin(c, dt)
		_, err := h.tlsConn.Write(out)
		h.outBuf = out[:0]
		return err == nil
	}

	// Fast path 2: entire small body is already buffered in c.br (e.g. 1 KiB).
	// Combine headers + body into one TLS 1.3 record and one write syscall.
	if avail := int64(c.br.Buffered()); rem <= avail {
		body, _ := c.br.Peek(int(rem))
		if len(out)+len(body) <= responseBufferSize {
			out = append(out, body...)
			_, _ = c.br.Discard(int(rem))
			h.releaseOrigin(c, dt)
			_, err := h.tlsConn.Write(out)
			h.outBuf = out[:0]
			return err == nil
		}
	}

	// Streaming path for larger responses (e.g. 64 KiB): grow outBuf once to
	// 16 KiB (one maximum TLS plaintext record) and stream directly from c.Conn.
	if cap(out) < responseBufferSize {
		grown := make([]byte, len(out), responseBufferSize)
		copy(grown, out)
		out = grown
	}
	if avail := int64(c.br.Buffered()); avail > 0 {
		for avail > 0 && rem > 0 {
			space := cap(out) - len(out)
			if space == 0 {
				if _, err := h.tlsConn.Write(out); err != nil {
					h.discardOrigin(c)
					h.outBuf = out[:0]
					return false
				}
				out = out[:0]
				space = cap(out)
			}
			take := min(min(avail, rem), int64(space))
			chunk, _ := c.br.Peek(int(take))
			out = append(out, chunk...)
			_, _ = c.br.Discard(int(take))
			avail -= take
			rem -= take
		}
	}
	if _, err := h.tlsConn.Write(out); err != nil {
		h.discardOrigin(c)
		h.outBuf = out[:0]
		return false
	}
	h.outBuf = out[:0]

	if rem == 0 {
		h.releaseOrigin(c, dt)
		return true
	}

	buf := h.outBuf[:cap(h.outBuf)]
	for rem > 0 {
		want := min(rem, int64(len(buf)))
		n, rerr := c.Conn.Read(buf[:want])
		if n > 0 {
			if _, werr := h.tlsConn.Write(buf[:n]); werr != nil {
				h.discardOrigin(c)
				return false
			}
			rem -= int64(n)
		}
		if rerr != nil {
			if rerr == io.EOF && rem == 0 {
				h.discardOrigin(c)
				return true
			}
			h.discardOrigin(c)
			h.logCutResponse(rerr)
			return false
		}
	}
	h.releaseOrigin(c, dt)
	return true
}

// logCutResponse reports a body that the origin did not finish.
func (h *directH1Conn) logCutResponse(err error) {
	if h.canceled.Load() {
		return // The client has gone, or the server is stopping.
	}
	h.b.logCutResponse(err, string(h.host), string(h.uri))
}

func (h *directH1Conn) writeOriginError(err error, isHEAD bool, altSvcLine []byte) bool {
	h.b.logRequestFailure(err, string(h.host), string(h.uri))
	out := h.outBuf[:0]
	status := proxyErrorStatus(err)
	msg := http.StatusText(status)
	out = fmt.Appendf(out, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	if len(altSvcLine) > 0 {
		out = append(out, altSvcLine...)
	}
	out = append(out, cachedDateHeader()...)
	out = append(out, "Content-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n"...)
	if !isHEAD {
		out = append(out, "Content-Length: "...)
		out = strconv.AppendInt(out, int64(len(msg)+1), 10)
		out = append(out, "\r\n\r\n"...)
		out = append(out, msg...)
		out = append(out, '\n')
	} else {
		// RFC 9110 section 9.3.2: HEAD responses MUST NOT carry a body.
		// Match net/http's http.Error, which omits Content-Length and body on HEAD.
		out = append(out, "\r\n"...)
	}
	_, werr := h.tlsConn.Write(out)
	h.outBuf = out[:0]
	return werr == nil
}

// forwardSlowOriginResponse handles any origin response declined by
// parseOriginResponseHeader (1xx informational, hop-by-hop removal, chunked
// encoding, trailers, SSE streaming, Connection: close, or >4 KiB headers)
// without replaying the origin request.
func (h *directH1Conn) forwardSlowOriginResponse(
	dt *directTransport,
	c *directConn,
	method string,
	isHEAD bool,
	limit int64,
	altSvcLine []byte,
) bool {
	bw := bufio.NewWriterSize(h.tlsConn, 4096)
	dummyReq := &http.Request{Method: method}

	var resp *http.Response
	for {
		var err error
		resp, err = http.ReadResponse(c.br, dummyReq)
		if err != nil {
			h.discardOrigin(c)
			if h.canceled.Load() {
				return false
			}
			return h.writeOriginError(err, isHEAD, altSvcLine)
		}
		if resp.StatusCode >= 200 {
			c.headerDone()
			break
		}
		if resp.StatusCode == http.StatusSwitchingProtocols || resp.StatusCode < 100 {
			_ = resp.Body.Close()
			h.discardOrigin(c)
			return h.writeOriginError(errors.New("unexpected HTTP response"), isHEAD, altSvcLine)
		}
		// Forward 1xx informational response (e.g. 103 Early Hints).
		cleanOriginHeader(resp.Header, resp.StatusCode)
		_, _ = fmt.Fprintf(bw, "HTTP/1.1 %03d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
		_ = resp.Header.Write(bw)
		_, _ = bw.WriteString("\r\n")
		if err := bw.Flush(); err != nil {
			_ = resp.Body.Close()
			h.discardOrigin(c)
			return false
		}
		_ = resp.Body.Close()
		c.in.N = limit
	}
	if h.addedGzip {
		decodeImplicitGzip(resp)
	}
	defer resp.Body.Close()

	// Strip hop-by-hop headers listed in Connection as well as standard hop headers.
	for _, connVal := range resp.Header["Connection"] {
		for token := range strings.SplitSeq(connVal, ",") {
			if token = strings.TrimSpace(token); token != "" {
				resp.Header.Del(textproto.CanonicalMIMEHeaderKey(token))
			}
		}
	}
	for _, hop := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		resp.Header.Del(hop)
	}
	cleanOriginHeader(resp.Header, resp.StatusCode)

	ct, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	isSSE := strings.EqualFold(strings.TrimSpace(ct), "text/event-stream")

	statusText := http.StatusText(resp.StatusCode)
	_, _ = fmt.Fprintf(bw, "HTTP/1.1 %03d %s\r\n", resp.StatusCode, statusText)
	if len(altSvcLine) > 0 {
		_, _ = bw.Write(altSvcLine)
	}
	if resp.Header.Get("Date") == "" {
		_, _ = bw.Write(cachedDateHeader())
	}

	noBody := isHEAD || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified
	if noBody {
		_ = resp.Header.Write(bw)
		_, _ = bw.WriteString("\r\n")
		if err := bw.Flush(); err != nil {
			h.discardOrigin(c)
			return false
		}
		hitEOF := resp.Body == http.NoBody
		if !hitEOF {
			_, err := io.Copy(io.Discard, resp.Body)
			hitEOF = err == nil
		}
		if !resp.Close && hitEOF {
			h.releaseOrigin(c, dt)
		} else {
			h.discardOrigin(c)
		}
		return true
	}

	if resp.ContentLength >= 0 {
		if resp.Header.Get("Content-Length") == "" {
			resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
		}
		_ = resp.Header.Write(bw)
		_, _ = bw.WriteString("\r\n")
		if isSSE {
			if err := bw.Flush(); err != nil {
				h.discardOrigin(c)
				return false
			}
		}
		buf := responseBuffers.Get()
		defer responseBuffers.Put(buf)
		hitEOF := false
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				if _, werr := bw.Write(buf[:n]); werr != nil {
					h.discardOrigin(c)
					return false
				}
				if isSSE {
					if ferr := bw.Flush(); ferr != nil {
						h.discardOrigin(c)
						return false
					}
				}
			}
			if rerr != nil {
				if rerr == io.EOF {
					hitEOF = true
					break
				}
				h.discardOrigin(c)
				h.logCutResponse(rerr)
				return false
			}
		}
		if err := bw.Flush(); err != nil {
			h.discardOrigin(c)
			return false
		}
		if !resp.Close && hitEOF {
			h.releaseOrigin(c, dt)
		} else {
			h.discardOrigin(c)
		}
		return true
	}

	// Unknown length / chunked / trailers: stream using HTTP/1.1 chunked encoding
	// and flush headers and each chunk immediately (matching ReverseProxy's
	// ContentLength == -1 immediate-flush behavior).
	resp.Header.Del("Content-Length")
	_, _ = bw.WriteString("Transfer-Encoding: chunked\r\n")
	if len(resp.Trailer) > 0 {
		trailerKeys := make([]string, 0, len(resp.Trailer))
		for k := range resp.Trailer {
			trailerKeys = append(trailerKeys, k)
		}
		slices.Sort(trailerKeys)
		_, _ = bw.WriteString("Trailer: ")
		_, _ = bw.WriteString(strings.Join(trailerKeys, ", "))
		_, _ = bw.WriteString("\r\n")
	}
	_ = resp.Header.Write(bw)
	_, _ = bw.WriteString("\r\n")
	if err := bw.Flush(); err != nil {
		h.discardOrigin(c)
		return false
	}

	cw := httputil.NewChunkedWriter(bw)
	buf := responseBuffers.Get()
	defer responseBuffers.Put(buf)
	hitEOF := false
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := cw.Write(buf[:n]); werr != nil {
				h.discardOrigin(c)
				return false
			}
			if ferr := bw.Flush(); ferr != nil {
				h.discardOrigin(c)
				return false
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				hitEOF = true
				break
			}
			h.discardOrigin(c)
			h.logCutResponse(rerr)
			return false
		}
	}
	if err := cw.Close(); err != nil {
		h.discardOrigin(c)
		return false
	}
	if len(resp.Trailer) > 0 {
		if err := resp.Trailer.Write(bw); err != nil {
			h.discardOrigin(c)
			return false
		}
	}
	_, _ = bw.WriteString("\r\n")
	if err := bw.Flush(); err != nil {
		h.discardOrigin(c)
		return false
	}
	if !resp.Close && hitEOF {
		h.releaseOrigin(c, dt)
	} else {
		h.discardOrigin(c)
	}
	return true
}

// replayTLSConn hands an already-handshaked *tls.Conn plus any unconsumed
// plaintext prefix to net/http.Server.Serve for HTTP/1.1 fallback.
type replayTLSConn struct {
	net.Conn
	tlsConn *tls.Conn
	peeked  []byte
	state   tls.ConnectionState
	ctx     context.Context
	done    chan struct{}
	once    sync.Once
}

func (c *replayTLSConn) ConnectionState() tls.ConnectionState { return c.state }

func (c *replayTLSConn) Read(b []byte) (int, error) {
	if len(c.peeked) == 0 {
		return c.Conn.Read(b)
	}
	n := copy(b, c.peeked)
	c.peeked = c.peeked[n:]
	if len(c.peeked) == 0 {
		c.peeked = nil
	}
	return n, nil
}

func (c *replayTLSConn) CloseWrite() error {
	return c.tlsConn.CloseWrite()
}

func (c *replayTLSConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}
