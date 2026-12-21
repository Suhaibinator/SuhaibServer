package backend

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
)

// Metrics belongs to one server instance. Request data never becomes a label.
type Metrics struct {
	activeHTTP, activeTCP        atomic.Int64
	sniffErrors, handshakeErrors atomic.Uint64
	httpErrors, tcpErrors        atomic.Uint64

	mu       sync.Mutex
	requests requestStats
}

var durationBounds = [...]float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}
var statusClasses = [...]string{"other", "1xx", "2xx", "3xx", "4xx", "5xx"}

type requestStats struct {
	byClass [len(statusClasses)]uint64
	buckets [len(durationBounds)]uint64
	count   uint64
	sum     float64
}

// Metrics returns this server's collector for reuse across route generations.
func (p *Proxy) Metrics() *Metrics { return p.metrics }

// SetMetrics attaches a shared collector before the proxy starts serving.
func (p *Proxy) SetMetrics(m *Metrics) {
	p.metrics = m
	for _, b := range p.backends {
		b.metrics = m
	}
	if p.defaultBck != nil {
		p.defaultBck.metrics = m
	}
}

func (m *Metrics) connState(c net.Conn, state http.ConnState) {
	if state == http.StateClosed {
		if tc, ok := c.(*tls.Conn); ok && !tc.ConnectionState().HandshakeComplete {
			m.handshakeErrors.Add(1)
		}
	}
}

func (m *Metrics) observeResponse(resp hooks.ResponseCtx) {
	if m == nil {
		return
	}
	class := resp.Status / 100
	if class < 1 || class >= len(statusClasses) {
		class = 0
	}
	seconds := resp.Latency.Seconds()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests.byClass[class]++
	m.requests.count++
	m.requests.sum += seconds
	for i, bound := range durationBounds {
		if seconds <= bound {
			m.requests.buckets[i]++
		}
	}
}

// ServeHTTP emits the Prometheus text exposition format (0.0.4).
func (m *Metrics) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	// Keep histogram counts consistent and release the lock before I/O.
	m.mu.Lock()
	s := m.requests
	m.mu.Unlock()

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, `# HELP suhaibserver_active_connections Routed connections currently being served.
# TYPE suhaibserver_active_connections gauge
suhaibserver_active_connections{mode="http"} %d
suhaibserver_active_connections{mode="tcp"} %d
# HELP suhaibserver_handshake_errors_total Failed ClientHello reads and local TLS handshakes.
# TYPE suhaibserver_handshake_errors_total counter
suhaibserver_handshake_errors_total{stage="sniff"} %d
suhaibserver_handshake_errors_total{stage="tls"} %d
# HELP suhaibserver_origin_errors_total Failed HTTP proxy operations or TCP origin dials.
# TYPE suhaibserver_origin_errors_total counter
suhaibserver_origin_errors_total{mode="http"} %d
suhaibserver_origin_errors_total{mode="tcp"} %d
# HELP suhaibserver_http_requests_total Completed proxied requests by response status class.
# TYPE suhaibserver_http_requests_total counter
`, m.activeHTTP.Load(), m.activeTCP.Load(), m.sniffErrors.Load(), m.handshakeErrors.Load(), m.httpErrors.Load(), m.tcpErrors.Load())
	for i, name := range statusClasses {
		fmt.Fprintf(w, "suhaibserver_http_requests_total{status_class=%q} %d\n", name, s.byClass[i])
	}
	fmt.Fprintln(w, "# HELP suhaibserver_http_request_duration_seconds Duration of proxied requests.")
	fmt.Fprintln(w, "# TYPE suhaibserver_http_request_duration_seconds histogram")
	for i, bound := range durationBounds {
		fmt.Fprintf(w, "suhaibserver_http_request_duration_seconds_bucket{le=\"%g\"} %d\n", bound, s.buckets[i])
	}
	fmt.Fprintf(w, "suhaibserver_http_request_duration_seconds_bucket{le=\"+Inf\"} %d\n", s.count)
	fmt.Fprintf(w, "suhaibserver_http_request_duration_seconds_sum %g\n", s.sum)
	fmt.Fprintf(w, "suhaibserver_http_request_duration_seconds_count %d\n", s.count)
}
