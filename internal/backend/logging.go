package backend

import (
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"go.uber.org/zap"
)

// During an outage, every request fails. Of all failures of a backend's
// origins, only the first few in each period are logged.
const (
	failureLogPeriod = 10 * time.Second
	failureLogBurst  = 5
)

type failureLog struct {
	mu      sync.Mutex
	start   time.Time // of the current period
	logged  int       // in the current period
	omitted int       // since the last logged failure
}

// allow reports whether to log a failure, and how many were left out before it.
func (l *failureLog) allow(now time.Time) (omitted int, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.start) >= failureLogPeriod {
		l.start, l.logged = now, 0
	}
	if l.logged == failureLogBurst {
		l.omitted++
		return 0, false
	}
	l.logged++
	omitted, l.omitted = l.omitted, 0
	return omitted, true
}

// logOriginFailure tells the operator what clients must not see: internal
// addresses and the reason why an origin failed.
func (b *Backend) logOriginFailure(msg string, err error, fields ...zap.Field) {
	omitted, ok := b.failures.allow(time.Now())
	if !ok {
		return
	}
	if b.origins == nil { // Otherwise, the error says which origin it was.
		fields = append(fields, zap.String("origin", net.JoinHostPort(b.OriginServer, b.OriginPort)))
	}
	if omitted > 0 {
		fields = append(fields, zap.Int("omitted", omitted))
	}
	zap.L().Warn(msg, append(fields, originErrorField(err))...)
}

// originErrorField limits the text of an error, because it can quote a response:
// all that an origin has sent if that is not HTTP.
func originErrorField(err error) zap.Field {
	return zap.String("error", clip(err.Error(), 1024))
}

// logRequestFailure explains a 502 or 504.
func (b *Backend) logRequestFailure(err error, host, target string) {
	b.logOriginFailure("Request to the origin failed", err, requestFields(host, target)...)
}

const cutResponse = "Response from the origin was cut short"

// logCutResponse is for a response that failed after its header was sent.
func (b *Backend) logCutResponse(err error, host, target string) {
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	b.logOriginFailure(cutResponse, err, requestFields(host, target)...)
}

func logClientFailure(r *http.Request, err error) {
	zap.L().Debug("Request failed because of the client", zap.String("remoteAddr", r.RemoteAddr), zap.Error(err))
}

func requestFields(host, target string) []zap.Field {
	return []zap.Field{
		zap.String("host", clip(host, config.MaxHostnameLen)),
		zap.String("url", logTarget(target)),
	}
}

// logTarget is what the log may contain of a request target: the path and the
// names of the query parameters. Values can be secret, and so can a parameter
// without a name. Clients choose the length, so there is a limit.
func logTarget(target string) string {
	const limit = 256
	out, query, _ := strings.Cut(target, "?")
	sep := "?"
	for query != "" && len(out) < limit {
		var param string
		param, query, _ = strings.Cut(query, "&")
		name, value, _ := strings.Cut(param, "=")
		if strings.Trim(value, "=") == "" { // Base64 can end with "=".
			name = ""
		}
		out += sep + clip(name, limit) + "=***"
		sep = "&"
	}
	return clip(out, limit)
}

func clip(s string, limit int) string { return s[:min(len(s), limit)] }

// HTTPErrorLog passes on what net/http's servers would print to standard error.
var HTTPErrorLog = log.New(httpErrorWriter{}, "", 0)

// HTTP3ErrorLog does the same for quic-go's server. It leaves out debug messages,
// which contain the values of query parameters.
var HTTP3ErrorLog = slog.New(slog.NewTextHandler(httpErrorWriter{}, nil))

type httpErrorWriter struct{}

func (httpErrorWriter) Write(p []byte) (int, error) {
	text := strings.TrimSpace(string(p))
	if handshake, ok := strings.CutPrefix(text, "http: TLS handshake error from "); ok {
		remoteAddr, reason, _ := strings.Cut(handshake, ": ")
		logHandshakeError(remoteAddr, errors.New(reason))
	} else if strings.HasPrefix(text, "http2: server: error reading preface from client ") {
		// The client has reset its connection right after the handshake.
		zap.L().Info("HTTP server error", zap.String("detail", text))
	} else if strings.Contains(text, "panic serving") {
		zap.L().Error("HTTP server panic", zap.String("detail", text))
	} else {
		zap.L().Warn("HTTP server error", zap.String("detail", text))
	}
	return len(p), nil
}

// Clients cause failed handshakes at will, so this is not a warning.
func logHandshakeError(remoteAddr string, err error) {
	zap.L().Info("TLS handshake failed", zap.String("remoteAddr", remoteAddr), zap.Error(err))
}

// proxyErrorWriter is for the ErrorLog of a backend's ReverseProxy, which
// reports there when it cannot read the rest of a response.
type proxyErrorWriter struct{ b *Backend }

func (w proxyErrorWriter) Write(p []byte) (int, error) {
	text := strings.TrimSpace(string(p))
	if reason, ok := strings.CutPrefix(text, "httputil: ReverseProxy read error during body copy: "); ok {
		w.b.logOriginFailure(cutResponse, errors.New(reason))
	} else {
		zap.L().Warn("Reverse proxy error", zap.String("detail", text))
	}
	return len(p), nil
}
