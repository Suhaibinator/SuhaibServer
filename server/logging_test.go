package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// An embedder's logger gets the messages, and it decides about their level.
func TestApplicationKeepsItsLogger(t *testing.T) {
	core, logs := observer.New(zap.DebugLevel)
	for name, logger := range map[string]*zap.Logger{"own": zap.New(core), "none": zap.NewNop()} {
		t.Run(name, func(t *testing.T) {
			defer zap.ReplaceGlobals(logger)()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			listening := 0
			listen := func(network, _ string) (net.Listener, error) {
				require.Same(t, logger, zap.L())
				if listening++; listening == 2 {
					cancel()
				}
				return net.Listen(network, "127.0.0.1:0")
			}
			err := run(ctx, &Config{
				HttpPort: "0", HttpsPort: "0", LogLevel: "error",
				Backends: []BackendConfig{{Hostname: "tcp.example.com", OriginServer: "127.0.0.1", OriginPort: "443"}},
			}, listen, time.Second)
			require.ErrorIs(t, err, context.Canceled)
			require.Equal(t, 2, listening)
			require.Same(t, logger, zap.L())
		})
	}
	require.NotEmpty(t, logs.FilterMessage("Created Backend struct").All())
}

func TestServersShareLogger(t *testing.T) {
	start := func(level zapcore.Level) (stop func()) {
		t.Helper()
		stop, err := startLogging(level)
		require.NoError(t, err)
		return stop
	}
	require.Same(t, initialLogger, zap.L())
	stopFirst := start(zap.InfoLevel)
	shared := zap.L()
	require.Equal(t, zap.InfoLevel, shared.Level())
	stopSecond := start(zap.DebugLevel)
	require.Same(t, shared, zap.L())
	require.Equal(t, zap.DebugLevel, shared.Level())
	stopThird := start(zap.InfoLevel)
	stopSecond()
	require.Equal(t, zap.InfoLevel, shared.Level())
	stopFirst()
	require.Same(t, shared, zap.L(), "one server still runs")
	stopThird()
	require.Same(t, initialLogger, zap.L())

	// The application sets a logger while a server runs.
	own := zap.NewExample()
	stop := start(zap.InfoLevel)
	restore := zap.ReplaceGlobals(own)
	stop()
	require.Same(t, own, zap.L())
	restore()
	zap.ReplaceGlobals(initialLogger)
}

// Without a logger of the application, the server logs from the beginning.
func TestSetupIsLogged(t *testing.T) {
	stderr := os.Stderr
	defer func() { os.Stderr = stderr }()
	f, err := os.CreateTemp(t.TempDir(), "")
	require.NoError(t, err)
	defer f.Close()
	os.Stderr = f
	cfg := &Config{LogLevel: "Debug", Backends: []BackendConfig{{
		Hostname: "one.test", OriginServer: "127.0.0.1", OriginPort: "80", TerminateTLS: true, TLSCertFile: "no-such-file", TLSKeyFile: "no-such-file",
	}}}
	require.ErrorContains(t, Run(t.Context(), cfg), "no-such-file")
	require.Same(t, initialLogger, zap.L())
	_, err = f.Seek(0, io.SeekStart)
	require.NoError(t, err)
	printed, err := io.ReadAll(f)
	require.NoError(t, err)
	require.Contains(t, string(printed), `"msg":"Created Backend struct"`)
	require.NotContains(t, string(printed), `"level":"error"`)
}

// A client can close its connection at any time. The origin is fine, and the
// operator must not look for the cause there.
func TestClosedConnectionIsNotAnOriginFailure(t *testing.T) {
	arrived, ended := make(chan struct{}), make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/silent" {
			rc := http.NewResponseController(w)
			_ = rc.EnableFullDuplex()
			_, _ = io.WriteString(w, "part")
			_ = rc.Flush()
		}
		arrived <- struct{}{}
		if _, err := io.Copy(io.Discard, r.Body); err == nil {
			<-r.Context().Done()
		}
		ended <- struct{}{}
	}))
	defer origin.Close()
	host, port, err := net.SplitHostPort(origin.Listener.Addr().String())
	require.NoError(t, err)
	core, logs := observer.New(zap.InfoLevel)
	defer zap.ReplaceGlobals(zap.New(core))()
	t.Run("clients", func(t *testing.T) { // The proxy has stopped once this returns.
		p := startPolicyProxy(t, nil,
			BackendConfig{Hostname: "standard.test", OriginServer: host, OriginPort: port},
			BackendConfig{Hostname: "direct.test", OriginServer: host, OriginPort: port, DirectHTTPMaxIdle: 8},
			BackendConfig{Hostname: "pool.test", OriginServer: host, OriginPort: port,
				Routes: []RouteConfig{{PathPrefix: "/", Origins: []OriginConfig{{OriginServer: host, OriginPort: port}}}}},
		)
		for _, name := range []string{"standard.test", "direct.test", "pool.test"} {
			for _, proto := range []string{"h1", "h2", "h3"} {
				for _, path := range []string{"/silent", "/part", "/empty", "/upload"} {
					client := p.transport(t, name, proto)
					leave := closeConnections(client)
					req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+p.secure+path, nil)
					require.NoError(t, err)
					switch path {
					case "/empty": // Says that it has no body, unlike a GET over HTTP/3.
						req.Method = http.MethodPost
					case "/upload": // The response starts before it has ended.
						body, upload := io.Pipe()
						defer upload.Close()
						go io.WriteString(upload, "part")
						req.Method, req.Body, req.ContentLength = http.MethodPost, body, -1
					}
					req.Host = name
					responded := make(chan struct{})
					go func() {
						defer close(responded)
						if resp, err := client.RoundTrip(req); err == nil {
							// Then the proxy waits for more, and no write fails.
							_, _ = io.ReadFull(resp.Body, make([]byte, 4))
						}
					}()
					<-arrived
					// Over HTTP/1.1, Go's server holds the response back during the upload.
					if path != "/silent" && (path != "/upload" || proto != "h1") {
						<-responded
					}
					leave()
					<-ended
				}
			}
		}
	})
	require.NotEmpty(t, logs.FilterMessage("New connection").All())
	for _, e := range logs.All() {
		require.Less(t, e.Level, zap.WarnLevel, "%s: %v", e.Message, e.ContextMap())
	}
}

// Go's and quic-go's servers report some errors only in their own logs. All of
// these must be ours.
func TestServerErrorsAreLogged(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	defer zap.ReplaceGlobals(zap.New(core))()
	check := func(t *testing.T, level zapcore.Level, message, detail string) {
		t.Helper()
		require.Eventually(t, func() bool { return logs.Len() > 0 }, 5*time.Second, time.Millisecond)
		entry := logs.TakeAll()[0]
		require.Equal(t, level, entry.Level)
		require.Equal(t, message, entry.Message)
		require.Contains(t, entry.ContextMap()["detail"], detail)
	}
	// Running out of file descriptors.
	exhausted := func(t *testing.T) net.Listener {
		return &exhaustedListener{Listener: lifecycleListener(t), fail: 1, accepted: make(chan struct{})}
	}
	t.Run("redirect", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			done <- serve(ctx, exhausted(t), lifecycleListener(t), newStaticRoutes(&Config{}, nil), time.Second)
		}()
		check(t, zap.WarnLevel, "HTTP server error", "Accept error")
		cancel()
		<-done
	})
	t.Run("metrics", func(t *testing.T) {
		_, stop, err := startMetrics("127.0.0.1:0", func(string, string) (net.Listener, error) { return exhausted(t), nil })
		require.NoError(t, err)
		defer stop()
		check(t, zap.WarnLevel, "HTTP server error", "Accept error")
	})
	// The other servers of a backend are covered in internal/backend.
	t.Run("HTTP/3 panic", func(t *testing.T) {
		p := startPolicyProxy(t, nil, BackendConfig{Hostname: "one.test"})
		p.routes.mu.Lock() // Each connection takes it as well.
		p.routes.current.backends["one.test"].SetOriginTransport(roundTripperFunc(func(*http.Request) (*http.Response, error) {
			panic("broken transport")
		}))
		p.routes.mu.Unlock()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+p.secure, nil)
		require.NoError(t, err)
		req.Host = "one.test"
		_, err = p.transport(t, "one.test", "h3").RoundTrip(req)
		require.Error(t, err)
		check(t, zap.ErrorLevel, "HTTP server panic", "broken transport")
	})
}
