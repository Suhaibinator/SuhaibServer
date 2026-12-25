package server

import (
	"context"
	"io"
	"net"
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
