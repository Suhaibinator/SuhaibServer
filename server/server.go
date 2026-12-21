package server

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// parseLogLevel tries to parse the user-provided level string into a zapcore.Level.
func parseLogLevel(levelStr string) zapcore.Level {
	if levelStr == "" {
		return zapcore.InfoLevel
	}

	lvl, err := zapcore.ParseLevel(strings.ToLower(levelStr))
	if err != nil {
		fmt.Printf("Unknown log level %q; defaulting to INFO\n", levelStr)
		return zapcore.InfoLevel
	}
	log.Printf("Log level set to %s\n", lvl)
	return lvl
}

// RunWithConfigFile loads the YAML or JSON configuration from the provided path and starts
// SuhaibServer. The call blocks until the provided context is cancelled or an error occurs.
func RunWithConfigFile(ctx context.Context, configFilePath string) error {
	cfg, err := config.LoadConfig(configFilePath)
	if err != nil {
		return err
	}
	return Run(ctx, cfg)
}

// Run serves until a listener fails or ctx is cancelled. On cancellation it
// stops accepting traffic, drains requests and tunnels for up to 30 seconds,
// then closes remaining connections and returns ctx.Err().
func Run(ctx context.Context, cfg *Config) error {
	return run(ctx, cfg, net.Listen, 30*time.Second)
}

func run(ctx context.Context, cfg *Config, listen func(network, address string) (net.Listener, error), gracePeriod time.Duration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg, backends, err := prepareConfig(cfg)
	if err != nil {
		return err
	}

	lvl := parseLogLevel(cfg.LogLevel)
	zapCfg := zap.NewProductionConfig()
	zapCfg.Level = zap.NewAtomicLevelAt(lvl)
	logger, err := zapCfg.Build()
	if err != nil {
		return err
	}
	defer logger.Sync()
	restore := zap.ReplaceGlobals(logger)
	defer restore()

	// Bind both ports before starting either accept loop. A failed startup
	// must never leave a redirect listener behind in the embedding process.
	httpLn, err := listen("tcp", ":"+cfg.HttpPort)
	if err != nil {
		return fmt.Errorf("listen HTTP on port %s: %w", cfg.HttpPort, err)
	}
	httpsLn, err := listen("tcp", ":"+cfg.HttpsPort)
	if err != nil {
		_ = httpLn.Close()
		return fmt.Errorf("listen HTTPS on port %s: %w", cfg.HttpsPort, err)
	}

	routes := newStaticRoutes(cfg, backends)
	return serve(ctx, httpLn, httpsLn, routes, gracePeriod)
}
