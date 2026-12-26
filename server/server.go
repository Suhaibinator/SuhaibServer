package server

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
)

// RunWithConfigFile loads the YAML or JSON configuration from the provided path and starts
// SuhaibServer. The call blocks until the provided context is cancelled or an error occurs.
func RunWithConfigFile(ctx context.Context, configFilePath string) error {
	return RunWithReload(ctx, configFilePath, nil)
}

// RunWithReload serves a configuration file and reloads it on each notification.
// The caller controls signal registration. Closing reload disables further updates.
// Failed updates are logged and leave the current configuration in service.
func RunWithReload(ctx context.Context, configFilePath string, reload <-chan os.Signal) error {
	cfg, err := config.LoadConfig(configFilePath)
	if err != nil {
		return err
	}
	return runWithReload(ctx, cfg, net.Listen, defaultGrace, configFilePath, reload)
}

const defaultGrace = 30 * time.Second

// Run serves until a listener fails or ctx is cancelled. On cancellation it
// stops accepting traffic, drains requests and tunnels for up to 30 seconds,
// then closes remaining connections and returns ctx.Err().
//
// It logs to zap's global logger. If the application has not set one, the server
// does while it runs, at cfg.LogLevel.
func Run(ctx context.Context, cfg *Config) error {
	return run(ctx, cfg, net.Listen, defaultGrace)
}

func run(ctx context.Context, cfg *Config, listen func(network, address string) (net.Listener, error), gracePeriod time.Duration) error {
	return runWithReload(ctx, cfg, listen, gracePeriod, "", nil)
}

func runWithReload(ctx context.Context, cfg *Config, listen func(network, address string) (net.Listener, error), gracePeriod time.Duration, path string, reload <-chan os.Signal) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	stopLogging, err := startLogging(parseLogLevel(cfg))
	if err != nil {
		return err
	}
	defer stopLogging()
	cfg, backends, err := prepareConfig(cfg)
	if err != nil {
		return err
	}

	// Only public sockets may be shared. Metrics belong to one process.
	listenPublic := listen
	if cfg.ReusePort {
		lc := reusePortConfig()
		listenPublic = func(network, address string) (net.Listener, error) {
			return lc.Listen(ctx, network, address)
		}
	}

	// Bind both ports before starting either accept loop. A failed startup
	// must never leave a redirect listener behind in the embedding process.
	httpLn, err := listenPublic("tcp", ":"+cfg.HttpPort)
	if err != nil {
		return fmt.Errorf("listen HTTP on port %s: %w", cfg.HttpPort, config.ExplainPermission(err, config.NeedsPort))
	}
	httpsLn, err := listenPublic("tcp", ":"+cfg.HttpsPort)
	if err != nil {
		_ = httpLn.Close()
		return fmt.Errorf("listen HTTPS on port %s: %w", cfg.HttpsPort, config.ExplainPermission(err, config.NeedsPort))
	}

	metrics, stopMetrics, err := startMetrics(cfg.MetricsAddr, listen)
	if err != nil {
		_ = httpLn.Close()
		_ = httpsLn.Close()
		return err
	}
	defer stopMetrics()
	stopACME := func() {
		for _, b := range backends {
			b.StopACME()
		}
	}
	defer stopACME()
	routes := newStaticRoutes(cfg, backends)
	routes.SetMetrics(metrics)
	if reload != nil {
		manager := newReloadableRoutes(routes)
		stop := manager.watch(ctx, cfg, path, reload)
		defer stop()
		return serve(ctx, httpLn, httpsLn, manager, gracePeriod, stopACME)
	}
	return serve(ctx, httpLn, httpsLn, routes, gracePeriod, stopACME)
}
