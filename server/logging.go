package server

import (
	"slices"
	"strings"
	"sync"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// The proxy writes to zap's global logger. An application that has set its own
// gets the messages there. Otherwise, the servers of the process share one,
// which stays the global logger until the last of them stops.
var sharedLogger struct {
	mu      sync.Mutex
	levels  []zapcore.Level // of the running servers
	level   zap.AtomicLevel // the lowest of them
	logger  *zap.Logger
	restore func()
}

// initialLogger is zap's own and discards everything, unless a package that was
// initialized before this one has set another.
var initialLogger = zap.L()

func applicationHasLogger() bool {
	return zap.L() != initialLogger || initialLogger.Core().Enabled(zapcore.FatalLevel)
}

// startLogging makes sure that a server's messages are logged until stop.
func startLogging(level zapcore.Level) (stop func(), err error) {
	s := &sharedLogger
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.levels) == 0 {
		if applicationHasLogger() {
			return func() {}, nil
		}
		cfg := zap.NewProductionConfig()
		cfg.Level.SetLevel(level)
		logger, err := cfg.Build()
		if err != nil {
			return nil, err
		}
		s.level, s.logger, s.restore = cfg.Level, logger, zap.ReplaceGlobals(logger)
	}
	s.levels = append(s.levels, level)
	s.level.SetLevel(slices.Min(s.levels))

	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		i := slices.Index(s.levels, level)
		s.levels = slices.Delete(s.levels, i, i+1)
		if len(s.levels) > 0 {
			s.level.SetLevel(slices.Min(s.levels))
			return
		}
		if zap.L() == s.logger { // The application may have set its own since.
			s.restore()
		}
		_ = s.logger.Sync()
	}, nil
}

// parseLogLevel leaves it to the validation to report an unknown level.
func parseLogLevel(cfg *Config) zapcore.Level {
	if cfg != nil && cfg.LogLevel != "" {
		if level, err := zapcore.ParseLevel(strings.ToLower(cfg.LogLevel)); err == nil {
			return level
		}
	}
	return zapcore.InfoLevel
}
