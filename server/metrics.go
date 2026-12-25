package server

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/backend"
	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"go.uber.org/zap"
)

func startMetrics(addr string, listen func(string, string) (net.Listener, error)) (*backend.Metrics, func(), error) {
	if addr == "" {
		return nil, func() {}, nil
	}
	ln, err := listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listening for metrics on %s: %w", addr, config.ExplainPermission(err, config.NeedsPort))
	}
	m := &backend.Metrics{}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m)
	srv := &http.Server{
		Handler:           mux,
		ErrorLog:          backend.HTTPErrorLog,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			zap.L().Error("metrics server stopped", zap.Error(err))
		}
	}()
	return m, func() {
		_ = srv.Close()
		<-done
	}, nil
}
