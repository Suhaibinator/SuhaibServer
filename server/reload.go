package server

import (
	"context"
	"errors"
	"net"
	"os"
	"reflect"
	"sync"

	"github.com/Suhaibinator/SuhaibServer/internal/backend"
	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"go.uber.org/zap"
)

// A connection pins its original routes until it closes, including subsequent
// requests on the same HTTP keep-alive connection. The mutex is never held
// during file I/O, network I/O or shutdown.
type reloadableRoutes struct {
	mu      sync.Mutex
	current *staticRoutes
	refs    map[*staticRoutes]int // one reference for current plus one per connection

	// Routes that a reload has replaced and that no connection uses any longer.
	// Add to it only while mu is held and current is set, so before shutdown waits.
	retiring sync.WaitGroup
}

func newReloadableRoutes(initial *staticRoutes) *reloadableRoutes {
	return &reloadableRoutes{current: initial, refs: map[*staticRoutes]int{initial: 1}}
}

func (r *reloadableRoutes) GetBackend(host string) *backend.Backend {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current == nil {
		return nil
	}
	return r.current.GetBackend(host)
}

func (r *reloadableRoutes) acquire() *staticRoutes {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current != nil {
		r.refs[r.current]++
	}
	return r.current
}

func (r *reloadableRoutes) HandleConnectionContext(ctx context.Context, conn net.Conn) {
	routes := r.acquire()
	if routes == nil {
		_ = conn.Close()
		return
	}
	defer r.release(routes)
	routes.HandleConnectionContext(ctx, conn)
}

func (r *reloadableRoutes) release(routes *staticRoutes) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current == nil { // Shutdown owns all remaining routes.
		return
	}
	r.refs[routes]--
	if r.refs[routes] == 0 {
		delete(r.refs, routes)
		// Completion hooks can still run for long. A reload does not wait for them.
		r.retiring.Go(func() { retireRoutes(routes) })
	}
}

func retireRoutes(routes *staticRoutes) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultGrace)
	defer cancel()
	if err := routes.shutdown(ctx, nil); err != nil {
		zap.S().Warnf("Retiring old routes: %v", err)
	}
}

func (r *reloadableRoutes) shutdown(ctx context.Context, http3Done <-chan struct{}) error {
	r.mu.Lock()
	all := r.refs
	r.refs, r.current = nil, nil
	r.mu.Unlock()

	// Drain all generations concurrently within the same shutdown deadline.
	results := make(chan error, len(all))
	for routes := range all {
		go func() { results <- routes.shutdown(ctx, http3Done) }()
	}
	var err error
	for range all {
		err = errors.Join(err, <-results)
	}
	// These started earlier with the same grace period, so they do not take longer.
	r.retiring.Wait()
	return err
}

func checkRestartRequired(old, candidate *Config) error {
	if old.ReusePort != candidate.ReusePort {
		return errors.New("changing ReusePort requires a restart")
	}
	if old.HTTP3 != candidate.HTTP3 {
		return errors.New("changing HTTP3 requires a restart")
	}
	if old.MetricsAddr != candidate.MetricsAddr {
		return errors.New("changing MetricsAddr requires a restart")
	}
	if err := checkACMEFields(old, candidate); err != nil {
		return err
	}
	if old.HttpPort != candidate.HttpPort || old.HttpsPort != candidate.HttpsPort || parseLogLevel(old) != parseLogLevel(candidate) {
		return errors.New("changing HttpPort, HttpsPort or LogLevel requires a restart")
	}
	return nil
}

func (r *reloadableRoutes) reload(initial *Config, path string) error {
	cfg, err := config.LoadConfig(path)
	if err != nil {
		return err
	}
	if err := checkRestartRequired(initial, cfg); err != nil {
		return err
	}
	cfg, backends, err := prepareConfig(cfg)
	if err != nil {
		return err
	}
	next := newStaticRoutes(cfg, backends)

	r.mu.Lock()
	old := r.current
	if old == nil {
		r.mu.Unlock()
		retireRoutes(next)
		return context.Canceled
	}
	next.SetMetrics(old.Metrics())
	reuseACME(cfg, old, next)
	// The same name can be written in several ways.
	before := make(map[string]*backend.Backend, len(old.backends))
	for host, b := range old.backends {
		name, _ := config.NormalizeBackendHostname(host)
		before[name] = b
	}
	for host, b := range next.backends {
		name, _ := config.NormalizeBackendHostname(host)
		if same := before[name]; same != nil {
			b.ReuseTicketKeys(same)
		}
	}
	r.current = next
	r.refs[next] = 1
	r.mu.Unlock()
	r.release(old)
	// After an edit, no change means that this is not the edited file.
	zap.L().Info("Configuration reloaded", zap.Bool("settingsChanged", !reflect.DeepEqual(old.cfg, next.cfg)))
	return nil
}

// watch serializes updates and returns a function that stops and joins the loop.
func (r *reloadableRoutes) watch(ctx context.Context, cfg *Config, path string, reload <-chan os.Signal) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-reload:
				if !ok || ctx.Err() != nil {
					return
				}
				if err := r.reload(cfg, path); err != nil {
					zap.S().Errorf("Configuration reload failed, keeping previous routes: %v", err)
				}
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
