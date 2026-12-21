package server

import (
	"fmt"

	"github.com/Suhaibinator/SuhaibServer/internal/backend"
	"github.com/Suhaibinator/SuhaibServer/internal/config"
)

// Configuration types for programs embedding SuhaibServer.
type (
	ACMEConfig       = config.ACMEConfig
	Config           = config.Config
	BackendConfig    = config.BackendConfig
	OriginConfig     = config.OriginConfig
	RouteConfig      = config.RouteConfig
	SniSnifferConfig = config.SniSnifferConfig
	Duration         = config.Duration
	MTLSPolicy       = config.MTLSPolicy
	BackendHooks     = config.BackendHooks
	HookConfig       = config.HookConfig
	HookMatchConfig  = config.HookMatchConfig
)

// ValidateFile checks a YAML or JSON file using the same rules as RunWithConfigFile.
// It neither opens listeners nor dials origins.
func ValidateFile(path string) error {
	cfg, err := config.LoadConfig(path)
	if err != nil {
		return err
	}
	return Validate(cfg)
}

// Validate checks an in-memory configuration, including registered hooks and
// certificate files, without opening listeners or changing the supplied values.
func Validate(cfg *Config) error {
	_, _, err := prepareConfig(cfg)
	return err
}

// prepareConfig builds exactly the backends that Run will serve.
func prepareConfig(cfg *Config) (*Config, map[string]*backend.Backend, error) {
	cfg, err := cfg.Prepared()
	if err != nil {
		return nil, nil, err
	}
	plans, err := cfg.ResolveBackendHooks()
	if err != nil {
		return nil, nil, fmt.Errorf("Hooks: %w", err)
	}
	backends := make(map[string]*backend.Backend, len(cfg.Backends))
	for i, b := range cfg.Backends {
		be, err := backend.NewBackendFromConfig(b, plans[b.Hostname])
		if err != nil {
			return nil, nil, fmt.Errorf("Backends[%d] (%s): %w", i, b.Hostname, err)
		}
		backends[b.Hostname] = be
	}
	return cfg, backends, nil
}
