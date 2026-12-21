package config

import (
	"fmt"
	"strings"
)

// OriginConfig identifies one member of a load-balanced origin pool.
type OriginConfig struct {
	OriginServer    string `yaml:"OriginServer" json:"OriginServer"`
	OriginPort      string `yaml:"OriginPort" json:"OriginPort"`
	OriginScheme    string `yaml:"OriginScheme" json:"OriginScheme"`
	HealthCheckPath string `yaml:"HealthCheckPath" json:"HealthCheckPath"`
}

// RouteConfig selects a pool by a path segment prefix on a terminating backend.
type RouteConfig struct {
	PathPrefix string         `yaml:"PathPrefix" json:"PathPrefix"`
	Origins    []OriginConfig `yaml:"Origins" json:"Origins"`
}

// ValidateOrigins checks the fallback and any path-specific pools.
func (b BackendConfig) ValidateOrigins() error {
	if b.DirectHTTPMaxIdle < 0 {
		return fmt.Errorf("DirectHTTPMaxIdle must not be negative")
	}
	if b.DirectHTTPMaxIdle > 0 {
		if !b.TerminateTLS {
			return fmt.Errorf("DirectHTTPMaxIdle requires TerminateTLS")
		}
		if b.OriginScheme != "" && b.OriginScheme != "http" {
			return fmt.Errorf("DirectHTTPMaxIdle requires an HTTP origin (OriginScheme omitted or http)")
		}
		if b.Origins != nil || len(b.Routes) > 0 {
			return fmt.Errorf("DirectHTTPMaxIdle cannot be combined with Origins or Routes")
		}
	}

	if b.Origins == nil {
		if err := validateOrigin(b); err != nil {
			return err
		}
	} else {
		if b.OriginServer != "" || b.OriginPort != "" || b.OriginScheme != "" {
			return fmt.Errorf("Origins cannot be combined with OriginServer, OriginPort or OriginScheme")
		}
		if err := validatePool(b.Origins, b.TerminateTLS); err != nil {
			return err
		}
	}

	if !b.TerminateTLS && len(b.Routes) > 0 {
		return fmt.Errorf("Routes require TerminateTLS")
	}
	prefixes := make(map[string]bool)
	for i, route := range b.Routes {
		prefix := route.PathPrefix
		if !validOriginPath(prefix) || (prefix != "/" && strings.HasSuffix(prefix, "/")) {
			return fmt.Errorf("Routes[%d].PathPrefix must start with / and have no trailing slash except for /", i)
		}
		if prefixes[prefix] {
			return fmt.Errorf("Routes[%d].PathPrefix duplicates %q", i, prefix)
		}
		prefixes[prefix] = true
		if err := validatePool(route.Origins, true); err != nil {
			return fmt.Errorf("Routes[%d].%w", i, err)
		}
	}
	return nil
}

func validatePool(origins []OriginConfig, terminateTLS bool) error {
	if len(origins) == 0 {
		return fmt.Errorf("Origins must contain at least one origin")
	}
	for i, origin := range origins {
		if err := validateOrigin(BackendConfig{
			OriginServer: origin.OriginServer,
			OriginPort:   origin.OriginPort,
			OriginScheme: origin.OriginScheme,
			TerminateTLS: terminateTLS,
		}); err != nil {
			return fmt.Errorf("Origins[%d].%w", i, err)
		}
		if path := origin.HealthCheckPath; path != "" {
			if !terminateTLS {
				return fmt.Errorf("Origins[%d].HealthCheckPath requires TerminateTLS", i)
			}
			if !validOriginPath(path) {
				return fmt.Errorf("Origins[%d].HealthCheckPath must be an absolute path", i)
			}
		}
	}
	return nil
}

func validOriginPath(path string) bool {
	return strings.HasPrefix(path, "/") && !strings.ContainsAny(path, "?#\r\n")
}
