package server

import (
	"errors"
	"maps"
	"strings"
)

func acmeSettings(c *Config) map[string]ACMEConfig {
	settings := make(map[string]ACMEConfig)
	for _, b := range c.Backends {
		if b.ACME != nil {
			settings[strings.ToLower(b.Hostname)] = *b.ACME
		}
	}
	return settings
}

func checkACMEFields(old, candidate *Config) error {
	if !maps.Equal(acmeSettings(old), acmeSettings(candidate)) {
		return errors.New("changing ACME hostnames or settings requires a restart")
	}
	return nil
}

// Keep one autocert manager per host across reloads. The fresh TLS config still
// owns client authentication and other per-generation settings. Both configs
// have already passed checkACMEFields before the candidate is published.
func reuseACME(cfg *Config, old, next *staticRoutes) {
	for _, b := range cfg.Backends {
		if b.ACME != nil {
			next.backends[b.Hostname].InboundTLSConfig.GetCertificate = old.GetBackend(b.Hostname).InboundTLSConfig.GetCertificate
		}
	}
}
