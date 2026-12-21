package config

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"go.uber.org/zap/zapcore"
)

// Prepared applies defaults and checks configuration without changing the
// caller's values. File and in-memory configurations use the same rules.
func (c *Config) Prepared() (*Config, error) {
	if c == nil {
		return nil, fmt.Errorf("configuration is required")
	}
	cfg := *c
	cfg.Backends = slices.Clone(c.Backends)
	if cfg.HttpPort == "" {
		cfg.HttpPort = "80"
	}
	if cfg.HttpsPort == "" {
		cfg.HttpsPort = "443"
	}
	if cfg.SniSniffer.MaxReadSize == 0 {
		cfg.SniSniffer.MaxReadSize = 4096
	}
	if cfg.SniSniffer.Timeout.Duration == 0 {
		cfg.SniSniffer.Timeout.Duration = 5 * time.Second
	}
	if cfg.CertsPath == "" {
		cfg.CertsPath = "/etc/certs"
	}
	// Keep relative filenames stable if a loaded configuration is reused.
	dir, err := filepath.Abs(cfg.CertsPath)
	if err != nil {
		return nil, fmt.Errorf("CertsPath: %w", err)
	}
	cfg.CertsPath = dir
	cfg.resolveCertPaths(dir)
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) validate() error {
	if c.LogLevel != "" {
		if _, err := zapcore.ParseLevel(strings.ToLower(c.LogLevel)); err != nil {
			return fmt.Errorf("LogLevel: %w", err)
		}
	}
	httpPort, err := strconv.ParseUint(c.HttpPort, 10, 16)
	if err != nil {
		return fmt.Errorf("HttpPort: expected a port from 0 to 65535")
	}
	httpsPort, err := strconv.ParseUint(c.HttpsPort, 10, 16)
	if err != nil {
		return fmt.Errorf("HttpsPort: expected a port from 0 to 65535")
	}
	if httpPort != 0 && httpPort == httpsPort {
		return fmt.Errorf("HttpPort and HttpsPort must differ unless both are ephemeral (0)")
	}
	// A minimal ClientHello with a one-byte SNI name uses 9 bytes of
	// record and handshake headers, 43 of hello fields and 10 of SNI.
	if c.SniSniffer.MaxReadSize < 62 {
		return fmt.Errorf("SniSniffer.MaxReadSize must be at least 62 bytes for a ClientHello with SNI")
	}
	if c.SniSniffer.Timeout.Duration < 0 {
		return fmt.Errorf("SniSniffer.Timeout must not be negative")
	}
	if len(c.Backends) == 0 {
		return fmt.Errorf("Backends: at least one backend is required")
	}
	if err := validateBackendHostnames(c.Backends); err != nil {
		return err
	}
	for i, b := range c.Backends {
		if err := validateBackend(b); err != nil {
			return fmt.Errorf("Backends[%d] (%s): %w", i, b.Hostname, err)
		}
	}
	for i, h := range c.Hooks {
		if h.Kind != hooks.OnRequestReceived && h.Kind != hooks.OnRequestCompleted {
			return fmt.Errorf("Hooks[%d].kind: invalid hook kind %q", i, h.Kind)
		}
		if h.Timeout.Duration < 0 {
			return fmt.Errorf("Hooks[%d].timeout must not be negative", i)
		}
	}
	return nil
}

func validateBackendHostnames(backends []BackendConfig) error {
	seen := make(map[string]int)
	for i, b := range backends {
		host := strings.ToLower(strings.TrimSuffix(b.Hostname, "."))
		if !validHost(host) {
			return fmt.Errorf("Backends[%d].Hostname: expected a hostname without a port", i)
		}
		if previous, ok := seen[host]; ok {
			return fmt.Errorf("Backends[%d].Hostname duplicates Backends[%d].Hostname %q", i, previous, host)
		}
		seen[host] = i
	}
	return nil
}

func validHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}

func validateOrigin(b BackendConfig) error {
	if b.OriginScheme != "" && b.OriginScheme != "http" && b.OriginScheme != "https" {
		return fmt.Errorf("OriginScheme must be http or https")
	}
	if _, err := netip.ParseAddr(b.OriginServer); err != nil && !validHost(strings.TrimSuffix(b.OriginServer, ".")) {
		return fmt.Errorf("OriginServer must be a hostname or IP address without a scheme, port or path")
	}
	if port, err := strconv.ParseUint(b.OriginPort, 10, 16); err != nil || port == 0 {
		return fmt.Errorf("OriginPort: expected a port from 1 to 65535")
	}
	return nil
}

func validateBackend(b BackendConfig) error {
	if err := validateOrigin(b); err != nil {
		return err
	}
	if !b.TerminateTLS {
		if b.MTLSEnabled || b.MTLSPolicy != nil || b.TLSCertFile != "" || b.TLSKeyFile != "" || b.RootCAFile != "" {
			return fmt.Errorf("MtlsEnabled, MtlsPolicy, TlsCertFile, TlsKeyFile and RootCAFile require TerminateTLS")
		}
		if len(b.Hooks.OnRequestReceived) > 0 || len(b.Hooks.OnRequestCompleted) > 0 {
			return fmt.Errorf("Hooks require TerminateTLS")
		}
		return nil
	}
	if b.TLSCertFile == "" || b.TLSKeyFile == "" {
		return fmt.Errorf("TlsCertFile and TlsKeyFile are required for TerminateTLS")
	}
	if b.MTLSEnabled && b.RootCAFile == "" {
		return fmt.Errorf("RootCAFile is required for MtlsEnabled")
	}
	if !b.MTLSEnabled && (b.MTLSPolicy != nil || b.RootCAFile != "") {
		return fmt.Errorf("MtlsPolicy and RootCAFile require MtlsEnabled")
	}
	return nil
}
