package config

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"runtime"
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
		cfg.SniSniffer.MaxReadSize = 16384
	}
	if cfg.SniSniffer.Timeout.Duration == 0 {
		cfg.SniSniffer.Timeout.Duration = 5 * time.Second
	}
	if cfg.ClientIdleTimeout.Duration == 0 {
		cfg.ClientIdleTimeout.Duration = 2 * time.Minute
	}
	if cfg.ClientStallTimeout.Duration == 0 {
		cfg.ClientStallTimeout.Duration = 5 * time.Minute
	}
	if cfg.HTTP2UploadWindow == 0 {
		cfg.HTTP2UploadWindow = 4 << 20
	}
	if cfg.MaxIdleConns == 0 {
		cfg.MaxIdleConns = 256
	}
	if cfg.MaxIdleConnsPerHost == 0 {
		cfg.MaxIdleConnsPerHost = 128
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
	if c.ReusePort && runtime.GOOS != "linux" {
		return fmt.Errorf("ReusePort requires Linux")
	}
	if c.MaxIdleConns < 0 {
		return fmt.Errorf("MaxIdleConns must not be negative")
	}
	if c.MaxIdleConnsPerHost < 0 {
		return fmt.Errorf("MaxIdleConnsPerHost must not be negative")
	}
	if _, err := c.TrustedProxyPrefixes(); err != nil {
		return err
	}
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
	if c.MetricsAddr != "" {
		host, port, err := net.SplitHostPort(c.MetricsAddr)
		if err != nil {
			return fmt.Errorf("MetricsAddr: %w", err)
		}
		if _, err := netip.ParseAddr(host); err != nil && host != "" {
			if _, ok := NormalizeHostname(host); !ok {
				return fmt.Errorf("MetricsAddr: expected a hostname or IP address")
			}
		}
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return fmt.Errorf("MetricsAddr: expected a port from 0 to 65535")
		}
		if p != 0 && (p == httpPort || p == httpsPort) {
			return fmt.Errorf("MetricsAddr: port already used by HTTP or HTTPS")
		}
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
	if c.ClientIdleTimeout.Duration < 0 {
		return fmt.Errorf("ClientIdleTimeout must not be negative")
	}
	if c.ClientStallTimeout.Duration < 0 {
		return fmt.Errorf("ClientStallTimeout must not be negative")
	}
	if c.HTTP2UploadWindow < 1<<20 || c.HTTP2UploadWindow > math.MaxInt32 {
		return fmt.Errorf("HTTP2UploadWindow must be from 1048576 (1 MiB) to 2147483647 bytes")
	}
	if c.OriginResponseTimeout.Duration < 0 {
		return fmt.Errorf("OriginResponseTimeout must not be negative")
	}
	if len(c.Backends) == 0 {
		return fmt.Errorf("Backends: at least one backend is required")
	}
	if err := ValidateBackendHostnames(c.Backends); err != nil {
		return err
	}
	for i, b := range c.Backends {
		if c.ReusePort && b.ACME != nil {
			return fmt.Errorf("Backends[%d].ACME cannot share challenge state between ReusePort workers", i)
		}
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
		if u := (url.URL{Host: h.Match.Host}); u.Host != "" && !validHost(u.Hostname()) {
			return fmt.Errorf("Hooks[%d].match.host: %q must be a single hostname, which cannot have a wildcard", i, u.Host)
		}
		if h.Match.PathPrefix != "" {
			if err := checkPathPrefix(h.Match.PathPrefix); err != nil {
				return fmt.Errorf("Hooks[%d].match.path_prefix: %w", i, err)
			}
		}
	}
	return nil
}

// TrustedProxyPrefixes parses TrustedProxies. An address is a prefix of its full
// length. Entries that match nothing, or more than they seem to, are errors.
func (c *Config) TrustedProxyPrefixes() ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for i, s := range c.TrustedProxies {
		prefix, err := netip.ParsePrefix(s)
		if addr, addrErr := netip.ParseAddr(s); addrErr == nil && addr.Zone() == "" {
			prefix, err = netip.PrefixFrom(addr, addr.BitLen()), nil
		}
		switch {
		case err != nil:
			return nil, fmt.Errorf("TrustedProxies[%d]: %q must be an IP address or a prefix such as 10.0.0.0/8, without a zone", i, s)
		case prefix.Addr().Is4In6():
			return nil, fmt.Errorf("TrustedProxies[%d]: write %q as an IPv4 address or prefix", i, s)
		case prefix != prefix.Masked():
			return nil, fmt.Errorf("TrustedProxies[%d]: %q has bits set after the prefix length. Use %s, or the address without a length", i, s, prefix.Masked())
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

func validHost(host string) bool {
	_, ok := NormalizeHostname(host)
	return ok
}

func validateOrigin(b BackendConfig) error {
	if b.OriginScheme != "" && b.OriginScheme != "http" && b.OriginScheme != "https" {
		return fmt.Errorf("OriginScheme must be http or https")
	}
	// Unlike public hostnames, names in private networks can have underscores.
	// Docker Compose uses the name of the service, such as web_app.
	name := strings.ReplaceAll(b.OriginServer, "_", "x")
	if _, err := netip.ParseAddr(b.OriginServer); err != nil && !validHost(name) {
		return fmt.Errorf("OriginServer must be a hostname or IP address without a scheme, port or path")
	}
	if port, err := strconv.ParseUint(b.OriginPort, 10, 16); err != nil || port == 0 {
		return fmt.Errorf("OriginPort: expected a port from 1 to 65535")
	}
	return nil
}

func validateBackend(b BackendConfig) error {
	if err := b.ValidateACME(); err != nil {
		return err
	}
	if err := b.ValidateOrigins(); err != nil {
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
	if b.TCPSplice {
		return fmt.Errorf("TCPSplice requires TerminateTLS: false")
	}
	if b.ACME == nil && (b.TLSCertFile == "" || b.TLSKeyFile == "") {
		return fmt.Errorf("TlsCertFile and TlsKeyFile are required for TerminateTLS")
	}
	if b.MTLSEnabled && b.RootCAFile == "" {
		return fmt.Errorf("RootCAFile is required for MtlsEnabled")
	}
	if !b.MTLSEnabled && (b.MTLSPolicy != nil || b.RootCAFile != "") {
		return fmt.Errorf("MtlsPolicy and RootCAFile require MtlsEnabled")
	}
	if b.MTLSPolicy != nil {
		return b.MTLSPolicy.validate()
	}
	return nil
}

// validate rejects entries that cannot match and policies that never require a
// certificate, because either would leave a backend open that sets MtlsEnabled.
func (p *MTLSPolicy) validate() error {
	if !p.Default && len(p.Paths) == 0 && len(p.Queries) == 0 {
		return fmt.Errorf("MtlsPolicy without Default: true, Paths or Queries never requires a certificate. Omit it to require one for every request")
	}
	for i, prefix := range p.Paths {
		if err := checkPathPrefix(prefix); err != nil {
			return fmt.Errorf("MtlsPolicy.Paths[%d]: %w", i, err)
		}
	}
	for i, key := range p.Queries {
		if key == "" || strings.TrimSpace(key) != key || strings.ContainsAny(key, "%&=?#;*") {
			return fmt.Errorf("MtlsPolicy.Queries[%d]: %q must be a decoded parameter name without a value, %%, &, =, ?, #, ; or *", i, key)
		}
		// Most versions of Node's qs read "list[b]=1&list=a" as list[a] too.
		if strings.ContainsAny(key, "[]") {
			return fmt.Errorf("MtlsPolicy.Queries[%d]: %q must not contain brackets, which origins read in different ways. Use the name before them", i, key)
		}
	}
	return nil
}
