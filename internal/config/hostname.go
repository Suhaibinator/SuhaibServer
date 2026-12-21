package config

import (
	"fmt"
	"strings"
)

// NormalizeHostname accepts concrete ASCII DNS hostnames. Internationalized
// names must already be in their DNS (punycode) form.
func NormalizeHostname(host string) (string, bool) {
	host = strings.TrimSuffix(host, ".")
	if len(host) == 0 || len(host) > 253 {
		return "", false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return "", false
			}
		}
	}
	return strings.ToLower(host), true
}

// NormalizeBackendHostname additionally permits one leading wildcard label.
func NormalizeBackendHostname(pattern string) (string, error) {
	host, wildcard := strings.CutPrefix(pattern, "*.")
	name, ok := NormalizeHostname(host)
	if wildcard {
		name = "*." + name
	}
	if !ok || len(name) > 253 {
		return "", fmt.Errorf("expected a DNS hostname or a single leading wildcard such as *.example.com, got %q", pattern)
	}
	return name, nil
}

// ValidateBackendHostnames rejects ambiguous keys before building the route map.
func ValidateBackendHostnames(backends []BackendConfig) error {
	seen := make(map[string]int, len(backends))
	for i, backend := range backends {
		name, err := NormalizeBackendHostname(backend.Hostname)
		if err != nil {
			return fmt.Errorf("Backends[%d].Hostname: %w", i, err)
		}
		if previous, exists := seen[name]; exists {
			return fmt.Errorf("Backends[%d].Hostname: duplicate hostname %q (also in Backends[%d])", i, name, previous)
		}
		seen[name] = i
	}
	return nil
}
