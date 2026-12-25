package config

import (
	"bytes"
	"fmt"
	"strings"
)

// NormalizeHostname accepts concrete ASCII DNS hostnames. Internationalized
// names must already be in their DNS (punycode) form.
func NormalizeHostname(host string) (string, bool) {
	name, ok := AppendHostname(nil, []byte(host))
	return string(name), ok
}

// MaxHostnameLen is the length of the longest name that AppendHostname appends.
const MaxHostnameLen = 253

// AppendHostname appends the name that NormalizeHostname returns for host to
// dst. The direct path looks up hosts with it, without allocating.
func AppendHostname(dst, host []byte) ([]byte, bool) {
	host = bytes.TrimSuffix(host, []byte("."))
	if len(host) == 0 || len(host) > MaxHostnameLen {
		return dst, false
	}
	for label, rest, more := []byte(nil), host, true; more; {
		label, rest, more = bytes.Cut(rest, []byte("."))
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return dst, false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return dst, false
			}
		}
	}
	for _, c := range host {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst = append(dst, c)
	}
	return dst, true
}

// NormalizeBackendHostname additionally permits one leading wildcard label.
func NormalizeBackendHostname(pattern string) (string, error) {
	host, wildcard := strings.CutPrefix(pattern, "*.")
	name, ok := NormalizeHostname(host)
	if wildcard {
		name = "*." + name
	}
	if !ok || len(name) > MaxHostnameLen {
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
