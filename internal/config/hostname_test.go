package config

import (
	"strings"
	"testing"
)

func TestNormalizeBackendHostname(t *testing.T) {
	label := strings.Repeat("x", 63)
	maxHost := strings.Repeat(label+".", 3) + strings.Repeat("y", 61)
	for input, want := range map[string]string{
		"Localhost":           "localhost",
		"api-v2.Example.COM.": "api-v2.example.com",
		"*.Example.com.":      "*.example.com",
		"*.xn--bcher-kva.de":  "*.xn--bcher-kva.de",
		maxHost + ".":         maxHost,
	} {
		got, err := NormalizeBackendHostname(input)
		if err != nil || got != want {
			t.Errorf("NormalizeBackendHostname(%q) = %q, %v, want %q", input, got, err, want)
		}
	}
	for _, input := range []string{
		"", ".", "*", "*.", "*..example.com", "a.*.example.com", "*.x.*.org", "**.org",
		"api*.example.org", "example.com..", ".org", "foo..org", "a b", "ex.org:80",
		"-a.test", "a-.test", "example.com/", "bücher.de", label + "x.org", maxHost + "x", "*." + maxHost,
	} {
		if _, err := NormalizeBackendHostname(input); err == nil {
			t.Errorf("accepted invalid backend hostname %q", input)
		}
	}
}

func TestValidateBackendHostnames(t *testing.T) {
	for _, names := range [][]string{
		{"EXAMPLE.com", "example.com."},
		{"*.Example.com.", "*.example.com"},
		{"api.example.com", "a.*.example.com"},
	} {
		err := ValidateBackendHostnames([]BackendConfig{{Hostname: names[0]}, {Hostname: names[1]}})
		if err == nil || !strings.Contains(err.Error(), "Backends[1].Hostname") {
			t.Errorf("expected error pointing to second hostname for %q, got %v", names, err)
		}
	}
	if err := ValidateBackendHostnames([]BackendConfig{
		{Hostname: "*.example.com"},
		{Hostname: "api.example.com"},
		{Hostname: "*.api.example.com"},
	}); err != nil {
		t.Fatalf("valid patterns rejected: %v", err)
	}
}
