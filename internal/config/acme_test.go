package config

import (
	"path/filepath"
	"testing"
)

func TestValidateACME(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "cache")
	for _, tc := range []struct {
		name   string
		change func(*BackendConfig)
	}{
		{"pass through", func(b *BackendConfig) { b.TerminateTLS = false }},
		{"static cert", func(b *BackendConfig) { b.TLSCertFile = "site.crt" }},
		{"static key", func(b *BackendConfig) { b.TLSKeyFile = "site.key" }},
		{"no consent", func(b *BackendConfig) { b.ACME.AcceptTerms = false }},
		{"no storage", func(b *BackendConfig) { b.ACME.CacheDir = "" }},
		{"relative cache", func(b *BackendConfig) { b.ACME.CacheDir = "./certs" }},
		{"bad contact", func(b *BackendConfig) { b.ACME.Email = "not-an-email" }},
		{"wildcard", func(b *BackendConfig) { b.Hostname = "*.example.com" }},
		{"IP", func(b *BackendConfig) { b.Hostname = "127.0.0.1" }},
		{"single label", func(b *BackendConfig) { b.Hostname = "localhost" }},
		{"empty label", func(b *BackendConfig) { b.Hostname = "site..com" }},
		{"malformed", func(b *BackendConfig) { b.Hostname = "../example.com" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := BackendConfig{TerminateTLS: true, Hostname: "example.com", ACME: &ACMEConfig{AcceptTerms: true, CacheDir: cache, Email: "ops@example.com"}}
			if err := b.ValidateACME(); err != nil {
				t.Fatal(err)
			}
			tc.change(&b)
			if err := b.ValidateACME(); err == nil {
				t.Error("invalid ACME configuration accepted")
			}
		})
	}
}
