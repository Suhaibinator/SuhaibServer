package backend

import (
	"context"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
)

// TestNewBackend covers creation of a Backend using NewBackend.
// We demonstrate tests for both the "terminateTLS" == false case,
// and the "terminateTLS" == true case.
func TestNewBackend(t *testing.T) {
	_, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	t.Run("terminateTLS=false", func(t *testing.T) {
		// Build a BackendConfig that does NOT terminate TLS
		bcfg := config.BackendConfig{
			Hostname:     "dummy",
			TerminateTLS: false,
			MTLSEnabled:  false,
			// No cert/key needed when TLS termination is false
			TLSCertFile:  "",
			TLSKeyFile:   "",
			RootCAFile:   "",
			OriginServer: "127.0.0.1",
			OriginPort:   "8080",
		}

		b, err := NewBackendFromConfig(bcfg, config.BackendHookPlan{})
		if err != nil {
			t.Fatalf("unexpected error creating backend: %v", err)
		}
		if b == nil {
			t.Fatal("expected non-nil backend")
		}
		if b.TerminateTLS {
			t.Error("expected TerminateTLS to be false")
		}
		if b.InboundTLSConfig != nil {
			t.Error("expected InboundTLSConfig to be nil for non-TLS backend")
		}
		if b.ReverseProxy == nil {
			t.Error("expected ReverseProxy to be non-nil")
		}
	})

	t.Run("terminateTLS=true with invalid cert/key", func(t *testing.T) {
		// Build a BackendConfig that DOES terminate TLS but points to non-existent cert/key
		bcfg := config.BackendConfig{
			Hostname:     "dummyTLS",
			TerminateTLS: true,
			MTLSEnabled:  false,
			TLSCertFile:  "non_existent_cert.pem",
			TLSKeyFile:   "non_existent_key.pem",
			RootCAFile:   "",
			OriginServer: "127.0.0.1",
			OriginPort:   "8080",
		}

		_, err := NewBackendFromConfig(bcfg, config.BackendHookPlan{})
		if err == nil {
			t.Fatal("expected error due to invalid cert/key file paths, got nil")
		}
	})
}
