package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func loadFixture(t *testing.T, data string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return LoadConfig(path)
}

func TestLoadConfigStrict(t *testing.T) {
	const yaml = "Backends:\n  - Hostname: example.com\n    OriginServer: localhost\n    OriginPort: 443\n"
	const json = `{"Backends":[{"Hostname":"example.com","OriginServer":"localhost","OriginPort":"443"}]}`
	for _, data := range []string{yaml, json} {
		cfg, err := loadFixture(t, data)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.ReusePort || cfg.Backends[0].TCPSplice || cfg.Backends[0].OriginPort != "443" || cfg.HttpPort != "80" || cfg.HttpsPort != "443" ||
			cfg.MaxIdleConns != 256 || cfg.MaxIdleConnsPerHost != 128 ||
			cfg.CertsPath != "/etc/certs" || cfg.SniSniffer.MaxReadSize != 4096 || cfg.SniSniffer.Timeout.Duration != 5*time.Second {
			t.Fatalf("unexpected settings: %+v", cfg)
		}
	}
	cfg, err := loadFixture(t, yaml+"    TCPSplice: true")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Backends[0].TCPSplice {
		t.Fatal("TCPSplice was ignored")
	}
	for _, tc := range []struct{ data, want string }{
		{yaml + "    TCPSplice: true\n    TerminateTLS: true", "TCPSplice"},
		{yaml + "    TlsKey: key.pem", "TlsKey"},
		{yaml + "    Hostname: other.com", "Hostname"},
		{yaml + "---\n" + yaml, "one configuration document"},
		{strings.Replace(json, "OriginServer", "OriginServr", 1), "OriginServr"},
		{strings.Replace(json, "Hostname", "hostname", 1), "hostname"},
		{yaml + "SniSniffer:\n  Timeout: blah", "blah"},
	} {
		if _, err := loadFixture(t, tc.data); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("load %q: expected %q in error, got %v", tc.data, tc.want, err)
		}
	}
}

func TestInvalidConfigurations(t *testing.T) {
	for _, tc := range []struct{ field, settings string }{
		{"Backends", "Backends: []"},
		{"Hostname", "Backends: [{}]"},
		{"Hostname", "Backends: [{Hostname: example.com}, {Hostname: Example.COM.}]"},
		{"HttpPort", "HttpPort: -1"},
		{"HttpsPort", "HttpsPort: 65536"},
		{"HttpsPort", "HttpsPort: 080\nHttpPort: 80"},
		{"SniSniffer.MaxReadSize", "SniSniffer: {MaxReadSize: -1}"},
		{"SniSniffer.MaxReadSize", "SniSniffer: {MaxReadSize: 61}"},
		{"SniSniffer.Timeout", "SniSniffer: {Timeout: -1s}"},
		{"MaxIdleConns", "MaxIdleConns: -1"},
		{"MaxIdleConnsPerHost", "MaxIdleConnsPerHost: -1"},
		{"LogLevel", "LogLevel: noisy"},
		{"OriginServer", "Backends: [{Hostname: example.com, OriginServer: 'http://example.com'}]"},
		{"OriginScheme", "Backends: [{Hostname: example.com, OriginScheme: ftp}]"},
		{"OriginPort", "Backends: [{Hostname: example.com, OriginServer: localhost, OriginPort: 0}]"},
		{"TerminateTLS", "Backends: [{Hostname: example.com, OriginServer: localhost, OriginPort: 443, MtlsEnabled: true}]"},
		{"Hooks", "Backends: [{Hostname: example.com, OriginServer: localhost, OriginPort: 443, Hooks: {on_request_received: [audit]}}]"},
		{"TlsKeyFile", "Backends: [{Hostname: example.com, OriginServer: localhost, OriginPort: 443, TerminateTLS: true}]"},
		{"RootCAFile", "Backends: [{Hostname: example.com, OriginServer: localhost, OriginPort: 443, TerminateTLS: true, TlsCertFile: c, TlsKeyFile: k, MtlsEnabled: true}]"},
	} {
		if _, err := loadFixture(t, tc.settings); err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Errorf("load %q: expected field %q in error, got %v", tc.settings, tc.field, err)
		}
	}
}

func TestPreparedDoesNotMutateOrResolvePathsTwice(t *testing.T) {
	cfg := Config{
		CertsPath: "certs",
		Backends: []BackendConfig{{
			Hostname: "example.com", OriginServer: "localhost", OriginPort: "80",
			TerminateTLS: true, TLSCertFile: "c.pem", TLSKeyFile: "k.pem",
		}},
	}
	first, err := cfg.Prepared()
	if err != nil {
		t.Fatal(err)
	}
	second, err := first.Prepared()
	if err != nil {
		t.Fatal(err)
	}
	want, err := filepath.Abs("certs/c.pem")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Backends[0].TLSCertFile != "c.pem" || cfg.HttpPort != "" || first.Backends[0].TLSCertFile != want || second.Backends[0].TLSCertFile != want {
		t.Fatalf("unexpected path resolution: original=%+v first=%+v second=%+v", cfg, first, second)
	}
}

func TestReusePortConfig(t *testing.T) {
	for _, data := range []string{
		"ReusePort: true\nBackends: [{Hostname: example.com, OriginServer: localhost, OriginPort: 443}]",
		`{"ReusePort":true,"Backends":[{"Hostname":"example.com","OriginServer":"localhost","OriginPort":"443"}]}`,
	} {
		cfg, err := loadFixture(t, data)
		if runtime.GOOS != "linux" {
			if err == nil || !strings.Contains(err.Error(), "ReusePort requires Linux") {
				t.Fatalf("expected unsupported platform error, got %v", err)
			}
			continue
		}
		if err != nil || !cfg.ReusePort {
			t.Fatalf("loading ReusePort: cfg=%+v, err=%v", cfg, err)
		}
		cfg.Backends[0].TerminateTLS = true
		cfg.Backends[0].ACME = &ACMEConfig{}
		if _, err := cfg.Prepared(); err == nil || !strings.Contains(err.Error(), "ReusePort") {
			t.Fatalf("expected ACME incompatibility, got %v", err)
		}
	}
}

func TestDirectHTTPMaxIdle(t *testing.T) {
	const yaml = `Backends:
  - Hostname: example.com
    TerminateTLS: true
    TlsCertFile: c.pem
    TlsKeyFile: k.pem
    OriginServer: localhost
    OriginPort: 80
`
	const json = `{"Backends":[{"Hostname":"example.com","TerminateTLS":true,"TlsCertFile":"c.pem","TlsKeyFile":"k.pem","OriginServer":"localhost","OriginPort":"80","DirectHTTPMaxIdle":7}]}`
	for _, tc := range []struct {
		data string
		want int
	}{
		{yaml, 0},
		{yaml + "    OriginScheme: https\n    DirectHTTPMaxIdle: 0", 0},
		{yaml + "    OriginScheme: http\n    DirectHTTPMaxIdle: 1000000000", 1000000000},
		{json, 7},
	} {
		cfg, err := loadFixture(t, tc.data)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.Backends[0].DirectHTTPMaxIdle; got != tc.want {
			t.Errorf("DirectHTTPMaxIdle = %d, want %d", got, tc.want)
		}
	}
}

func TestInvalidDirectHTTPMaxIdle(t *testing.T) {
	pool := []OriginConfig{{OriginServer: "localhost", OriginPort: "80"}}
	for name, b := range map[string]BackendConfig{
		"negative": {DirectHTTPMaxIdle: -1, TerminateTLS: true, OriginServer: "localhost", OriginPort: "80"},
		"tunnel":   {DirectHTTPMaxIdle: 1, OriginServer: "localhost", OriginPort: "443"},
		"HTTPS":    {DirectHTTPMaxIdle: 1, TerminateTLS: true, OriginScheme: "https", OriginServer: "localhost", OriginPort: "443"},
		"pool":     {DirectHTTPMaxIdle: 1, TerminateTLS: true, Origins: pool},
		"routes":   {DirectHTTPMaxIdle: 1, TerminateTLS: true, OriginServer: "localhost", OriginPort: "80", Routes: []RouteConfig{{PathPrefix: "/api", Origins: pool}}},
	} {
		t.Run(name, func(t *testing.T) {
			b.Hostname = "example.com"
			if b.TerminateTLS {
				b.TLSCertFile, b.TLSKeyFile = "c.pem", "k.pem"
			}
			cfg := Config{Backends: []BackendConfig{b}}
			if _, err := cfg.Prepared(); err == nil || !strings.Contains(err.Error(), "DirectHTTPMaxIdle") {
				t.Fatalf("expected DirectHTTPMaxIdle error, got %v", err)
			}
		})
	}
}
