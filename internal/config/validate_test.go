package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"gopkg.in/yaml.v3"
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
			cfg.CertsPath != "/etc/certs" || cfg.SniSniffer.MaxReadSize != 16384 || cfg.SniSniffer.Timeout.Duration != 5*time.Second ||
			cfg.ClientIdleTimeout.Duration != 2*time.Minute || cfg.ClientStallTimeout.Duration != 5*time.Minute ||
			cfg.OriginResponseTimeout.Duration != 0 || cfg.HTTP2UploadWindow != 4<<20 {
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

// YAML is almost a superset of JSON, but the YAML decoder rejects some valid
// documents. PHP, for example, writes "\/" for every slash.
func TestLoadConfigJSON(t *testing.T) {
	const format = `{"CertsPath":%s,"Backends":[{"Hostname":"example.com","OriginServer":"localhost","OriginPort":"443"}]}`
	for name, tc := range map[string]struct{ data, want string }{
		"escaped slashes":       {fmt.Sprintf(format, `"\/etc\/ssl"`), "/etc/ssl"},
		"escaped quote":         {fmt.Sprintf(format, `"\/a\"\\\/b\\"`), `/a"\/b\`},
		"surrogate pair":        {fmt.Sprintf(format, `"/\ud83d\ude00\u00e9"`), "/😀é"},
		"literal characters":    {fmt.Sprintf(format, `"/😀é: # 'x'"`), "/😀é: # 'x'"},
		"tab at the start":      {"\t" + fmt.Sprintf(format, `"/a"`), "/a"},
		"byte order mark":       {"\uFEFF" + fmt.Sprintf(format, `"\/a"`), "/a"},
		"spread over lines":     {strings.NewReplacer(":", "\r\n\t:\n", ",", "\n,\t").Replace(fmt.Sprintf(format, `"/a"`)), "/a"},
		"flow style YAML":       {"{CertsPath: '/a', Backends: [{Hostname: example.com, OriginServer: localhost, OriginPort: 443}]}", "/a"},
		"number for a string":   {strings.Replace(fmt.Sprintf(format, `"/a"`), `"443"`, "443", 1), "/a"},
		"YAML-like JSON string": {fmt.Sprintf(format, `"/~"`), "/~"},
	} {
		cfg, err := loadFixture(t, tc.data)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if cfg.CertsPath != tc.want || cfg.Backends[0].OriginPort != "443" {
			t.Errorf("%s: got %q, want %q", name, cfg.CertsPath, tc.want)
		}
	}
	// JSON gets the same strict checks as YAML, with the lines of the file.
	for data, want := range map[string]string{
		"{\n\"CertsPath\":\"\\/a\",\n\"certsPath\":\"\\/b\"}": "line 3: field certsPath not found",
		"{\"CertsPath\":\"\\/a\",\n\n\"CertsPath\":\"\\/b\"}": `line 3: mapping key "CertsPath" already defined`,
		"{\"CertsPath\":\"\\/a\"} {}":                         "",
	} {
		if _, err := loadFixture(t, data); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("load %q: expected %q in error, got %v", data, want, err)
		}
	}
}

// An embedding application can write a configuration that the server loads.
func TestConfigRoundTrip(t *testing.T) {
	second := Duration{time.Second}
	want, err := (&Config{
		ClientIdleTimeout: Duration{90 * time.Second}, OriginResponseTimeout: Duration{1500 * time.Millisecond}, HTTP2UploadWindow: 1 << 30,
		SniSniffer: SniSnifferConfig{MaxReadSize: 5000, Timeout: second},
		Hooks:      []HookConfig{{Name: "a", Kind: hooks.OnRequestReceived, Timeout: second}},
		Backends: []BackendConfig{
			{Hostname: "one.test", OriginServer: "localhost", OriginPort: "80"},
			{Hostname: "pool.test", Origins: []OriginConfig{{OriginServer: "localhost", OriginPort: "80"}}},
			{Hostname: "tls.test", TerminateTLS: true, TLSCertFile: "a", TLSKeyFile: "b", OriginServer: "localhost", OriginPort: "80",
				MTLSEnabled: true, RootCAFile: "c", MTLSPolicy: &MTLSPolicy{Default: true, Paths: []string{"/a"}}},
			{Hostname: "acme.test", TerminateTLS: true, OriginServer: "localhost", OriginPort: "80", ACME: &ACMEConfig{AcceptTerms: true, CacheDir: "/a"}},
		},
	}).Prepared()
	if err != nil {
		t.Fatal(err)
	}
	for name, marshal := range map[string]func(any) ([]byte, error){"JSON": json.Marshal, "YAML": yaml.Marshal} {
		data, err := marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		got, err := loadFixture(t, string(data))
		if err != nil {
			t.Errorf("%s: %v\n%s", name, err, data)
			continue
		}
		// Empty lists can come back as nil. The settings are the same.
		if again, err := marshal(got); err != nil || string(again) != string(data) {
			t.Errorf("%s: got %s, want %s", name, again, data)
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
		{"ClientIdleTimeout", "ClientIdleTimeout: -1s"},
		{"ClientStallTimeout", "ClientStallTimeout: -1s"},
		{"OriginResponseTimeout", "OriginResponseTimeout: -1s"},
		{"HTTP2UploadWindow", "HTTP2UploadWindow: -1"},
		{"HTTP2UploadWindow", "HTTP2UploadWindow: 1048575"},
		{"HTTP2UploadWindow", "HTTP2UploadWindow: 2147483648"},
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

// A policy or hook that cannot match what it was written for would otherwise
// leave a backend open without any sign of it.
func TestPolicyEntries(t *testing.T) {
	backend := func(policy MTLSPolicy) Config {
		return Config{Backends: []BackendConfig{{
			Hostname: "example.com", OriginServer: "localhost", OriginPort: "80", TerminateTLS: true,
			TLSCertFile: "c.pem", TLSKeyFile: "k.pem", MTLSEnabled: true, RootCAFile: "ca.pem", MTLSPolicy: &policy,
		}}}
	}
	check := func(cfg Config, field string) {
		t.Helper()
		_, err := cfg.Prepared()
		if field == "" && err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if field != "" && (err == nil || !strings.Contains(err.Error(), field)) {
			t.Errorf("expected %s error, got %v", field, err)
		}
	}

	badPaths := []string{
		"", "admin", " /admin", "/admin ", "https://example.com/admin", "*", "/my%20admin", "/admin?x", "/admin#x", "/admin;x",
		"//admin", "/admin//", "/./admin", "/x/../admin", "/x/./", "/admin/..", "/..", `/x\y`, "/admin/*",
	}
	goodPaths := []string{"/", "/admin", "/admin/", "/my admin", "/caf\u00e9", "/a.b/..c", "/.", "/.git"}
	for _, byDefault := range []bool{false, true} {
		for _, p := range badPaths {
			check(backend(MTLSPolicy{Default: byDefault, Paths: []string{"/ok", p}}), "MtlsPolicy.Paths[1]")
		}
		for _, p := range goodPaths {
			check(backend(MTLSPolicy{Default: byDefault, Paths: []string{p}}), "")
		}
		for _, q := range []string{"", " token", "token ", "token=1", "?token", "a&b", "my%20token", "#x", "a;b", "list[a]", "ids[]", "*"} {
			check(backend(MTLSPolicy{Default: byDefault, Queries: []string{"ok", q}}), "MtlsPolicy.Queries[1]")
		}
		for _, q := range []string{"token", "user.name", "_token", "my token"} {
			check(backend(MTLSPolicy{Default: byDefault, Queries: []string{q}}), "")
		}
	}
	check(backend(MTLSPolicy{}), "MtlsPolicy")
	check(backend(MTLSPolicy{Default: true}), "")

	hook := func(match HookMatchConfig) Config {
		return Config{
			Backends: []BackendConfig{{Hostname: "example.com", OriginServer: "localhost", OriginPort: "443"}},
			Hooks:    []HookConfig{{Name: "audit", Kind: hooks.OnRequestReceived, Match: match}},
		}
	}
	for _, p := range badPaths[1:] {
		check(hook(HookMatchConfig{PathPrefix: p}), "Hooks[0].match.path_prefix")
	}
	for _, p := range append(goodPaths, "") {
		check(hook(HookMatchConfig{PathPrefix: p}), "")
	}
	for _, h := range []string{"*.example.com", "https://example.com", "example.com/api", " example.com", ":443", "[::1]", "my_app.example.com"} {
		check(hook(HookMatchConfig{Host: h}), "Hooks[0].match.host")
	}
	for _, h := range []string{"example.com", "WWW.Example.com.", "example.com:8443"} {
		check(hook(HookMatchConfig{Host: h}), "")
	}
}

// Docker Compose and others resolve names with underscores, which public
// hostnames cannot have.
func TestUnderscoreInOriginServer(t *testing.T) {
	check := func(b BackendConfig, field string) {
		t.Helper()
		b.TerminateTLS, b.TLSCertFile, b.TLSKeyFile = true, "c.pem", "k.pem"
		_, err := (&Config{Backends: []BackendConfig{b}}).Prepared()
		if field == "" && err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if field != "" && (err == nil || !strings.Contains(err.Error(), field)) {
			t.Errorf("expected %s error, got %v", field, err)
		}
	}
	for _, name := range []string{"web_app", "_web.app_", "my_project_web_1", "a_b.internal", "web_app.internal."} {
		pool := []OriginConfig{{OriginServer: name, OriginPort: "80"}}
		check(BackendConfig{Hostname: "example.com", OriginServer: name, OriginPort: "80"}, "")
		check(BackendConfig{Hostname: "example.com", Origins: pool}, "")
		check(BackendConfig{Hostname: "example.com", OriginServer: "web", OriginPort: "80", Routes: []RouteConfig{{PathPrefix: "/api", Origins: pool}}}, "")
		check(BackendConfig{Hostname: name, OriginServer: "web", OriginPort: "80"}, "Hostname")
	}
	for _, name := range []string{
		"", "web app", "web_app:80", "http://web_app", "web_app/api", "web/_app", "-web_app", "web_app-", "web..app", ".web_app",
		"web_app%", "user@web_app", "[web_app]", "[::1]", strings.Repeat("_", 64), "caf\u00e9_app",
	} {
		check(BackendConfig{Hostname: "example.com", OriginServer: name, OriginPort: "80"}, "OriginServer")
	}
}

func TestTrustedProxies(t *testing.T) {
	const backends = "\nBackends: [{Hostname: example.com, OriginServer: localhost, OriginPort: 443}]"
	cfg, err := loadFixture(t, `TrustedProxies: [192.0.2.1, 10.0.0.0/8, "2001:db8::1", "2001:db8:1::/48", 0.0.0.0/0]`+backends)
	if err != nil {
		t.Fatal(err)
	}
	prefixes, err := cfg.TrustedProxyPrefixes()
	if want := "[192.0.2.1/32 10.0.0.0/8 2001:db8::1/128 2001:db8:1::/48 0.0.0.0/0]"; err != nil || fmt.Sprint(prefixes) != want {
		t.Fatalf("got %v, %v, want %s", prefixes, err, want)
	}
	for _, entry := range []string{
		"", " 10.0.0.1", "proxy.example.com", "10.0.0.1:443", "10.0.0", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0-10.0.0.9", "*",
		"[2001:db8::1]", "fe80::1%eth0", "fe80::%eth0/64",
		"10.0.0.1/8", "2001:db8::1/64", // probably meant one address
		"::ffff:10.0.0.1", "::ffff:10.0.0.0/104",
	} {
		if _, err := loadFixture(t, fmt.Sprintf("TrustedProxies: [10.0.0.1, %q]", entry)+backends); err == nil || !strings.Contains(err.Error(), "TrustedProxies[1]") {
			t.Errorf("%q: expected TrustedProxies[1] in error, got %v", entry, err)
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
