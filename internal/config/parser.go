package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Duration wraps time.Duration so we can implement custom
// YAML and JSON unmarshaling from a string like "5s".
type Duration struct {
	time.Duration
}

// UnmarshalYAML implements the yaml.Unmarshaler interface.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	// We'll unmarshal into a string first.
	var durationStr string
	if err := value.Decode(&durationStr); err != nil {
		return err
	}

	// Now parse the duration string (e.g. "5s", "500ms", etc.).
	parsed, err := time.ParseDuration(durationStr)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", durationStr, err)
	}
	d.Duration = parsed
	return nil
}

// UnmarshalJSON implements the json.Unmarshaler interface.
func (d *Duration) UnmarshalJSON(data []byte) error {
	// We'll unmarshal into a string first.
	var durationStr string
	if err := json.Unmarshal(data, &durationStr); err != nil {
		return err
	}

	// Then parse the duration string using time.ParseDuration.
	parsed, err := time.ParseDuration(durationStr)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", durationStr, err)
	}
	d.Duration = parsed
	return nil
}

// MarshalText writes the form that the unmarshalers read, for JSON and YAML.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(d.String()), nil
}

// Config can be unmarshaled from both YAML and JSON.
type Config struct {
	ReusePort   bool   `yaml:"ReusePort" json:"ReusePort"`
	HTTP3       bool   `yaml:"HTTP3" json:"HTTP3"`
	MetricsAddr string `yaml:"MetricsAddr" json:"MetricsAddr"`

	// TrustedProxies are IP addresses and prefixes such as 10.0.0.0/8. What a
	// connection from one of them says about its client in X-Forwarded-For and
	// similar headers reaches the origin. For others, the proxy replaces it.
	TrustedProxies []string `yaml:"TrustedProxies" json:"TrustedProxies"`

	// Shared HTTP origin pool for this configuration. Zero selects the default.
	MaxIdleConns        int `yaml:"MaxIdleConns" json:"MaxIdleConns"`
	MaxIdleConnsPerHost int `yaml:"MaxIdleConnsPerHost" json:"MaxIdleConnsPerHost"`

	// ClientIdleTimeout closes HTTP/1.1 and HTTP/2 connections that have no
	// request. ClientStallTimeout ends responses that the client does not take.
	// Zero selects the default.
	ClientIdleTimeout  Duration `yaml:"ClientIdleTimeout" json:"ClientIdleTimeout"`
	ClientStallTimeout Duration `yaml:"ClientStallTimeout" json:"ClientStallTimeout"`

	// HTTP2UploadWindow is how many bytes the client of an HTTP/2 connection may
	// upload before the origins take them. Zero selects the default.
	HTTP2UploadWindow int `yaml:"HTTP2UploadWindow" json:"HTTP2UploadWindow"`

	// OriginResponseTimeout limits the time from sending a request to getting the
	// response header. Origins may pause later on for any time. Zero means no limit.
	OriginResponseTimeout Duration `yaml:"OriginResponseTimeout" json:"OriginResponseTimeout"`

	SniSniffer SniSnifferConfig `yaml:"SniSniffer" json:"SniSniffer"`
	Backends   []BackendConfig  `yaml:"Backends"   json:"Backends"`
	HttpsPort  string           `yaml:"HttpsPort"       json:"HttpsPort"`
	HttpPort   string           `yaml:"HttpPort"       json:"HttpPort"`
	CertsPath  string           `yaml:"CertsPath"  json:"CertsPath"`
	LogLevel   string           `yaml:"LogLevel"   json:"LogLevel"`
	Hooks      []HookConfig     `yaml:"Hooks" json:"Hooks"`
}

// SniSnifferConfig now uses Duration instead of string for Timeout.
type SniSnifferConfig struct {
	MaxReadSize int      `yaml:"MaxReadSize" json:"MaxReadSize"`
	Timeout     Duration `yaml:"Timeout"     json:"Timeout"`
}

type MTLSPolicy struct {
	// If true, *every* request requires mTLS by default—unless
	// the request matches an exception below.
	// If false, no request requires mTLS by default—unless
	// it matches an exception below.
	Default bool `yaml:"Default" json:"Default"`

	// These are path prefixes for which we will *invert* the default.
	// e.g. if Default=true => these paths will *not* require mTLS
	// if Default=false => these paths *will* require mTLS.
	// They are compared with the decoded path. A path that an origin could
	// read differently requires mTLS in either case.
	Paths []string `yaml:"Paths" json:"Paths"`

	// Same logic as Paths, but for query parameters: if any of these
	// query params are present, invert the default behavior.
	// With Default=true, clients can exempt any request by adding one.
	Queries []string `yaml:"Queries" json:"Queries"`
}

// BackendConfig defines one SNI route and its origin.
type BackendConfig struct {
	Hostname string      `yaml:"Hostname" json:"Hostname"`
	ACME     *ACMEConfig `yaml:"ACME" json:"ACME"`

	// If false, no mTLS is used at all (TLS only).
	// If true, we consult MTLSPolicy to decide if a given
	// path/query enforces mTLS or not.
	MTLSEnabled  bool        `yaml:"MtlsEnabled" json:"MtlsEnabled"`
	MTLSPolicy   *MTLSPolicy `yaml:"MtlsPolicy"  json:"MtlsPolicy"`
	TerminateTLS bool        `yaml:"TerminateTLS" json:"TerminateTLS"`
	TCPSplice    bool        `yaml:"TCPSplice" json:"TCPSplice"`

	// Note that we now allow just a filename, which we’ll resolve after parsing.
	TLSCertFile string `yaml:"TlsCertFile"  json:"TlsCertFile"`
	TLSKeyFile  string `yaml:"TlsKeyFile"   json:"TlsKeyFile"`
	RootCAFile  string `yaml:"RootCAFile"   json:"RootCAFile"`

	// OriginScheme specifies the protocol (http or https) used to reach the origin.
	OriginScheme string `yaml:"OriginScheme" json:"OriginScheme"`

	OriginServer string `yaml:"OriginServer" json:"OriginServer"`
	OriginPort   string `yaml:"OriginPort"   json:"OriginPort"`

	// DirectHTTPMaxIdle limits additional idle sockets for eligible HTTP/1.1
	// requests to this backend's single HTTP origin. Zero disables direct reuse.
	DirectHTTPMaxIdle int `yaml:"DirectHTTPMaxIdle" json:"DirectHTTPMaxIdle"`

	// An empty list is an error, so do not write one for a single origin.
	Origins []OriginConfig `yaml:"Origins,omitempty" json:"Origins"`
	Routes  []RouteConfig  `yaml:"Routes" json:"Routes"`

	Hooks BackendHooks `yaml:"Hooks" json:"Hooks"`
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", ExplainPermission(err, NeedsRead))
	}

	// YAML also accepts JSON, except for some strings. Use one strict decoder for
	// both to enforce exact field names and reject duplicate keys in either format.
	data = bytes.TrimPrefix(data, []byte("\uFEFF"))
	if json.Valid(data) && utf8.Valid(data) {
		data = jsonToYAML(data)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var cfg Config
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return nil, fmt.Errorf("%s: expected one configuration document", path)
	}
	return cfg.Prepared()
}

// jsonToYAML rewrites what the YAML decoder rejects in valid JSON: "\/" and
// surrogate pairs in strings, a tab before the document and a line break before
// a colon. Only the last of these changes the line numbers in error messages.
func jsonToYAML(data []byte) []byte {
	out := make([]byte, 0, len(data))
	for len(data) > 0 {
		switch data[0] {
		case '\t':
			out, data = append(out, ' '), data[1:]
		default:
			out, data = append(out, data[0]), data[1:]
		case '"':
			end := 1
			for data[end] != '"' {
				if data[end] == '\\' {
					end++
				}
				end++
			}
			var s string
			_ = json.Unmarshal(data[:end+1], &s) // The document is valid.
			out, data = strconv.AppendQuoteToASCII(out, s), data[end+1:]
			if rest := bytes.TrimLeft(data, " \t\r\n"); bytes.HasPrefix(rest, []byte(":")) {
				data = rest
			}
		}
	}
	return out
}

// resolveCertPaths updates each BackendConfig so that if the user-provided
// TLSCertFile, TLSKeyFile, or RootCAFile is not an absolute path,
// we prepend the given baseDir (e.g. "/etc/certs").
func (c *Config) resolveCertPaths(baseDir string) {
	for i, b := range c.Backends {
		if b.TLSCertFile != "" && !filepath.IsAbs(b.TLSCertFile) {
			c.Backends[i].TLSCertFile = filepath.Join(baseDir, b.TLSCertFile)
		}
		if b.TLSKeyFile != "" && !filepath.IsAbs(b.TLSKeyFile) {
			c.Backends[i].TLSKeyFile = filepath.Join(baseDir, b.TLSKeyFile)
		}
		if b.RootCAFile != "" && !filepath.IsAbs(b.RootCAFile) {
			c.Backends[i].RootCAFile = filepath.Join(baseDir, b.RootCAFile)
		}
	}
}
