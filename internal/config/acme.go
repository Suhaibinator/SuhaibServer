package config

import (
	"errors"
	"net"
	"net/mail"
	"path/filepath"
	"strings"

	"golang.org/x/net/idna"
)

// ACMEConfig opts a single TLS-terminating hostname into automatic certificates.
type ACMEConfig struct {
	AcceptTerms bool   `yaml:"AcceptTerms" json:"AcceptTerms"`
	CacheDir    string `yaml:"CacheDir" json:"CacheDir"`
	Email       string `yaml:"Email" json:"Email"`
}

func (b BackendConfig) ValidateACME() error {
	a := b.ACME
	if a == nil {
		return nil
	}
	if !b.TerminateTLS {
		return errors.New("ACME requires TerminateTLS")
	}
	if b.TLSCertFile != "" || b.TLSKeyFile != "" {
		return errors.New("ACME cannot be combined with TlsCertFile or TlsKeyFile")
	}
	if !a.AcceptTerms {
		return errors.New("ACME.AcceptTerms must be true to accept the Let's Encrypt terms of service")
	}
	if !filepath.IsAbs(a.CacheDir) {
		return errors.New("ACME.CacheDir must be an absolute path to persistent storage")
	}
	if a.Email != "" {
		addr, err := mail.ParseAddress(a.Email)
		if err != nil || addr.Address != a.Email {
			return errors.New("ACME.Email must be a plain email address")
		}
	}
	dns := idna.New(idna.MapForLookup(), idna.VerifyDNSLength(true))
	host, err := dns.ToASCII(b.Hostname)
	if err != nil || !strings.EqualFold(b.Hostname, host) || !strings.Contains(host, ".") ||
		strings.HasSuffix(host, ".") || net.ParseIP(host) != nil {
		return errors.New("ACME requires an exact DNS Hostname, using ASCII or Punycode")
	}
	return nil
}
