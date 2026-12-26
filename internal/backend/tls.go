package backend

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"reflect"
	"slices"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"go.uber.org/zap"
)

// buildInboundTLSConfig loads cert/key and optionally RootCA for verifying client certs.
func (b *Backend) buildInboundTLSConfig(mtlsEnabled bool) (*tls.Config, error) {
	zap.L().Debug("Entering buildInboundTLSConfig",
		zap.Bool("mtlsEnabled", mtlsEnabled),
		zap.String("certFile", b.TLSCertFile),
		zap.String("keyFile", b.TLSKeyFile),
		zap.String("rootCA", b.RootCAFile),
	)

	cert, err := tls.LoadX509KeyPair(b.TLSCertFile, b.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load key pair %s and %s: %w", b.TLSCertFile, b.TLSKeyFile, config.ExplainPermission(err, config.NeedsRead))
	}
	zap.L().Debug("Loaded X509 key pair successfully.")

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
	}
	zap.L().Debug("Created base tls.Config with loaded certificate.")

	return tlsCfg, b.configureClientAuth(tlsCfg, mtlsEnabled)
}

func (b *Backend) configureClientAuth(tlsCfg *tls.Config, mtlsEnabled bool) error {
	// If mTLS is enabled and we have a RootCAFile, load it and configure ClientAuth.
	if mtlsEnabled && b.RootCAFile != "" {
		zap.L().Debug("mTLS enabled and RootCAFile provided, loading CA",
			zap.String("rootCAFile", b.RootCAFile),
		)
		pool, err := loadCertPool(b.RootCAFile)
		if err != nil {
			return fmt.Errorf("could not load root CA file: %w", config.ExplainPermission(err, config.NeedsRead))
		}

		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		zap.L().Debug("Set tlsCfg.ClientCAs and tlsCfg.ClientAuth=VerifyClientCertIfGiven for partial mTLS.")
	} else {
		zap.L().Debug("mTLS disabled or no RootCAFile specified; not setting ClientCAs.")
	}

	zap.L().Debug("Exiting buildInboundTLSConfig with success.")
	return nil
}

// Helper to load a CA cert file into an *x509.CertPool.
func loadCertPool(caFile string) (*x509.CertPool, error) {
	zap.L().Debug("Entering loadCertPool", zap.String("caFile", caFile))

	caBytes, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, fmt.Errorf("failed to append certs from %s", caFile)
	}

	zap.L().Debug("Exiting loadCertPool with success", zap.String("caFile", caFile))
	return pool, nil
}

// setTicketKeys makes the backend issue and accept TLS session tickets with the
// keys of holder, which rotates them. Copies of the TLS config share them, while
// keys of their own would be lost with a reload.
func (b *Backend) setTicketKeys(holder *tls.Config) {
	b.ticketKeys = holder
	b.InboundTLSConfig.WrapSession = holder.EncryptTicket
	b.InboundTLSConfig.UnwrapSession = holder.DecryptTicket
}

// ReuseTicketKeys lets clients resume TLS sessions that they have with old, the
// same host before a reload. A ticket stands for the certificates that both sides
// have checked, so this does nothing if anything about them is different now.
func (b *Backend) ReuseTicketKeys(old *Backend) {
	if b.InboundTLSConfig == nil || old.InboundTLSConfig == nil {
		return
	}
	now, before := b.InboundTLSConfig, old.InboundTLSConfig
	// With ACME, there are none here, and a reload keeps the certificate manager.
	sameCertificate := slices.EqualFunc(now.Certificates, before.Certificates, func(x, y tls.Certificate) bool {
		return slices.EqualFunc(x.Certificate, y.Certificate, bytes.Equal)
	})
	if sameCertificate && now.ClientAuth == before.ClientAuth && now.ClientCAs.Equal(before.ClientCAs) &&
		reflect.DeepEqual(b.mtlsPolicy, old.mtlsPolicy) {
		b.setTicketKeys(old.ticketKeys)
	}
}
