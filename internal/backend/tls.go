package backend

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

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
		return nil, fmt.Errorf("failed to load key pair %s and %s: %w", b.TLSCertFile, b.TLSKeyFile, err)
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
			return fmt.Errorf("could not load root CA file: %w", err)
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
