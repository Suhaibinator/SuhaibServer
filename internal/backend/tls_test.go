package backend

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestBuildInboundTLSConfig demonstrates a basic check of buildInboundTLSConfig.
// It expects valid cert/key files. For demonstration, we generate them on-the-fly
// in code, but you could load them from testdata if you prefer.
func TestBuildInboundTLSConfig(t *testing.T) {
	_, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Generate a temporary self-signed cert/key
	certPem, keyPem, err := generateSelfSignedCert()
	if err != nil {
		t.Fatalf("failed to generate self-signed cert: %v", err)
	}

	// Write them to temp files so the function can read them
	tmpDir := t.TempDir()
	certFile := filepath.Join(tmpDir, "cert.pem")
	keyFile := filepath.Join(tmpDir, "key.pem")

	err = os.WriteFile(certFile, certPem, 0600)
	if err != nil {
		t.Fatalf("failed to write cert file: %v", err)
	}
	err = os.WriteFile(keyFile, keyPem, 0600)
	if err != nil {
		t.Fatalf("failed to write key file: %v", err)
	}

	// Create a Backend with the cert/key, no RootCA
	b := &Backend{
		TLSCertFile: certFile,
		TLSKeyFile:  keyFile,
		RootCAFile:  "",
	}

	// Here we explicitly pass 'false' to indicate mTLS is disabled.
	cfg, err := b.buildInboundTLSConfig(false)
	if err != nil {
		t.Fatalf("buildInboundTLSConfig(false) error: %v", err)
	}

	// We should have exactly one certificate loaded.
	if len(cfg.Certificates) != 1 {
		t.Errorf("expected exactly 1 certificate, got %d", len(cfg.Certificates))
	}

	// Because we passed false, we expect no client cert enforcement.
	if cfg.ClientAuth != tls.NoClientCert {
		t.Errorf("expected NoClientCert, got %v", cfg.ClientAuth)
	}
}

// generateSelfSignedCert creates an ephemeral RSA key pair and self-signed certificate.
// It returns the certificate and private key in PEM-encoded form.
func generateSelfSignedCert() (certPem, keyPem []byte, err error) {
	// 1) Generate a new RSA private key. For testing, 2048 bits is sufficient.
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, fmt.Errorf("rsa.GenerateKey: %w", err)
	}

	// 2) Create a certificate template.
	//    - If you're testing a "real" TLS server, you might want the Subject Alt Names, etc.
	//    - This example just uses a single CommonName and short validity period.
	serialNumber, err := rand.Int(rand.Reader, big.NewInt(1<<48))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate serial number: %w", err)
	}
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "Test Certificate",
		},
		DNSNames:  []string{"one.test", "two.test"},
		NotBefore: time.Now().Add(-1 * time.Hour),
		NotAfter:  time.Now().Add(time.Hour),

		KeyUsage:    x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},

		// This is a self-signed cert, so the issuer is the same as the subject.
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	// 3) Self-sign the certificate (template -> DER bytes).
	derBytes, err := x509.CreateCertificate(
		rand.Reader,
		&template,
		&template, // since self-signed, parent = template
		&privKey.PublicKey,
		privKey,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("x509.CreateCertificate: %w", err)
	}

	// 4) PEM-encode the certificate.
	certBuf := &bytes.Buffer{}
	if err := pem.Encode(certBuf, &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: derBytes,
	}); err != nil {
		return nil, nil, fmt.Errorf("pem.Encode certificate: %w", err)
	}

	// 5) Convert the private key to PKCS#8 DER and PEM-encode it.
	keyBytes, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return nil, nil, fmt.Errorf("x509.MarshalPKCS8PrivateKey: %w", err)
	}
	keyBuf := &bytes.Buffer{}
	if err := pem.Encode(keyBuf, &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: keyBytes,
	}); err != nil {
		return nil, nil, fmt.Errorf("pem.Encode private key: %w", err)
	}

	return certBuf.Bytes(), keyBuf.Bytes(), nil
}
