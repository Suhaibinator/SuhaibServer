package backend

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"
)

func acmeBackend(t *testing.T) config.BackendConfig {
	return config.BackendConfig{
		Hostname: "example.com", TerminateTLS: true, OriginServer: "localhost", OriginPort: "80",
		ACME: &config.ACMEConfig{CacheDir: filepath.Join(t.TempDir(), "cache"), AcceptTerms: true},
	}
}

func TestACMEBackend(t *testing.T) {
	cfg := acmeBackend(t)
	root, _, err := generateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	cfg.RootCAFile = filepath.Join(t.TempDir(), "root.crt")
	if err := os.WriteFile(cfg.RootCAFile, root, 0600); err != nil {
		t.Fatal(err)
	}
	cfg.MTLSEnabled = true
	b, err := NewBackendFromConfig(cfg, config.BackendHookPlan{})
	if err != nil {
		t.Fatal(err)
	}
	tc := b.InboundTLSConfig
	if tc.GetCertificate == nil || !slices.Contains(tc.NextProtos, acme.ALPNProto) ||
		tc.ClientAuth != tls.VerifyClientCertIfGiven || tc.ClientCAs == nil {
		t.Fatal("expected automatic certificates, TLS-ALPN-01 and client CA configuration together")
	}
	if _, err := tc.GetCertificate(&tls.ClientHelloInfo{ServerName: "other.example.com"}); err == nil {
		t.Fatal("unexpected SNI accepted")
	}
	if _, err := os.Stat(cfg.ACME.CacheDir); !os.IsNotExist(err) {
		t.Fatalf("expected no cache writes during validation, stat returned %v", err)
	}
	b.StopACME()
	if _, err := b.acme.RoundTrip(httptest.NewRequest("GET", "https://ca.test/directory", nil)); err != context.Canceled {
		t.Fatalf("expected ACME requests to stop after server shutdown, got %v", err)
	}
}

// The server would start with these, but never get or renew a certificate.
func TestACMECacheMustWork(t *testing.T) {
	const host = "app.example.com"
	for _, tc := range []struct {
		name  string
		setup func(dir string) error // dir exists, and dir/cache is the CacheDir
		want  string                 // or "" if it works
	}{
		{"new", func(string) error { return nil }, ""},
		{"file", func(dir string) error { return os.WriteFile(dir+"/cache", nil, 0600) }, "not a directory"},
		{"file for host", func(dir string) error {
			return errors.Join(os.Mkdir(dir+"/cache", 0700), os.WriteFile(dir+"/cache/"+host, nil, 0600))
		}, "not a directory"},
		{"broken link", func(dir string) error { return os.Symlink("missing", dir+"/cache") }, "cache: broken symbolic link"},
		{"broken link for host", func(dir string) error {
			return errors.Join(os.Mkdir(dir+"/cache", 0700), os.Symlink("missing", dir+"/cache/"+host))
		}, host + ": broken symbolic link"},
		{"link", func(dir string) error { return errors.Join(os.Mkdir(dir+"/x", 0700), os.Symlink("x", dir+"/cache")) }, ""},
		{"account", func(dir string) error { return os.MkdirAll(dir+"/cache/"+host+"/acme_account+key", 0700) }, "is a directory"},
		{"old account", func(dir string) error { return os.MkdirAll(dir+"/cache/"+host+"/acme_account.key", 0700) }, "is a directory"},
		{"unused old account", func(dir string) error {
			_, key, err := generateSelfSignedCert()
			return errors.Join(err, os.MkdirAll(dir+"/cache/"+host+"/acme_account.key", 0700),
				os.WriteFile(dir+"/cache/"+host+"/acme_account+key", key, 0600))
		}, ""},
		{"certificate", func(dir string) error { return os.MkdirAll(dir+"/cache/"+host+"/"+host, 0700) }, "is a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, tc.setup(dir))
			_, err := NewBackendFromConfig(config.BackendConfig{
				Hostname: host, OriginServer: "localhost", OriginPort: "80", TerminateTLS: true,
				ACME: &config.ACMEConfig{CacheDir: dir + "/cache", AcceptTerms: true},
			}, config.BackendHookPlan{})
			if tc.want == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.want)
			}
		})
	}
}

// Simulate already-authorized orders and sign the manager's actual CSR. No
// public ACME endpoints are contacted, even when the on-disk cache is empty.
type testACMECA struct {
	key         *ecdsa.PrivateKey
	cert        []byte
	orders      atomic.Int64
	unavailable atomic.Bool
}

func (ca *testACMECA) RoundTrip(req *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	w.Header().Set("Replay-Nonce", "nonce")
	switch req.URL.Path {
	case "/directory":
		fmt.Fprint(w, `{"newAccount":"https://ca.test/account","newOrder":"https://ca.test/order","newNonce":"https://ca.test/nonce"}`)
	case "/nonce":
		w.WriteHeader(http.StatusOK)
	case "/account":
		w.Header().Set("Location", "https://ca.test/account/1")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"status":"valid"}`)
	case "/order":
		ca.orders.Add(1)
		if ca.unavailable.Load() {
			http.Error(w, "renewal failed", http.StatusBadRequest)
			break
		}
		w.Header().Set("Location", "https://ca.test/order/1")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"status":"ready","finalize":"https://ca.test/finalize"}`)
	case "/finalize":
		var msg struct{ Payload string }
		if err := json.NewDecoder(req.Body).Decode(&msg); err != nil {
			return nil, err
		}
		payload, err := base64.RawURLEncoding.DecodeString(msg.Payload)
		if err != nil {
			return nil, err
		}
		var order struct{ CSR string }
		if err := json.Unmarshal(payload, &order); err != nil {
			return nil, err
		}
		der, err := base64.RawURLEncoding.DecodeString(order.CSR)
		if err != nil {
			return nil, err
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			return nil, err
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(ca.orders.Load()), DNSNames: csr.DNSNames,
			NotBefore: time.Now(), NotAfter: time.Now().Add(24 * time.Hour)}
		ca.cert, err = x509.CreateCertificate(rand.Reader, leaf, leaf, csr.PublicKey, ca.key)
		if err != nil {
			return nil, err
		}
		fmt.Fprint(w, `{"status":"valid","certificate":"https://ca.test/cert"}`)
	case "/cert":
		if err := pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: ca.cert}); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unexpected request to %s", req.URL)
	}
	return w.Result(), nil
}

func TestACMERenewalAndRestart(t *testing.T) {
	cfg := acmeBackend(t)
	synctest.Test(t, func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ca := &testACMECA{key: key}
		newServer := func() *tls.Config {
			m := newACMEManager(cfg, ca)
			m.Client.DirectoryURL = "https://ca.test/directory"
			return m.TLSConfig()
		}
		serial := func(tc *tls.Config) int64 {
			cert, err := tc.GetCertificate(&tls.ClientHelloInfo{ServerName: cfg.Hostname, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}})
			if err != nil {
				t.Fatal(err)
			}
			return cert.Leaf.SerialNumber.Int64()
		}
		tc := newServer()
		if serial(tc) != 1 {
			t.Fatal("initial issuance failed")
		}
		// A 24-hour certificate renews after 16 to 17 hours. The clock is
		// virtual and synctest.Wait synchronizes with the renewal goroutine.
		ca.unavailable.Store(true)
		time.Sleep(17 * time.Hour)
		synctest.Wait()
		if ca.orders.Load() < 2 || serial(tc) != 1 {
			t.Fatal("failed renewal discarded the current certificate")
		}
		ca.unavailable.Store(false)
		time.Sleep(time.Hour)
		synctest.Wait()
		renewed := serial(tc)
		if renewed <= 1 {
			t.Fatal("renewal failed to rotate the certificate")
		}
		ca.unavailable.Store(true)
		before := ca.orders.Load()
		if serial(newServer()) != renewed || ca.orders.Load() != before {
			t.Fatal("restart did not reuse the renewed certificate from disk")
		}
	})
}
