package backend

import (
	"crypto/tls"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
)

func TestShippedConfiguration(t *testing.T) {
	// Use the same file as Docker Compose, with the certificate mount redirected
	// to temporary fixtures so the test works without /etc/certs.
	dir := t.TempDir()
	cert, key, err := generateSelfSignedCert()
	require.NoError(t, err)
	for name, data := range map[string][]byte{"example.com.crt": cert, "example.com.key": key, "ca.crt": cert} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0600))
	}
	sample, err := os.ReadFile("../../config.example.yaml")
	require.NoError(t, err)
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, append([]byte("CertsPath: "+dir+"\n"), sample...), 0600))

	cfg, err := config.LoadConfig(path)
	require.NoError(t, err)
	require.Equal(t, 16384, cfg.SniSniffer.MaxReadSize)
	require.Equal(t, 5*time.Second, cfg.SniSniffer.Timeout.Duration)
	require.Len(t, cfg.Backends, 2)
	plans, err := cfg.ResolveBackendHooks()
	require.NoError(t, err)

	terminating, tunnel := cfg.Backends[0], cfg.Backends[1]
	require.Equal(t, "example.com", terminating.Hostname)
	require.True(t, terminating.TerminateTLS)
	require.Equal(t, "http", terminating.OriginScheme)
	require.Equal(t, "127.0.0.1", terminating.OriginServer)
	require.Equal(t, "8080", terminating.OriginPort)
	require.Equal(t, filepath.Join(dir, "example.com.crt"), terminating.TLSCertFile)
	require.Equal(t, filepath.Join(dir, "example.com.key"), terminating.TLSKeyFile)
	require.Equal(t, filepath.Join(dir, "ca.crt"), terminating.RootCAFile)
	require.True(t, terminating.MTLSEnabled)
	require.Equal(t, &config.MTLSPolicy{Default: false, Paths: []string{"/admin"}, Queries: []string{"token"}}, terminating.MTLSPolicy)

	be, err := NewBackendFromConfig(terminating, plans[terminating.Hostname])
	require.NoError(t, err)
	require.NotNil(t, be.InboundTLSConfig)
	require.Equal(t, tls.VerifyClientCertIfGiven, be.InboundTLSConfig.ClientAuth)
	require.False(t, be.UseMTLS(&url.URL{Path: "/"}))
	require.True(t, be.UseMTLS(&url.URL{Path: "/admin/settings"}))
	require.True(t, be.UseMTLS(&url.URL{Path: "/", RawQuery: "token=demo"}))

	require.Equal(t, "foo.bar", tunnel.Hostname)
	require.False(t, tunnel.TerminateTLS)
	require.False(t, tunnel.MTLSEnabled)
	require.Equal(t, "https", tunnel.OriginScheme)
	require.Equal(t, "192.168.0.10", tunnel.OriginServer)
	require.Equal(t, "443", tunnel.OriginPort)
	_, err = NewBackendFromConfig(tunnel, plans[tunnel.Hostname])
	require.NoError(t, err)
}
