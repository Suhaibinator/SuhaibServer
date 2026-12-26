package backend

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"go.uber.org/zap"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// A backend owns one exact name. Use separate cache directories so concurrent
// first requests for different backends cannot race to initialize an account key.
func newACMEManager(b config.BackendConfig, transport http.RoundTripper) *autocert.Manager {
	host := strings.ToLower(b.Hostname)
	return &autocert.Manager{
		Prompt:     autocert.AcceptTOS, // ValidateACME requires explicit consent.
		HostPolicy: autocert.HostWhitelist(host),
		Cache:      acmeCache(b),
		Email:      b.ACME.Email,
		Client:     &acme.Client{HTTPClient: &http.Client{Transport: transport, Timeout: 30 * time.Second}},
	}
}

func acmeCache(b config.BackendConfig) autocert.DirCache {
	return autocert.DirCache(filepath.Join(b.ACME.CacheDir, strings.ToLower(b.Hostname)))
}

// checkACMECache reports files and directories that autocert cannot use, for lack
// of permission or because they are something else. It would only notice during
// handshakes, which then fail, or when a renewal is due. The check leaves nothing
// behind, because another user may run --validate.
func checkACMECache(b config.BackendConfig) error {
	cache, host := acmeCache(b), strings.ToLower(b.Hostname)
	names := []string{host, host + "+rsa", "acme_account+key", "acme_account.key"} // the last one is from old versions
	for _, name := range names {
		_, err := cache.Get(context.Background(), name)
		if err == nil && name == "acme_account+key" {
			break // Autocert does not look for the old one then.
		}
		if err != nil && !errors.Is(err, autocert.ErrCacheMiss) {
			return err
		}
	}
	// Autocert creates the directory when it needs it, so try its parents too.
	for dir := string(cache); ; dir = filepath.Dir(dir) {
		f, err := os.CreateTemp(dir, ".access-check-")
		if err == nil {
			_ = f.Close()
			return os.Remove(f.Name())
		}
		if _, lerr := os.Lstat(dir); lerr == nil && errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s: broken symbolic link", dir) // Autocert does not create its target.
		}
		if !errors.Is(err, fs.ErrNotExist) || dir == filepath.Dir(dir) {
			if errors.Is(err, fs.ErrPermission) {
				// Name the host's directory or CacheDir, but none above it.
				dir = max(dir, filepath.Clean(b.ACME.CacheDir))
				return fmt.Errorf("cannot write to %s: %w", dir, errors.Unwrap(err))
			}
			zap.S().Warnf("Writing to the ACME cache: %v", err)
			return nil
		}
	}
}

// autocert does not expose a stop method for renewal timers. Disable further
// network requests when the owning server exits, including in embedded use.
type acmeTransport struct {
	stopped atomic.Bool
}

func (a *acmeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if a.stopped.Load() {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, context.Canceled
	}
	return http.DefaultTransport.RoundTrip(req)
}

// StopACME belongs to the server lifetime, which can span several route reloads.
func (b *Backend) StopACME() {
	if b.acme != nil {
		b.acme.stopped.Store(true)
	}
}
