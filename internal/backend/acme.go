package backend

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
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
		Cache:      autocert.DirCache(filepath.Join(b.ACME.CacheDir, host)),
		Email:      b.ACME.Email,
		Client:     &acme.Client{HTTPClient: &http.Client{Transport: transport, Timeout: 30 * time.Second}},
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
