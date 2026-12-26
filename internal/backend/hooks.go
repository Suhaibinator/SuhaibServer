package backend

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"go.uber.org/zap"
)

func (b *Backend) buildRequestContext(r *http.Request, remoteIP string, peerCerts []*x509.Certificate) hooks.RequestCtx {
	var clientCert *hooks.ClientCert
	if len(peerCerts) > 0 {
		fp := sha256.Sum256(peerCerts[0].Raw)
		clientCert = &hooks.ClientCert{
			Leaf:        peerCerts[0],
			Chain:       peerCerts,
			Fingerprint: hex.EncodeToString(fp[:]),
		}
	}

	traceID := r.Header.Get("X-Request-Id")
	if traceID == "" {
		traceID = fmt.Sprintf("%d", time.Now().UnixNano())
	}

	return hooks.RequestCtx{
		Req:        r,
		Host:       r.Host,
		Path:       r.URL.Path,
		TraceID:    traceID,
		ClientIP:   remoteIP,
		Meta:       map[string]string{},
		ClientCert: clientCert,
	}
}

// hookMatches applies the hook's match rules. A client must not be able to
// avoid a hook by writing the path in another way, so one that the origin could
// read differently counts as a match, as it does for mTLS policies.
func hookMatches(m hooks.Matcher, rc hooks.RequestCtx) bool {
	if m.PathPrefix != "" {
		u := url.URL{Path: rc.Path}
		if rc.Req != nil && rc.Req.URL != nil {
			u.RawPath = rc.Req.URL.RawPath
		}
		if match, sure := matchPath(&u, []string{m.PathPrefix}); match || !sure {
			m.PathPrefix = ""
		}
	}
	return m.Matches(rc)
}

// asSent keeps what hookMatches needs of a request, before request hooks change it.
// All hooks are matched with this as well as with what the request has become, so
// that one hook cannot make another one miss it.
func asSent(rc hooks.RequestCtx) hooks.RequestCtx {
	if rc.Req != nil && rc.Req.URL != nil {
		rc.Req = &http.Request{Method: rc.Req.Method, URL: &url.URL{RawPath: rc.Req.URL.RawPath}}
	}
	return rc
}

func (b *Backend) runRequestHooks(ctx context.Context, reqCtx hooks.RequestCtx) error {
	sent := asSent(reqCtx)
	for _, rh := range b.hookPlan.Request {
		if !hookMatches(rh.Matcher, sent) && !hookMatches(rh.Matcher, reqCtx) {
			continue
		}
		if err := b.executeHook(ctx, rh, reqCtx, hooks.ResponseCtx{}); err != nil {
			return err
		}
	}
	return nil
}

func (b *Backend) runCompletionHooks(ctx context.Context, sent hooks.RequestCtx, respCtx hooks.ResponseCtx) {
	for _, rh := range b.hookPlan.Completion {
		if !hookMatches(rh.Matcher, sent) && !hookMatches(rh.Matcher, respCtx.ReqCtx) {
			continue
		}
		if err := b.executeHook(ctx, rh, respCtx.ReqCtx, respCtx); err != nil {
			zap.L().Warn("completion hook failed", zap.String("hook", rh.Registration.Name), zap.Error(err))
		}
	}
}

func (b *Backend) executeHook(ctx context.Context, rh hooks.ResolvedHook, reqCtx hooks.RequestCtx, respCtx hooks.ResponseCtx) (err error) {
	hookCtx := ctx
	cancel := func() {}
	if rh.Timeout > 0 {
		hookCtx, cancel = context.WithTimeout(ctx, rh.Timeout)
	}
	defer cancel()

	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("hook %s panicked: %v", rh.Registration.Name, r)
		}
	}()

	switch rh.Registration.Kind {
	case hooks.OnRequestReceived:
		err = rh.Registration.Handler.(hooks.RequestHook)(hookCtx, reqCtx)
	case hooks.OnRequestCompleted:
		err = rh.Registration.Handler.(hooks.CompletionHook)(hookCtx, respCtx)
	default:
		err = fmt.Errorf("unknown hook kind %s", rh.Registration.Kind)
	}

	// The handler may have taken no notice. The context's timer can also be late.
	if deadline, ok := hookCtx.Deadline(); err == nil && ok && !time.Now().Before(deadline) {
		err = context.DeadlineExceeded
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("hook %s timed out", rh.Registration.Name)
	}
	if err != nil {
		return fmt.Errorf("hook %s: %w", rh.Registration.Name, err)
	}
	return nil
}
