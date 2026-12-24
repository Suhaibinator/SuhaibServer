package backend

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/stretchr/testify/require"
)

// The direct path checks no client certificates, runs no hooks and records no
// metrics. A backend with any of these must therefore not use it, although
// DirectHTTPMaxIdle is set. This checks what clients, hooks and the origin see,
// not which path was chosen, so it holds however eligibility is decided.
func TestDirectPathNeverSkipsPolicy(t *testing.T) {
	var reached, hookStatus atomic.Int32
	host, port := startHTTPOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		_, _ = io.WriteString(w, "ok")
	})
	deny := config.BackendHookPlan{Request: []hooks.ResolvedHook{{Registration: hooks.Registration{
		Kind:    hooks.OnRequestReceived,
		Handler: hooks.RequestHook(func(context.Context, hooks.RequestCtx) error { return errors.New("denied") }),
	}}}}
	record := config.BackendHookPlan{Completion: []hooks.ResolvedHook{{Registration: hooks.Registration{
		Kind: hooks.OnRequestCompleted,
		Handler: hooks.CompletionHook(func(_ context.Context, rc hooks.ResponseCtx) error {
			hookStatus.Store(int32(rc.Status))
			return nil
		}),
	}}}}

	for _, tc := range []struct {
		name   string
		policy *directPolicy
		status int
	}{
		// Shows that these requests do use the direct path otherwise.
		{"none", nil, http.StatusOK},
		{"mtls", &directPolicy{mtls: true}, http.StatusUnauthorized},
		{"mtls_for_path", &directPolicy{mtls: true, mtlsPolicy: &config.MTLSPolicy{Paths: []string{"/admin"}}}, http.StatusUnauthorized},
		{"request_hook", &directPolicy{hooks: deny}, http.StatusForbidden},
		{"completion_hook", &directPolicy{hooks: record}, http.StatusOK},
		{"metrics", &directPolicy{metrics: true}, http.StatusOK},
	} {
		for _, proto := range []string{"h1", "h2", "h3"} {
			t.Run(tc.name+"/"+proto, func(t *testing.T) {
				reached.Store(0)
				hookStatus.Store(0)
				b, addr, roots := startH2BackendOptions(t, host, port, h2BackendOptions{policy: tc.policy})
				require.NotNil(t, b.direct)

				var status int
				switch proto {
				case "h1":
					conn := dialDirectH1TLS(t, addr, roots, "http/1.1")
					_, err := io.WriteString(conn, "GET /admin HTTP/1.1\r\nHost: one.test\r\nAccept-Encoding: identity\r\n\r\n")
					require.NoError(t, err)
					res, err := http.ReadResponse(bufio.NewReader(conn), nil)
					require.NoError(t, err)
					_, err = io.Copy(io.Discard, res.Body)
					require.NoError(t, err)
					status = res.StatusCode
				case "h2":
					c := newRawH2Client(t, addr, roots)
					status = c.wait(c.get("/admin")).status
				case "h3":
					// The handler that server gives to its HTTP/3 listener.
					r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://one.test/admin", nil)
					r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/3.0", 3, 0
					r.Header.Set("Accept-Encoding", "identity")
					w := httptest.NewRecorder()
					b.HTTP3Handler(t.Context()).ServeHTTP(w, r)
					status = w.Code
				}
				require.Equal(t, tc.status, status)
				if status == http.StatusOK {
					require.Equal(t, int32(1), reached.Load())
				} else {
					require.Zero(t, reached.Load(), "the origin must not see a refused request")
				}

				// The rest happens when the response is complete, which the
				// client can see first.
				switch {
				case tc.policy == nil:
					eventually(t, "the direct origin connection to be kept", func() bool {
						b.direct.mu.Lock()
						defer b.direct.mu.Unlock()
						return len(b.direct.idle) == 1
					})
				case tc.policy.metrics:
					eventually(t, "the request to be counted", func() bool {
						b.metrics.mu.Lock()
						defer b.metrics.mu.Unlock()
						return b.metrics.requests.count == 1
					})
				case len(tc.policy.hooks.Completion) != 0:
					eventually(t, "the completion hook to run", func() bool { return hookStatus.Load() == http.StatusOK })
				}
			})
		}
	}
}
