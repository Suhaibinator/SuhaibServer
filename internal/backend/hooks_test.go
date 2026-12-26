package backend

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// TestRunRequestHooks_Success verifies that request hooks are executed in order.
func TestRunRequestHooks_Success(t *testing.T) {
	ctx := context.Background()
	var called []string

	plan := config.BackendHookPlan{
		Request: []hooks.ResolvedHook{
			{
				Registration: hooks.Registration{
					Name:    "hook1",
					Kind:    hooks.OnRequestReceived,
					Handler: hooks.RequestHook(func(_ context.Context, _ hooks.RequestCtx) error { called = append(called, "hook1"); return nil }),
				},
				Matcher: hooks.Matcher{},
			},
			{
				Registration: hooks.Registration{
					Name:    "hook2",
					Kind:    hooks.OnRequestReceived,
					Handler: hooks.RequestHook(func(_ context.Context, _ hooks.RequestCtx) error { called = append(called, "hook2"); return nil }),
				},
				Matcher: hooks.Matcher{},
			},
		},
	}

	b := &Backend{hookPlan: plan}
	reqCtx := hooks.RequestCtx{Host: "example.com", Path: "/test"}

	err := b.runRequestHooks(ctx, reqCtx)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if len(called) != 2 {
		t.Fatalf("expected 2 hooks called, got %d", len(called))
	}
	if called[0] != "hook1" || called[1] != "hook2" {
		t.Errorf("expected hooks called in order [hook1, hook2], got %v", called)
	}
}

// TestRunRequestHooks_MatcherFiltering verifies that hooks are skipped when matcher doesn't match.
func TestRunRequestHooks_MatcherFiltering(t *testing.T) {
	ctx := context.Background()
	var called []string

	plan := config.BackendHookPlan{
		Request: []hooks.ResolvedHook{
			{
				Registration: hooks.Registration{
					Name:    "matchingHook",
					Kind:    hooks.OnRequestReceived,
					Handler: hooks.RequestHook(func(_ context.Context, _ hooks.RequestCtx) error { called = append(called, "matchingHook"); return nil }),
				},
				Matcher: hooks.Matcher{Host: "example.com"},
			},
			{
				Registration: hooks.Registration{
					Name: "nonMatchingHook",
					Kind: hooks.OnRequestReceived,
					Handler: hooks.RequestHook(func(_ context.Context, _ hooks.RequestCtx) error {
						called = append(called, "nonMatchingHook")
						return nil
					}),
				},
				Matcher: hooks.Matcher{Host: "other.com"},
			},
		},
	}

	b := &Backend{hookPlan: plan}
	reqCtx := hooks.RequestCtx{Host: "example.com", Path: "/test"}

	err := b.runRequestHooks(ctx, reqCtx)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if len(called) != 1 {
		t.Fatalf("expected 1 hook called, got %d", len(called))
	}
	if called[0] != "matchingHook" {
		t.Errorf("expected matchingHook to be called, got %v", called)
	}
}

// TestRunRequestHooks_Error verifies that hook errors are propagated.
func TestRunRequestHooks_Error(t *testing.T) {
	ctx := context.Background()
	expectedErr := errors.New("hook failed")

	plan := config.BackendHookPlan{
		Request: []hooks.ResolvedHook{
			{
				Registration: hooks.Registration{
					Name:    "failingHook",
					Kind:    hooks.OnRequestReceived,
					Handler: hooks.RequestHook(func(_ context.Context, _ hooks.RequestCtx) error { return expectedErr }),
				},
				Matcher: hooks.Matcher{},
			},
		},
	}

	b := &Backend{hookPlan: plan}
	reqCtx := hooks.RequestCtx{Host: "example.com", Path: "/test"}

	err := b.runRequestHooks(ctx, reqCtx)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "failingHook") {
		t.Errorf("expected error to contain hook name, got %v", err)
	}
}

// TestRunCompletionHooks_Success verifies that completion hooks are executed.
func TestRunCompletionHooks_Success(t *testing.T) {
	ctx := context.Background()
	var called []string

	plan := config.BackendHookPlan{
		Completion: []hooks.ResolvedHook{
			{
				Registration: hooks.Registration{
					Name: "completionHook1",
					Kind: hooks.OnRequestCompleted,
					Handler: hooks.CompletionHook(func(_ context.Context, _ hooks.ResponseCtx) error {
						called = append(called, "completionHook1")
						return nil
					}),
				},
				Matcher: hooks.Matcher{},
			},
			{
				Registration: hooks.Registration{
					Name: "completionHook2",
					Kind: hooks.OnRequestCompleted,
					Handler: hooks.CompletionHook(func(_ context.Context, _ hooks.ResponseCtx) error {
						called = append(called, "completionHook2")
						return nil
					}),
				},
				Matcher: hooks.Matcher{},
			},
		},
	}

	b := &Backend{hookPlan: plan}
	respCtx := hooks.ResponseCtx{
		ReqCtx: hooks.RequestCtx{Host: "example.com", Path: "/test"},
		Status: 200,
	}

	b.runCompletionHooks(ctx, respCtx.ReqCtx, respCtx)
	if len(called) != 2 {
		t.Fatalf("expected 2 hooks called, got %d", len(called))
	}
	if called[0] != "completionHook1" || called[1] != "completionHook2" {
		t.Errorf("expected hooks called in order [completionHook1, completionHook2], got %v", called)
	}
}

// TestRunCompletionHooks_MatcherFiltering verifies completion hooks respect matchers.
func TestRunCompletionHooks_MatcherFiltering(t *testing.T) {
	ctx := context.Background()
	var called []string

	plan := config.BackendHookPlan{
		Completion: []hooks.ResolvedHook{
			{
				Registration: hooks.Registration{
					Name: "matchingHook",
					Kind: hooks.OnRequestCompleted,
					Handler: hooks.CompletionHook(func(_ context.Context, _ hooks.ResponseCtx) error {
						called = append(called, "matchingHook")
						return nil
					}),
				},
				Matcher: hooks.Matcher{PathPrefix: "/api"},
			},
			{
				Registration: hooks.Registration{
					Name: "nonMatchingHook",
					Kind: hooks.OnRequestCompleted,
					Handler: hooks.CompletionHook(func(_ context.Context, _ hooks.ResponseCtx) error {
						called = append(called, "nonMatchingHook")
						return nil
					}),
				},
				Matcher: hooks.Matcher{PathPrefix: "/admin"},
			},
		},
	}

	b := &Backend{hookPlan: plan}
	respCtx := hooks.ResponseCtx{
		ReqCtx: hooks.RequestCtx{Host: "example.com", Path: "/api/users"},
		Status: 200,
	}

	b.runCompletionHooks(ctx, respCtx.ReqCtx, respCtx)
	if len(called) != 1 {
		t.Fatalf("expected 1 hook called, got %d", len(called))
	}
	if called[0] != "matchingHook" {
		t.Errorf("expected matchingHook to be called, got %v", called)
	}
}

// TestExecuteHook_Timeout verifies that hook timeout is respected.
func TestExecuteHook_Timeout(t *testing.T) {
	ctx := context.Background()
	timeout := 50 * time.Millisecond

	rh := hooks.ResolvedHook{
		Registration: hooks.Registration{
			Name: "slowHook",
			Kind: hooks.OnRequestReceived,
			Handler: hooks.RequestHook(func(ctx context.Context, _ hooks.RequestCtx) error {
				<-ctx.Done()
				return ctx.Err()
			}),
		},
		Matcher: hooks.Matcher{},
		Timeout: timeout,
	}

	b := &Backend{}
	reqCtx := hooks.RequestCtx{Host: "example.com", Path: "/test"}

	start := time.Now()
	err := b.executeHook(ctx, rh, reqCtx, hooks.ResponseCtx{})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("expected timeout error message, got %v", err)
	}
	// Allow generous margin for CI environments
	if elapsed > timeout*10 {
		t.Errorf("expected hook to timeout within %v, took %v", timeout*10, elapsed)
	}
}

// A hook that ignores its context returns too late. Success must not count then.
func TestExecuteHook_IgnoredTimeout(t *testing.T) {
	late := errors.New("late")
	for _, result := range []error{nil, late} {
		rh := hooks.ResolvedHook{Timeout: time.Millisecond, Registration: hooks.Registration{
			Name: "deaf", Kind: hooks.OnRequestReceived,
			Handler: hooks.RequestHook(func(ctx context.Context, _ hooks.RequestCtx) error {
				<-ctx.Done() // for as long as it takes
				return result
			}),
		}}
		err := (&Backend{}).executeHook(t.Context(), rh, hooks.RequestCtx{}, hooks.ResponseCtx{})
		if result == nil && (err == nil || err.Error() != "hook deaf timed out") {
			t.Errorf("late success returned %v", err)
		}
		if result != nil && !errors.Is(err, result) {
			t.Errorf("late error returned %v", err)
		}
	}
	// A client that leaves does not make the hook fail.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rh := hooks.ResolvedHook{Timeout: time.Minute, Registration: hooks.Registration{
		Kind: hooks.OnRequestReceived, Handler: hooks.RequestHook(func(context.Context, hooks.RequestCtx) error { return nil }),
	}}
	if err := (&Backend{}).executeHook(ctx, rh, hooks.RequestCtx{}, hooks.ResponseCtx{}); err != nil {
		t.Errorf("hook of a canceled request returned %v", err)
	}
}

// TestExecuteHook_PanicRecovery verifies that panics in hooks are recovered.
func TestExecuteHook_PanicRecovery(t *testing.T) {
	ctx := context.Background()

	rh := hooks.ResolvedHook{
		Registration: hooks.Registration{
			Name: "panicHook",
			Kind: hooks.OnRequestReceived,
			Handler: hooks.RequestHook(func(_ context.Context, _ hooks.RequestCtx) error {
				panic("intentional panic for testing")
			}),
		},
		Matcher: hooks.Matcher{},
	}

	b := &Backend{}
	reqCtx := hooks.RequestCtx{Host: "example.com", Path: "/test"}

	err := b.executeHook(ctx, rh, reqCtx, hooks.ResponseCtx{})
	if err == nil {
		t.Fatal("expected error from panic recovery, got nil")
	}
	if !strings.Contains(err.Error(), "panicked") {
		t.Errorf("expected panic error message, got %v", err)
	}
	if !strings.Contains(err.Error(), "panicHook") {
		t.Errorf("expected error to contain hook name, got %v", err)
	}
}

// TestExecuteHook_UnknownKind verifies error for unknown hook kind.
func TestExecuteHook_UnknownKind(t *testing.T) {
	ctx := context.Background()

	rh := hooks.ResolvedHook{
		Registration: hooks.Registration{
			Name:    "unknownKindHook",
			Kind:    hooks.Kind("unknown_kind"),
			Handler: nil,
		},
		Matcher: hooks.Matcher{},
	}

	b := &Backend{}
	reqCtx := hooks.RequestCtx{Host: "example.com", Path: "/test"}

	err := b.executeHook(ctx, rh, reqCtx, hooks.ResponseCtx{})
	if err == nil {
		t.Fatal("expected error for unknown hook kind, got nil")
	}
	if !strings.Contains(err.Error(), "unknown hook kind") {
		t.Errorf("expected unknown hook kind error, got %v", err)
	}
}

// TestExecuteHook_CompletionHook verifies completion hook execution.
func TestExecuteHook_CompletionHook(t *testing.T) {
	ctx := context.Background()
	var capturedStatus int

	rh := hooks.ResolvedHook{
		Registration: hooks.Registration{
			Name: "completionHook",
			Kind: hooks.OnRequestCompleted,
			Handler: hooks.CompletionHook(func(_ context.Context, rc hooks.ResponseCtx) error {
				capturedStatus = rc.Status
				return nil
			}),
		},
		Matcher: hooks.Matcher{},
	}

	b := &Backend{}
	reqCtx := hooks.RequestCtx{Host: "example.com", Path: "/test"}
	respCtx := hooks.ResponseCtx{ReqCtx: reqCtx, Status: 201}

	err := b.executeHook(ctx, rh, reqCtx, respCtx)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if capturedStatus != 201 {
		t.Errorf("expected status 201, got %d", capturedStatus)
	}
}

// TestExecuteHook_NoTimeout verifies hooks work without timeout.
func TestExecuteHook_NoTimeout(t *testing.T) {
	ctx := context.Background()
	called := false

	rh := hooks.ResolvedHook{
		Registration: hooks.Registration{
			Name: "noTimeoutHook",
			Kind: hooks.OnRequestReceived,
			Handler: hooks.RequestHook(func(_ context.Context, _ hooks.RequestCtx) error {
				called = true
				return nil
			}),
		},
		Matcher: hooks.Matcher{},
		Timeout: 0, // No timeout
	}

	b := &Backend{}
	reqCtx := hooks.RequestCtx{Host: "example.com", Path: "/test"}

	err := b.executeHook(ctx, rh, reqCtx, hooks.ResponseCtx{})
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if !called {
		t.Error("expected hook to be called")
	}
}

// TestRunCompletionHooks_ErrorLogged verifies that the error of a completion hook is
// logged and does not keep the next hook from running.
func TestRunCompletionHooks_ErrorLogged(t *testing.T) {
	logs := captureLogs(t, zap.WarnLevel)
	ctx := context.Background()
	var calledAfterError bool

	plan := config.BackendHookPlan{
		Completion: []hooks.ResolvedHook{
			{
				Registration: hooks.Registration{
					Name:    "failingHook",
					Kind:    hooks.OnRequestCompleted,
					Handler: hooks.CompletionHook(func(_ context.Context, _ hooks.ResponseCtx) error { return errors.New("hook error") }),
				},
				Matcher: hooks.Matcher{},
			},
			{
				Registration: hooks.Registration{
					Name:    "afterErrorHook",
					Kind:    hooks.OnRequestCompleted,
					Handler: hooks.CompletionHook(func(_ context.Context, _ hooks.ResponseCtx) error { calledAfterError = true; return nil }),
				},
				Matcher: hooks.Matcher{},
			},
		},
	}

	b := &Backend{hookPlan: plan}
	respCtx := hooks.ResponseCtx{
		ReqCtx: hooks.RequestCtx{Host: "example.com", Path: "/test"},
		Status: 200,
	}

	// Completion hooks should continue even if one fails
	b.runCompletionHooks(ctx, respCtx.ReqCtx, respCtx)
	if !calledAfterError {
		t.Error("expected hook after error to be called")
	}
	entries := logs.All()
	require.Len(t, entries, 1)
	require.Equal(t, "failingHook", entries[0].ContextMap()["hook"])
	require.Equal(t, "hook failingHook: hook error", entries[0].ContextMap()["error"])
}

// A path that the origin may read as one below the prefix runs the hook, both
// before and after the request.
func TestHookPathPrefix(t *testing.T) {
	var ran []string
	hook := func(name string) hooks.ResolvedHook {
		return hooks.ResolvedHook{
			Matcher: hooks.Matcher{Host: "example.com", PathPrefix: "/api", Methods: []string{"GET"}},
			Registration: hooks.Registration{Name: name, Kind: hooks.OnRequestReceived,
				Handler: hooks.RequestHook(func(context.Context, hooks.RequestCtx) error { ran = append(ran, name); return nil })},
		}
	}
	b := &Backend{hookPlan: config.BackendHookPlan{
		Request:    []hooks.ResolvedHook{hook("request")},
		Completion: []hooks.ResolvedHook{hook("completion")},
	}}
	for target, want := range map[string]bool{
		"/api": true, "/api/x": true, "/apis": true, "/%61pi": true,
		"//api": true, "/./api": true, "/x/..%2fapi": true, "/%2561pi": true, "/API": true, "/;x/api": true, "//other": true,
		"/": false, "/public": false, "/x/api": false, "/public;x=1": false, "/my%20api": false,
	} {
		for _, tc := range []struct{ host, method string }{
			{"example.com:8443", "GET"}, {"example.com", "POST"}, {"other.test", "GET"},
		} {
			ran = nil
			r := httptest.NewRequest(tc.method, "https://example.com"+target, nil)
			r.Host = tc.host
			rc := b.buildRequestContext(r, "192.0.2.1", nil)
			sent := asSent(rc)
			if err := b.runRequestHooks(t.Context(), rc); err != nil {
				t.Fatal(err)
			}
			// A hook may change the request. The original path still counts.
			r.URL.Path, r.URL.RawPath = "/public", ""
			b.runCompletionHooks(t.Context(), sent, hooks.ResponseCtx{ReqCtx: rc})
			count := 0
			if want && tc.method == "GET" && tc.host != "other.test" {
				count = 2
			}
			if len(ran) != count {
				t.Errorf("%s %s%s ran %q, want %d hooks", tc.method, tc.host, target, ran, count)
			}
		}
	}

	// An origin that removes ";a%2Fb" before it decodes the path sees /x/api.
	b.hookPlan.Request[0].Matcher.PathPrefix = "/x/api"
	ran = nil
	r := httptest.NewRequest("GET", "https://example.com/x;a%2Fb/api", nil)
	if err := b.runRequestHooks(t.Context(), b.buildRequestContext(r, "192.0.2.1", nil)); err != nil || len(ran) != 1 {
		t.Errorf("got %q and error %v, want the request hook to run", ran, err)
	}
	// Nor does it help if a hook that ran before has changed the request.
	first := hook("first")
	first.Registration.Handler = hooks.RequestHook(func(_ context.Context, rc hooks.RequestCtx) error {
		rc.Req.Method, rc.Req.URL = "POST", &url.URL{Path: "/public"}
		return nil
	})
	first.Matcher = hooks.Matcher{}
	b.hookPlan.Request = append([]hooks.ResolvedHook{first}, b.hookPlan.Request...)
	b.hookPlan.Completion[0].Matcher.PathPrefix = "/x/api"
	b.hookPlan.Completion[0].Registration.Kind = hooks.OnRequestCompleted
	b.hookPlan.Completion[0].Registration.Handler = hooks.CompletionHook(func(context.Context, hooks.ResponseCtx) error {
		ran = append(ran, "completion")
		return nil
	})
	ran = nil
	plan := b.hookPlan
	b = forwardingBackend(t, func(*http.Request) (*http.Response, error) {
		return &http.Response{Header: make(http.Header), StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
	b.hookPlan = plan
	r = httptest.NewRequest("GET", "https://example.com/x;a%2Fb/api", nil)
	b.serveHTTP(httptest.NewRecorder(), r)
	finishHooks(t, b)
	if !slices.Equal(ran, []string{"request", "completion"}) {
		t.Errorf("got %q, want both hooks to run", ran)
	}
}

// The context can end a little late, for example because the hook keeps the only
// CPU busy. The time still counts.
func TestExecuteHook_LateTimer(t *testing.T) {
	for range 100 {
		err := new(Backend).executeHook(t.Context(), hooks.ResolvedHook{
			Timeout: 10 * time.Microsecond,
			Registration: hooks.Registration{Name: "busy", Kind: hooks.OnRequestReceived,
				Handler: hooks.RequestHook(func(ctx context.Context, _ hooks.RequestCtx) error {
					for deadline, _ := ctx.Deadline(); time.Now().Before(deadline); {
					}
					return nil
				})},
		}, hooks.RequestCtx{}, hooks.ResponseCtx{})
		if err == nil {
			t.Fatal("accepted a hook that took too long")
		}
	}
}
