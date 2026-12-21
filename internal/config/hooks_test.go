package config

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Suhaibinator/SuhaibServer/sdk/hooks"
)

func TestResolveBackendHooksErrorsOnMissingRegistration(t *testing.T) {
	hooks.ResetRegistryForTesting()
	cfg := Config{
		Hooks: []HookConfig{{
			Name: "missing",
			Kind: hooks.OnRequestReceived,
		}},
		Backends: []BackendConfig{{
			Hostname: "api.example.com",
			Hooks:    BackendHooks{OnRequestReceived: []string{"missing"}},
		}},
	}

	if _, err := cfg.ResolveBackendHooks(); err == nil {
		t.Fatalf("expected error when hook not registered")
	}
}

func TestResolveBackendHooksSortsByPriority(t *testing.T) {
	hooks.ResetRegistryForTesting()
	_ = hooks.Register(hooks.Registration{
		Name:     "late",
		Kind:     hooks.OnRequestReceived,
		Handler:  hooks.RequestHook(func(context.Context, hooks.RequestCtx) error { return nil }),
		Priority: 10,
	})
	_ = hooks.Register(hooks.Registration{
		Name:     "early",
		Kind:     hooks.OnRequestReceived,
		Handler:  hooks.RequestHook(func(context.Context, hooks.RequestCtx) error { return nil }),
		Priority: 1,
	})

	cfg := Config{
		Hooks: []HookConfig{
			{Name: "late", Kind: hooks.OnRequestReceived},
			{Name: "early", Kind: hooks.OnRequestReceived},
		},
		Backends: []BackendConfig{{
			Hostname: "api.example.com",
			Hooks:    BackendHooks{OnRequestReceived: []string{"late", "early"}},
		}},
	}

	plan, err := cfg.ResolveBackendHooks()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	hooks := plan["api.example.com"].Request
	if len(hooks) != 2 {
		t.Fatalf("expected 2 hooks, got %d", len(hooks))
	}
	if hooks[0].Registration.Name != "early" {
		t.Fatalf("expected priority order to place early first, got %s", hooks[0].Registration.Name)
	}
}

func TestResolveBackendHooksChecksRegisteredKind(t *testing.T) {
	for _, tt := range []struct {
		registered hooks.Kind
		handler    any
		expected   hooks.Kind
		bindings   BackendHooks
	}{
		{hooks.OnRequestCompleted, hooks.CompletionHook(func(context.Context, hooks.ResponseCtx) error { return nil }), hooks.OnRequestReceived, BackendHooks{OnRequestReceived: []string{"audit"}}},
		{hooks.OnRequestReceived, hooks.RequestHook(func(context.Context, hooks.RequestCtx) error { return nil }), hooks.OnRequestCompleted, BackendHooks{OnRequestCompleted: []string{"audit"}}},
	} {
		t.Run(string(tt.registered), func(t *testing.T) {
			hooks.ResetRegistryForTesting()
			t.Cleanup(hooks.ResetRegistryForTesting)
			if err := hooks.Register(hooks.Registration{Name: "audit", Kind: tt.registered, Handler: tt.handler}); err != nil {
				t.Fatal(err)
			}
			cfg := Config{
				Hooks:    []HookConfig{{Name: "audit", Kind: tt.expected}},
				Backends: []BackendConfig{{Hostname: "api.example.com", Hooks: tt.bindings}},
			}
			_, err := cfg.ResolveBackendHooks()
			want := fmt.Sprintf("hook %q registered as %s, expected %s", "audit", tt.registered, tt.expected)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("got %v, want error containing %q", err, want)
			}
		})
	}
}
