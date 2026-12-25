package hooks

import (
	"context"
	"testing"
)

func TestSortByPriority(t *testing.T) {
	defer resetRegistryForTesting()

	low := Registration{Name: "low", Kind: OnRequestReceived, Handler: RequestHook(func(context.Context, RequestCtx) error { return nil }), Priority: 10}
	high := Registration{Name: "high", Kind: OnRequestReceived, Handler: RequestHook(func(context.Context, RequestCtx) error { return nil }), Priority: 1}

	hooks := []ResolvedHook{{Registration: low}, {Registration: high}}
	SortByPriority(hooks)

	if hooks[0].Registration.Name != "high" {
		t.Fatalf("expected high priority hook first, got %s", hooks[0].Registration.Name)
	}
}

func TestRegisterMissingName(t *testing.T) {
	defer resetRegistryForTesting()

	err := Register(Registration{Kind: OnRequestReceived, Handler: RequestHook(func(context.Context, RequestCtx) error { return nil })})
	if err == nil {
		t.Fatalf("expected error for missing name")
	}
}

func TestLookupFailsForUnknown(t *testing.T) {
	defer resetRegistryForTesting()

	if _, ok := Lookup("does-not-exist"); ok {
		t.Fatalf("expected Lookup to fail for unknown hook")
	}
}

func TestMatcherHost(t *testing.T) {
	for _, tc := range []struct {
		match, host string
		want        bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "Example.COM", true},
		{"example.com", "example.com:443", true},
		{"example.com", "example.com:8443", true},
		{"example.com", "example.com.", true},
		{"example.com", "EXAMPLE.com.:443", true},
		// An entry written for clients that send the port still applies.
		{"example.com:8443", "example.com:8443", true},
		{"example.com:8443", "example.com", true},
		{"Example.com.", "example.com", true},
		{"[::1]:443", "[::1]:8443", true},
		{"[::1]:443", "[::1]", true},
		{"[::1]", "[::1]:443", true},
		{"", "example.com", true},
		{"", "", true},
		{"example.com", "", false},
		{"example.com", "www.example.com", false},
		{"example.com", "example.com.evil.test:443", false},
		{"example.com", "example.co", false},
		{"[::1]:443", "[::2]:443", false},
		{"[::1]", "[::2]:443", false},
		{"::1", "::2", false},
	} {
		if got := (Matcher{Host: tc.match}).Matches(RequestCtx{Host: tc.host}); got != tc.want {
			t.Errorf("Matcher{Host: %q} for %q: got %t, want %t", tc.match, tc.host, got, tc.want)
		}
	}
}
