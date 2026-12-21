package backend

import (
	"testing"

	"github.com/Suhaibinator/SuhaibServer/internal/proxy_router"
)

func TestWildcardRoutes(t *testing.T) {
	for _, terminate := range []bool{false, true} {
		exact := &Backend{TerminateTLS: !terminate}
		wildcard := &Backend{TerminateTLS: terminate}
		nested := &Backend{TerminateTLS: terminate}
		routes := map[string]*Backend{
			"*.Example.COM.":   wildcard,
			"API.Example.com":  exact,
			"*.eu.example.com": nested,
		}
		p := NewProxy(proxy_router.SniSniffer{}, routes, nil)
		clear(routes) // the caller's map must not affect future lookups
		for _, tc := range []struct {
			host string
			want *Backend
		}{
			{"api.example.com", exact},
			{"ApI.EXAMPLE.COM.", exact},
			{"www.example.com", wildcard},
			{"eu.example.com", wildcard},
			{"api.eu.example.com", nested},
			{"example.com", nil},
			{"v2.api.example.com", nil},
			{"other.test", nil},
			{"badexample.com", nil},
			{"*.example.com", nil},
			{".example.com", nil},
			{"xx..example.com", nil},
			{"", nil},
		} {
			if got := p.lookupBackend(tc.host); got != tc.want {
				t.Errorf("wildcard TerminateTLS=%t: SNI %q got %p, want %p", terminate, tc.host, got, tc.want)
			}
			for _, host := range []string{tc.host, tc.host + ":8080"} {
				if got := p.GetBackend(host); got != tc.want {
					t.Errorf("wildcard TerminateTLS=%t: HTTP %q got %p, want %p", terminate, host, got, tc.want)
				}
			}
		}
		if p.lookupBackend("api.example.com:443") != nil {
			t.Error("port in SNI should not be accepted")
		}
		for _, host := range []string{"api.example.com:", "www.example.com:abc", "api.example.com:65536"} {
			if p.GetBackend(host) != nil {
				t.Errorf("accepted invalid HTTP port in %q", host)
			}
		}
	}
}
