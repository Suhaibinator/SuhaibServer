package backend

import (
	"net/url"
	"strings"
	"testing"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
)

// Each target is tested against both kinds of policy, with the same entries.
// An origin that could read a target as another one is never asked without a
// certificate, whether the entries protect or exempt.
func TestMTLSPolicy(t *testing.T) {
	const (
		match     = "match"     // only the entries decide
		none      = "none"      // only Default decides
		ambiguous = "ambiguous" // a certificate in any case
	)
	manyParams := strings.Repeat("&", 10000)
	for _, group := range []struct {
		name    string
		policy  config.MTLSPolicy
		targets map[string]string
	}{
		{"paths", config.MTLSPolicy{Paths: []string{"/admin", "/foo/bar", "/."}}, map[string]string{
			"/admin": match, "/admin/": match, "/admin/x": match, "/administrator": match,
			"/%61dmin": match, "/foo%2Fbar": match, "/admin;v=1/x": match, "/admin?q=%": match,
			"/.git/config": match, "http://one.test/admin": match,

			"/": none, "/public": none, "/public/": none, "/x/admin": none, "/adm": none, "/foo": none,
			"/a.b/..c/d..": none, "/100%25": none, "/100%25%20off": none, "/caf%C3%A9": none,
			"/shop;jsessionid=1/cart": none, "/;jsessionid=1": none, "/shop/;jsessionid=1": none,
			"/?q=%": none, "/?a;b": none, "http://one.test/x": none,

			"/admin%00": ambiguous, "//admin": ambiguous, "/./admin": ambiguous, "/x/../admin": ambiguous, "/x/%2e%2E/admin": ambiguous,
			"/x/..%2fadmin": ambiguous, "/%2Fadmin": ambiguous, "/x//../admin": ambiguous, "/admin/../y": ambiguous,
			"/admin/..": ambiguous, "/x/.": ambiguous, "//": ambiguous, "/x//": ambiguous, "/x//y": ambiguous,
			`/\admin`: ambiguous, "/x/..%5cadmin": ambiguous, "*": ambiguous,
			"/;x/admin": ambiguous, "/x/..;/admin": ambiguous, "/x/..%3Ba/admin": ambiguous, "/admin/..;/y": ambiguous,
			"/foo;a/bar": ambiguous, "/foo;a%2Fb/bar": ambiguous,
			"/Admin": ambiguous, "/x/../ADMIN": ambiguous, "/FOO;a/bar": ambiguous,
			"/%2561dmin": ambiguous, "/x/%252e%252e/admin": ambiguous, "/admin/%252e%252e/y": ambiguous,
		}},
		{"queries", config.MTLSPolicy{Queries: []string{"token", "user.name", "list[a]"}}, map[string]string{
			"/?token": match, "/?token=1": match, "/?a=1&token=": match, "/?%74oken=1": match,
			"/?user.name=1": match, "/?list[a]=1": match, "/?list%5Ba%5D=1": match,

			"/": none, "/?": none, "/?a=token": none, "/?tokens=1": none, "/?to=1&ken=2": none, "/?mytoken=1": none,
			"/?username=1": none, "/?list=1": none, "/?list[b]=1": none, "/?a=100%25": none, "/?a=%2541": none,
			// Only the query matters without Paths.
			"//x/../y": none,

			"/?token=%": ambiguous, "/?a=1;token=1": ambiguous, "/?token;=1": ambiguous, "/?token=1" + manyParams: ambiguous,
			"/?a=%": ambiguous, "/?a;b": ambiguous, "/?token=1&a=%": ambiguous,
			"/?TOKEN=1": ambiguous, "/?%20token=1": ambiguous, "/?+token=1": ambiguous, "/?token%00x=1": ambiguous,
			"/?token[]=1": ambiguous, "/?token[x]=1": ambiguous, "/?[token]=1": ambiguous, "/?%2574oken=1": ambiguous,
			"/?user_name=1": ambiguous, "/?user+name=1": ambiguous, "/?list[a][]=1": ambiguous,
		}},
		{"both", config.MTLSPolicy{Paths: []string{"/admin"}, Queries: []string{"token"}}, map[string]string{
			"/admin?token=1": match, "/x?token=1": match, "/admin?token=%": match,
			"/x?a=1":       none,
			"//x?token=1":  ambiguous,
			"/x?token=%":   ambiguous,
			"/Admin?token": ambiguous,
		}},
	} {
		for _, byDefault := range []bool{false, true} {
			policy := group.policy
			policy.Default = byDefault
			required := buildMTLSLogic(config.BackendConfig{MTLSEnabled: true, MTLSPolicy: &policy})
			for target, kind := range group.targets {
				u, err := url.ParseRequestURI(target)
				require.NoError(t, err)
				want := map[string]bool{match: !byDefault, none: byDefault, ambiguous: true}[kind]
				require.Equal(t, want, required(u), "%s, Default: %t, target %.60q", group.name, byDefault, target)
			}
		}
	}
}
