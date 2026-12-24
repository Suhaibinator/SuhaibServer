package backend

import (
	"net/url"
	"runtime"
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
		{"paths", config.MTLSPolicy{Paths: []string{"/admin", "/foo/bar", "/key", "/."}}, map[string]string{
			"/admin": match, "/admin/": match, "/admin/x": match, "/administrator": match,
			"/%61dmin": match, "/foo%2Fbar": match, "/admin;v=1/x": match, "/admin?q=%": match,
			"/.git/config": match, "http://one.test/admin": match,

			"/": none, "/public": none, "/public/": none, "/x/admin": none, "/adm": none, "/foo": none, "/keep": none,
			"/a.b/..c/d..": none, "/100%25": none, "/100%25%20off": none, "/caf%C3%A9": none,
			"/shop;jsessionid=1/cart": none, "/;jsessionid=1": none, "/shop/;jsessionid=1": none, "/foo%3Bq;x%2Fy/baz": none,
			"/?q=%": none, "/?a;b": none, "http://one.test/x": none,

			"/admin%00": ambiguous, "//admin": ambiguous, "/./admin": ambiguous, "/x/../admin": ambiguous, "/x/%2e%2E/admin": ambiguous,
			"/x/..%2fadmin": ambiguous, "/%2Fadmin": ambiguous, "/x//../admin": ambiguous, "/admin/../y": ambiguous,
			"/admin/..": ambiguous, "/x/.": ambiguous, "//": ambiguous, "/x//": ambiguous, "/x//y": ambiguous,
			"/img/https://cdn.test/x": ambiguous, "/img/https%3A%2F%2Fcdn.test/x": ambiguous, "/x/;a/y": ambiguous,
			`/\admin`: ambiguous, "/x/..%5cadmin": ambiguous, "*": ambiguous,
			"/;x/admin": ambiguous, "/x/..;/admin": ambiguous, "/x/..%3Ba/admin": ambiguous, "/admin/..;/y": ambiguous,
			"/foo;a/bar": ambiguous, "/foo;a%2Fb/bar": ambiguous, "/foo;a%2Fbar": ambiguous, "/foo%3Bq;x%2Fy/bar": ambiguous, "/x/;a%2Fy": ambiguous,
			"/Admin": ambiguous, "/x/../ADMIN": ambiguous, "/FOO;a/bar": ambiguous, "/%E2%84%AAey": ambiguous, "/%4bey": ambiguous, "/adm%C4%B1n": ambiguous,
			"/%2561dmin": ambiguous, "/x/%252e%252e/admin": ambiguous, "/admin/%252e%252e/y": ambiguous,
		}},
		{"queries", config.MTLSPolicy{Queries: []string{"token", "user.name", "access_token", "_csrf"}}, map[string]string{
			"/?token": match, "/?token=1": match, "/?a=1&token=": match, "/?%74oken=1": match,
			"/?user.name=1": match, "/?access%5Ftoken=1": match, "/?_csrf": match,

			"/": none, "/?": none, "/?a=token": none, "/?tokens=1": none, "/?to=1&ken=2": none, "/?mytoken=1": none,
			"/?username=1": none, "/?user=1": none, "/?user[id]=1": none, "/?token_type=1": none, "/?token-type=1": none,
			"/?_token=1": none, "/?csrf=1": none, "/?a[b][]=1&c.d=1": none, "/?a=100%25": none, "/?a=%2541": none,
			// Only the query matters without Paths.
			"//x/../y": none,

			"/?token=%": ambiguous, "/?a=1;token=1": ambiguous, "/?token;=1": ambiguous, "/?token=1" + manyParams: ambiguous,
			"/?a=%": ambiguous, "/?a;b": ambiguous, "/?token=1&a=%": ambiguous,
			"/?TOKEN=1": ambiguous, "/?%20token=1": ambiguous, "/?+token=1": ambiguous, "/?token%00x=1": ambiguous,
			"/?token[]=1": ambiguous, "/?token[x]=1": ambiguous, "/?token.x=1": ambiguous, "/?token[x=1": ambiguous,
			"/?[token]=1": ambiguous, "/?[token][x]=1": ambiguous, "/?.token=1": ambiguous, "/??token=1": ambiguous, "/?%3Ftoken=1": ambiguous,
			"/?token#": ambiguous, "/?token#x=1": ambiguous, "/?a=1&token#&b=1": ambiguous, "/?a#b": ambiguous,
			"/?%2574oken=1": ambiguous, "/?%2561=1": ambiguous, "/?to%E2%84%AAen=1": ambiguous, "/?%C2%A0token=1": ambiguous,
			"/?user_name=1": ambiguous, "/?user+name=1": ambiguous, "/?user[name=1": ambiguous, "/?user%5Bname=1": ambiguous,
			"/?user[name]=1": ambiguous, "/?[user][name]=1": ambiguous, "/?user_name[x]=1": ambiguous,
			"/?access.token=1": ambiguous, "/?access[token=1": ambiguous, "/?access%5Btoken=1": ambiguous, "/?+Access[token[x]=1": ambiguous,
			"/?.csrf=1": ambiguous, "/?+.csrf[]=1": ambiguous,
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

// Clients choose the path and query, so the decision about a long one must not
// cost much more memory than the request itself.
func TestPolicyMemory(t *testing.T) {
	policy := config.MTLSPolicy{Paths: []string{"/admin"}, Queries: []string{"token", "access_token", "user.name"}}
	required := buildMTLSLogic(config.BackendConfig{MTLSEnabled: true, MTLSPolicy: &policy})
	for _, test := range []struct {
		prefix, repeated string
		want             bool
	}{
		{"/;", "/", true}, {"/", "/;", true}, {"/x", "/a;", false}, {"/x", ";a", false},
		{"/?", "a.", false}, {"/?", "[", false},
	} {
		u, err := url.ParseRequestURI(test.prefix + strings.Repeat(test.repeated, 1<<20/len(test.repeated)))
		require.NoError(t, err)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		got := required(u)
		runtime.ReadMemStats(&after)
		require.Equal(t, test.want, got, "%q", test.repeated)
		require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(4<<20), "%q", test.repeated)
	}
}
