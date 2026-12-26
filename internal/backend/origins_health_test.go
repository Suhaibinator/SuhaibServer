package backend

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Suhaibinator/SuhaibServer/internal/config"
	"github.com/stretchr/testify/require"
)

// fakeMember is a pool member that answers requests at once.
type fakeMember struct {
	checkTime time.Duration // a check that takes longer than healthTimeout fails
	refuses   bool          // both requests and checks

	checks, running, requests int
}

// fakePool has its members named "0", "1" and so on. It is only used in a
// synctest bubble, where checks end while the test sleeps.
type fakePool struct {
	*Backend
	t *testing.T

	mu      sync.Mutex // guards the members
	members []*fakeMember
}

func newFakePool(t *testing.T, members ...*fakeMember) *fakePool {
	var origins []config.OriginConfig
	for i := range members {
		origins = append(origins, config.OriginConfig{OriginServer: string(rune('0' + i)), OriginPort: "80", HealthCheckPath: "/ready"})
	}
	router := newOriginRouter(config.BackendConfig{TerminateTLS: true, Origins: origins})
	p := &fakePool{Backend: &Backend{origins: router}, t: t, members: members}
	t.Cleanup(p.StopHealthChecks)
	router.transport = forwardTransport(func(r *http.Request) (*http.Response, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		m := members[r.URL.Hostname()[0]-'0']
		if r.URL.Path == "/ready" {
			m.checks++
			m.running++
			if m.running != 1 {
				t.Error("two checks of one member at the same time")
			}
			checked := time.After(m.checkTime)
			p.mu.Unlock()
			select {
			case <-checked:
			case <-r.Context().Done():
			}
			p.mu.Lock()
			m.running--
			if err := r.Context().Err(); err != nil {
				return nil, err
			}
		} else {
			m.requests++
		}
		if m.refuses {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("refused")}
		}
		return &http.Response{Request: r, Body: http.NoBody, StatusCode: http.StatusOK}, nil
	})
	return p
}

// state returns what member i has seen so far.
func (p *fakePool) state(i int) fakeMember {
	synctest.Wait()
	p.mu.Lock()
	defer p.mu.Unlock()
	return *p.members[i]
}

// set changes a member while its checks may run.
func (p *fakePool) set(i int, change func(*fakeMember)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change(p.members[i])
}

// get returns how long a request took.
func (p *fakePool) get() (time.Duration, error) {
	start := time.Now()
	_, err := p.origins.RoundTrip(httptest.NewRequestWithContext(p.t.Context(), http.MethodGet, "http://0:80/", nil))
	return time.Since(start), err
}

// While members are checked, requests go on with what was known before.
func TestHealthChecksDoNotHoldRequests(t *testing.T) {
	const never = time.Hour
	for _, tc := range []struct {
		name       string
		checkTimes []time.Duration
		cold       time.Duration // what the first request waits for
		served     []bool
	}{
		{"one_unreachable", []time.Duration{never, 0}, 0, []bool{false, true}},
		{"slow_checks", []time.Duration{800 * time.Millisecond, 700 * time.Millisecond}, 700 * time.Millisecond, []bool{true, true}},
		{"one_member", []time.Duration{800 * time.Millisecond}, 800 * time.Millisecond, []bool{true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var members []*fakeMember
				for _, d := range tc.checkTimes {
					members = append(members, &fakeMember{checkTime: d})
				}
				p := newFakePool(t, members...)
				took, err := p.get()
				require.NoError(t, err)
				require.Equal(t, tc.cold, took)
				start := time.Now()
				for time.Since(start) < time.Minute {
					time.Sleep(10 * time.Millisecond)
					for range 3 {
						took, err := p.get()
						require.NoError(t, err)
						require.Zero(t, took, "%v after the start", time.Since(start))
					}
				}
				time.Sleep(healthTimeout)
				var before []fakeMember
				for i := range members {
					m := p.state(i)
					require.Equal(t, tc.served[i], m.requests > 0, "member %d", i)
					// One per interval, plus the time that the checks take.
					require.LessOrEqual(t, m.checks, 13)
					require.GreaterOrEqual(t, m.checks, 9)
					require.Zero(t, m.running)
					before = append(before, m)
				}
				// Nothing goes on without requests.
				time.Sleep(time.Minute)
				for i := range members {
					require.Equal(t, before[i], p.state(i))
				}
			})
		})
	}
}

// A member can have failed since its last check, so the others are preferred
// until the next one ends.
func TestExpiredHealthPrefersOtherMembers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newFakePool(t, &fakeMember{}, &fakeMember{})
		_, err := p.get()
		require.NoError(t, err)
		before := p.state(0)
		p.set(0, func(m *fakeMember) { m.checkTime = time.Hour })
		time.Sleep(healthInterval)
		// Both results have expired. A request can come before the second
		// member has passed its check, but this takes no time.
		for range 40 {
			took, err := p.get()
			require.NoError(t, err)
			require.Zero(t, took)
			time.Sleep(healthTimeout / 20)
		}
		require.LessOrEqual(t, p.state(0).requests, before.requests+1)
		require.Equal(t, before.checks+1, p.state(0).checks)
	})
}

// After a pause, the last results say little. The first request must not fail
// because a member went down in the meantime.
func TestHealthIsCheckedAfterPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newFakePool(t, &fakeMember{}, &fakeMember{checkTime: time.Second})
		for range 2 {
			_, err := p.get()
			require.NoError(t, err)
		}
		time.Sleep(time.Minute)
		p.set(0, func(m *fakeMember) { m.refuses = true })
		took, err := p.get()
		require.NoError(t, err)
		require.Equal(t, time.Second, took)
	})
}

// If members go down one after another, some member of a larger pool is always
// being checked. Clients must get their error all the same.
func TestAllMembersDown(t *testing.T) {
	for _, tunnel := range []bool{false, true} {
		t.Run(fmt.Sprintf("tunnel=%v", tunnel), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var members []*fakeMember
				for range 4 {
					members = append(members, &fakeMember{checkTime: time.Hour})
				}
				p := newFakePool(t, members...)
				pool := p.origins.fallback
				pool.tunnel = tunnel
				for _, o := range pool.members {
					time.Sleep((healthInterval + healthTimeout) / 4) // spread evenly over one cycle
					pool.markFailed(o, net.ErrClosed, true)
				}
				for range 100 {
					ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
					start := time.Now()
					var err error
					if tunnel {
						_, err = pool.dial(ctx)
					} else {
						_, err = p.origins.RoundTrip(httptest.NewRequestWithContext(ctx, http.MethodGet, "http://0:80/", nil))
					}
					cancel()
					require.ErrorIs(t, err, errNoHealthyOrigins, "after %v", time.Since(start))
					require.LessOrEqual(t, time.Since(start), 2*healthTimeout)
					time.Sleep(100 * time.Millisecond)
				}
			})
		})
	}
}

// A check does not count if a request fails on the member in the meantime. Other
// clients then wait for a second one, however long healthy checks take.
func TestFailureDuringSlowCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const slow = healthTimeout - time.Millisecond
		p := newFakePool(t, &fakeMember{checkTime: slow})
		_, err := p.get()
		require.NoError(t, err)
		time.Sleep(healthInterval)
		_, err = p.get() // starts the next check
		require.NoError(t, err)
		require.Equal(t, 1, p.state(0).running)
		p.origins.fallback.markFailed(p.origins.fallback.members[0], net.ErrClosed, false)
		took, err := p.get()
		require.NoError(t, err)
		require.Equal(t, 2*slow, took)
		require.Equal(t, 3, p.state(0).checks)
	})
}

// A retired backend must not go on with its checks.
func TestStopHealthChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newFakePool(t, &fakeMember{checkTime: time.Hour})
		done := make(chan error, 1)
		go func() {
			_, err := p.get()
			done <- err
		}()
		require.Equal(t, 1, p.state(0).running)
		start := time.Now()
		p.StopHealthChecks()
		require.Zero(t, p.state(0).running)
		require.Zero(t, time.Since(start))
		require.ErrorIs(t, <-done, errNoHealthyOrigins)
		_, err := p.get()
		require.ErrorIs(t, err, errNoHealthyOrigins)
		require.Equal(t, 1, p.state(0).checks)
	})
	(&Backend{}).StopHealthChecks() // without a pool
}

// The transport of an application can panic. The checks run outside of requests,
// where nothing else recovers from that.
func TestPanickingHealthCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newFakePool(t, &fakeMember{}, &fakeMember{})
		transport := p.origins.transport
		p.origins.transport = forwardTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/ready" && r.URL.Hostname() == "0" {
				panic("broken transport")
			}
			return transport.RoundTrip(r)
		})
		for range 4 {
			_, err := p.get()
			require.NoError(t, err)
		}
		require.Zero(t, p.state(0).requests)
		require.Equal(t, 4, p.state(1).requests)
	})
}

// A client that leaves while it waits for a check neither ends the check nor
// changes its result.
func TestCanceledRequestKeepsHealthCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newFakePool(t, &fakeMember{checkTime: time.Second})
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		body := &uploadBody{Reader: strings.NewReader("data")}
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://0:80/", nil)
		req.Body = body
		_, err := p.origins.RoundTrip(req)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.True(t, body.closed)
		took, err := p.get()
		require.NoError(t, err)
		require.Equal(t, time.Second-time.Millisecond, took)
		require.Equal(t, 1, p.state(0).checks)
	})
}

// A tunnel shows by itself whether a member is up. Only one that was down needs
// a check, and only clients that have no other member wait for it.
func TestTunnelPoolRecovery(t *testing.T) {
	var origins []config.OriginConfig
	names := make(map[string]int)
	accepted := make(chan struct{}, 16)
	for i := range 2 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { ln.Close() })
		names[ln.Addr().String()] = i
		origins = append(origins, originAt(t, ln.Addr().String()))
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				accepted <- struct{}{}
				c.Close()
			}
		}()
	}
	pool := newOriginRouter(config.BackendConfig{Origins: origins}).fallback
	dial := func() int {
		t.Helper()
		c, err := pool.dial(t.Context())
		require.NoError(t, err)
		defer c.Close()
		return names[c.RemoteAddr().String()]
	}
	for i := range 4 {
		require.Equal(t, i%2, dial())
		<-accepted
	}
	expireOrigins(pool)
	require.Equal(t, 0, dial())
	<-accepted
	require.Empty(t, accepted, "checked a member that was up")

	pool.markFailed(pool.members[0], net.ErrClosed, true)
	pool.members[0].until = time.Now().Add(time.Hour)
	for range 4 {
		require.Equal(t, 1, dial())
		<-accepted
	}
	require.Empty(t, accepted, "checked a member before its time")
	expireOrigins(pool)
	for range 2 { // One of these comes by the first member and has it checked.
		dial()
	}
	eventually(t, "the first member to be used again", func() bool { return dial() == 0 })

	for _, o := range pool.members {
		pool.markFailed(o, net.ErrClosed, true)
	}
	_, err := pool.dial(t.Context())
	require.ErrorIs(t, err, errNoHealthyOrigins)
	expireOrigins(pool)
	dial()
}

// slowPoolFor states the rule that poolFor implements.
func slowPoolFor(router *originRouter, path string) *originPool {
	pool, longest := router.fallback, 0
	for prefix, candidate := range router.routes {
		if len(prefix) > longest && (prefix == "/" || path == prefix || strings.HasPrefix(path, prefix+"/")) {
			pool, longest = candidate, len(prefix)
		}
	}
	return pool
}

func TestRouteLookup(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	path := func() string {
		var b strings.Builder
		for range rnd.IntN(6) {
			b.WriteByte('/')
			for range rnd.IntN(3) {
				b.WriteByte("ab"[rnd.IntN(2)])
			}
		}
		return b.String()
	}
	pool := []config.OriginConfig{{OriginServer: "origin", OriginPort: "80"}}
	matched := 0
	for range 200 {
		b := config.BackendConfig{TerminateTLS: true}
		if rnd.IntN(2) == 0 {
			b.Origins = pool
		} else {
			b.OriginServer, b.OriginPort = "origin", "80"
		}
		seen := make(map[string]bool)
		for range rnd.IntN(8) {
			prefix := path()
			if prefix != "/" {
				prefix = strings.TrimRight(prefix, "/")
			}
			if prefix != "" && !seen[prefix] {
				seen[prefix] = true
				b.Routes = append(b.Routes, config.RouteConfig{PathPrefix: prefix, Origins: pool})
			}
		}
		require.NoError(t, b.ValidateOrigins())
		router := newOriginRouter(b)
		for range 100 {
			p := path()
			want := slowPoolFor(router, p)
			if want != router.fallback {
				matched++
			}
			require.Same(t, want, router.poolFor(p), "path %q, routes %v", p, b.Routes)
		}
		for _, p := range []string{"", "*", "/"} {
			require.Same(t, slowPoolFor(router, p), router.poolFor(p), "path %q, routes %v", p, b.Routes)
		}
	}
	require.Greater(t, matched, 2000)

	b := config.BackendConfig{TerminateTLS: true, Origins: pool}
	const service = "/api/services/with-a-rather-long-name-"
	for i := range 100 {
		b.Routes = append(b.Routes, config.RouteConfig{PathPrefix: fmt.Sprint(service, i), Origins: pool})
	}
	router := newOriginRouter(b)
	require.Zero(t, testing.AllocsPerRun(100, func() { router.poolFor(service + "42/items/1234") }))
	// The work must not grow with the square of what a client sends. This would
	// take minutes.
	slashes := strings.Repeat("/", 4<<20)
	require.Same(t, router.fallback, router.poolFor(slashes))
	require.Same(t, router.routes[service+"42"], router.poolFor(service+"42"+slashes))
}
