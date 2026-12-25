package backend

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestForwardingHeader(t *testing.T) {
	for _, name := range []string{
		"Forwarded", "X-Real-Ip", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Original-Remote-Ip",
	} {
		check := func(name string, wantFound, wantExact bool) {
			t.Helper()
			found, exact := forwardingHeader(name)
			require.Equal(t, [2]bool{wantFound, wantExact}, [2]bool{found, exact}, name)
			found, exact = forwardingHeader([]byte(name))
			require.Equal(t, [2]bool{wantFound, wantExact}, [2]bool{found, exact}, name)
		}
		check(name, true, true)
		check(strings.ToUpper(name), true, true)
		check(strings.ToLower(name), true, true)
		check(name+"s", false, false)
		check(name[1:], false, false)
		check("Y"+name[1:], false, false)
		if !strings.Contains(name, "-") {
			continue
		}
		// These are the characters that a header name can have besides letters
		// and digits, and thus all that an origin might treat like a dash.
		for _, c := range "!#$%&'*+.^_`|~" {
			check(strings.ReplaceAll(name, "-", string(c)), true, false)
			check(strings.Replace(strings.ToLower(name), "-", string(c), 1), true, false)
		}
		for _, c := range "aZ09" {
			check(strings.Replace(name, "-", string(c), 1), false, false)
		}
	}
}

func TestTrusts(t *testing.T) {
	b := &Backend{}
	require.False(t, b.trusts("192.0.2.1"))
	for _, s := range []string{"192.0.2.1/32", "10.0.0.0/8", "2001:db8::/32", "fe80::1/128"} {
		b.TrustedProxies = append(b.TrustedProxies, netip.MustParsePrefix(s))
	}
	for ip, want := range map[string]bool{
		"192.0.2.1": true, "10.1.2.3": true, "::ffff:10.1.2.3": true, "2001:db8:1::1": true, "fe80::1%eth0": true,
		"192.0.2.2": false, "11.0.0.1": false, "2001:db9::1": false, "fe80::2%eth0": false, "::1": false, "": false, "unknown": false,
	} {
		require.Equal(t, want, b.trusts(ip), ip)
	}
}

// Neither the usual headers nor forged ones may cost the direct paths anything.
func TestDirectForwardingHeadersDoNotAllocate(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector allocates")
	}
	forged := []string{"X-Forwarded-For", "x-real-ip", "Forwarded", "X_Real_IP", "x-forwarded-host"}
	b := &Backend{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}

	request := []byte("GET / HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: identity\r\n" + strings.Join(forged, ": 6.6.6.6\r\n") + ": 6.6.6.6\r\n\r\n")
	suffix := []byte("X-Real-Ip: 192.0.2.1\r\n\r\n")
	h := &directH1Conn{originReqBuf: make([]byte, 0, 1024)}
	require.Zero(t, testing.AllocsPerRun(1000, func() {
		if _, _, ok := h.parseAndStageOriginReq(request, suffix, false); !ok {
			t.Fatal("not eligible")
		}
	}))
	require.Equal(t, "GET / HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: identity\r\nX-Forwarded-Host: edge.test\r\nX-Real-Ip: 192.0.2.1\r\n\r\n", string(h.originReqBuf))
	require.Zero(t, testing.AllocsPerRun(1000, func() { b.trusts("192.0.2.1") }))

	var fields [][2][]byte
	for _, f := range h2Req("GET", "/") {
		fields = append(fields, [2][]byte{[]byte(f[0]), []byte(f[1])})
	}
	for _, name := range forged {
		fields = append(fields, [2][]byte{[]byte(strings.ToLower(name)), []byte("6.6.6.6")})
	}
	st, ip := &h2Stream{c: &directH2Conn{}}, []byte("192.0.2.1")
	require.Zero(t, testing.AllocsPerRun(1000, func() {
		*st = h2Stream{c: st.c, arena: st.arena[:0], fields: st.fields[:0], originReq: st.originReq, canon: st.canon, kvs: st.kvs}
		for _, f := range fields {
			if err := st.hpackField(f[0], f[1]); err != nil {
				t.Fatal(err)
			}
		}
		if st.slow {
			t.Fatal("not eligible")
		}
		st.stageOriginRequest(ip)
	}))
	require.Equal(t, "GET / HTTP/1.1\r\nHost: one.test\r\nX-Forwarded-For: 192.0.2.1\r\nX-Forwarded-Host: one.test\r\n"+
		"X-Forwarded-Proto: https\r\nX-Original-Remote-Ip: 192.0.2.1\r\nX-Real-Ip: 192.0.2.1\r\n\r\n", string(st.originReq))
}
