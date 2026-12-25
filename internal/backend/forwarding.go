package backend

import (
	"net/http"
	"net/netip"
	"net/textproto"
	"slices"
	"strings"
)

// forwardingHeader reports whether name is a header that tells the origin about
// the client, and whether it is spelled exactly so. Origins with CGI-style
// names, such as PHP, also read "X_Real_IP" or "X.Real.IP" as X-Real-IP.
func forwardingHeader[T string | []byte](name T) (found, exact bool) {
	var want string
	switch len(name) {
	case 9:
		want = "forwarded"
		if name[0]|0x20 == 'x' {
			want = "x-real-ip"
		}
	case 15:
		want = "x-forwarded-for"
	case 16:
		want = "x-forwarded-host"
	case 17:
		want = "x-forwarded-proto"
	case 20:
		want = "x-original-remote-ip"
	default:
		return false, false
	}
	exact = true
	for i := range len(want) {
		c, lower := name[i], name[i]|0x20
		if want[i] != '-' {
			if lower != want[i] {
				return false, false
			}
		} else if c != '-' {
			if lower >= 'a' && lower <= 'z' || c >= '0' && c <= '9' {
				return false, false
			}
			exact = false
		}
	}
	return true, exact
}

// trusts reports whether ip is a proxy that may say who the client is.
func (b *Backend) trusts(ip string) bool {
	if len(b.TrustedProxies) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap().WithZone("")
	return slices.ContainsFunc(b.TrustedProxies, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// setForwardingHeaders replaces what the client says about itself with what the
// proxy knows. A trusted proxy is believed, and only gets what it left out.
// ReverseProxy then adds the address of the connection to X-Forwarded-For. The
// direct paths write the same headers without changing the request.
func (b *Backend) setForwardingHeaders(r *http.Request, remoteIP string) {
	h := r.Header
	removeConnectionHeaders(h)
	trusted := b.trusts(remoteIP)
	for name, values := range h {
		// An empty header says nothing, so it counts as left out.
		if found, exact := forwardingHeader(name); found && !(exact && trusted && strings.Join(values, "") != "") {
			delete(h, name)
		}
	}
	h.Set("X-Original-Remote-Ip", remoteIP)
	for _, v := range [...][2]string{
		{"X-Real-Ip", remoteIP}, {"X-Forwarded-Host", r.Host}, {"X-Forwarded-Proto", "https"},
	} {
		if len(h[v[0]]) == 0 { // Not Get: a proxy can add its line after an empty one of its client.
			h.Set(v[0], v[1])
		}
	}
}

// removeConnectionHeaders deletes the headers that the client lists in
// Connection. ReverseProxy would do that after the proxy and its hooks have
// added theirs, so that a client could remove those. It needs Upgrade and TE.
// Forwarding headers are left to setForwardingHeaders: a trusted proxy may pass
// on this list from its client, who must not remove what that proxy has set.
func removeConnectionHeaders(h http.Header) {
	upgrade := false
	for _, list := range h["Connection"] {
		for name := range strings.SplitSeq(list, ",") {
			switch name = textproto.TrimString(name); {
			case strings.EqualFold(name, "Upgrade"):
				upgrade = true
			case !strings.EqualFold(name, "TE"):
				if found, _ := forwardingHeader(name); !found {
					h.Del(name)
				}
			}
		}
	}
	h.Del("Connection")
	if upgrade {
		h.Set("Connection", "Upgrade")
	}
}
