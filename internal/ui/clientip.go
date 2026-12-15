package ui

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// trusted reports whether a is one of the proxies of PK95_TRUSTED_PROXIES.
func (u *UI) trusted(a netip.Addr) bool {
	for _, p := range u.c.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// clientIP is the visitor's address: the peer, unless the peer is a trusted proxy. Then it is
// the rightmost address in X-Forwarded-For that is not a trusted proxy itself; everything left
// of it can be forged. Without such an address (no header, an invalid entry) it is the peer.
func (u *UI) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !u.trusted(peer.Unmap()) {
		return host // anyone can set the header
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		if hop = hop.Unmap(); !u.trusted(hop) {
			return hop.String()
		}
	}
	return host
}

// loginKeys are the counters of the login limit for a failed password: the address and the
// user name. With trusted proxies only the address: the interface has one user, so counting the
// name would let one visitor lock out all others.
func (u *UI) loginKeys(r *http.Request, username string) []string {
	keys := []string{u.ipKey(r)}
	if len(u.c.TrustedProxies) == 0 {
		keys = append(keys, "user:"+strings.ToLower(username))
	}
	return keys
}

// ipKey is the login limit's counter of the visitor's address. With trusted proxies, where no
// user name is counted, an IPv6 visitor counts by /64: they can pick any address in it.
func (u *UI) ipKey(r *http.Request) string {
	ip := u.clientIP(r)
	if len(u.c.TrustedProxies) > 0 {
		if a, err := netip.ParseAddr(ip); err == nil && a.Is6() && !a.Is4In6() {
			if p, err := a.WithZone("").Prefix(64); err == nil {
				return "ip:" + p.String()
			}
		}
	}
	return "ip:" + ip
}
